// SPDX-License-Identifier: AGPL-3.0-only
mod compact;
mod persistence;
use crate::model::*;
use std::{
    collections::BTreeSet,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) const MAX_SCREENSHOT_BYTES: usize = 5 * 1024 * 1024;

pub(crate) fn existing_screenshot_dir(workspace_dir: &Path) -> Result<Option<PathBuf>, String> {
    let directory = workspace_dir.join("screenshots");
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if metadata.is_dir() => Ok(Some(directory)),
        Ok(_) => Err("Screenshot directory must be a real directory".into()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(format!("Inspect screenshot directory: {error}")),
    }
}

/// Read a screenshot whose workspace ownership the caller has already checked.
pub(crate) fn read_screenshot_file(workspace_dir: &Path, name: &str) -> Result<Vec<u8>, String> {
    if !crate::web::safe_filename(name) {
        return Err("Invalid screenshot filename".into());
    }
    let path = existing_screenshot_dir(workspace_dir)?
        .ok_or("Screenshot directory is missing")?
        .join(name);
    let metadata = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
    if !metadata.is_file() || metadata.len() > MAX_SCREENSHOT_BYTES as u64 {
        return Err("Invalid screenshot file".into());
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    File::open(path)
        .and_then(|file| {
            file.take(MAX_SCREENSHOT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        })
        .map_err(|e| e.to_string())?;
    if bytes.len() > MAX_SCREENSHOT_BYTES {
        return Err("Invalid screenshot file".into());
    }
    if !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        return Err("Invalid PNG screenshot".into());
    }
    Ok(bytes)
}

pub(crate) fn remove_file_if_exists(path: &Path) -> std::io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

/// Process-visible task activity counts for one workspace.
///
/// A multi-workspace engine must be able to report running/queued/paused task
/// counts without taking the (potentially long-held) workspace mutex. The store
/// refreshes these atomics whenever it commits a snapshot; readers only load
/// them.
#[derive(Debug, Default)]
pub struct ActivityCounters {
    running: AtomicUsize,
    queued: AtomicUsize,
    paused: AtomicUsize,
}

impl ActivityCounters {
    /// Capture the current activity of `workspace`.
    pub fn new(workspace: &Workspace) -> Self {
        let counters = Self::default();
        counters.refresh(workspace);
        counters
    }

    /// Recompute counts from task statuses. This scans task metadata only.
    pub fn refresh(&self, workspace: &Workspace) {
        let mut running = 0usize;
        let mut queued = 0usize;
        let mut paused = 0usize;
        for task in &workspace.tasks {
            match task.status.as_str() {
                "running" => running += 1,
                "queued" => queued += 1,
                "paused" => paused += 1,
                _ => {}
            }
        }
        self.running.store(running, Ordering::Release);
        self.queued.store(queued, Ordering::Release);
        self.paused.store(paused, Ordering::Release);
    }

    /// `(running, queued, paused)` counts.
    pub fn snapshot(&self) -> (usize, usize, usize) {
        (
            self.running.load(Ordering::Acquire),
            self.queued.load(Ordering::Acquire),
            self.paused.load(Ordering::Acquire),
        )
    }
}

pub struct Store {
    snapshot_writer: Arc<persistence::Writer>,
    /// Task activity shared with the owning engine; refreshed on commit.
    pub activity: Arc<ActivityCounters>,
    last_progress_snapshot: Option<std::time::Instant>,
    pub restart_pending: BTreeSet<String>,
    pub scan_controls:
        std::collections::BTreeMap<String, std::sync::Arc<crate::scan_runtime::live::Controller>>,
    /// Workspace-scoped runtime values are never part of serialized Workspace data.
    pub web_sessions: std::sync::Arc<crate::web_sessions::Registry>,
    pub detection_busy: bool,
    pub workspace: Workspace,
    /// Absolute path to workspace.json (parent is the data directory).
    pub path: PathBuf,
    /// Task ids currently executing discovery/analysis in this workspace.
    pub active_tasks: BTreeSet<String>,
    /// Set when the workspace is being deleted so scheduler/ops workers exit.
    pub shutting_down: AtomicBool,
    pub nuclei: crate::nuclei::Runtime,
    pub nvd_mirror: crate::nvd_mirror::Mirror,
    _lock: WorkspaceLock,
}
impl Drop for Store {
    fn drop(&mut self) {
        self.snapshot_writer.stop();
        self.web_sessions.revoke_all();
    }
}

struct WorkspaceLock(File);
impl Drop for WorkspaceLock {
    fn drop(&mut self) {
        // A concurrently forked child may briefly retain this open file description
        // before exec closes it. Release ownership when the owning Store closes.
        let _ = self.0.unlock();
    }
}
fn lock_workspace(directory: &Path) -> Result<WorkspaceLock, String> {
    let path = directory.join(".cumo.lock");
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&path)
        .map_err(|e| format!("Open workspace lock: {e}"))?;
    file.try_lock().map_err(|e| {
        format!("Lock workspace: {e}. Close the other instance or choose a different --data-dir")
    })?;
    file.set_len(0)
        .map_err(|e| format!("Reset workspace lock metadata: {e}"))?;
    writeln!(file, "{}", std::process::id()).map_err(|e| format!("Write workspace lock: {e}"))?;
    Ok(WorkspaceLock(file))
}

impl Store {
    /// Opens a standalone workspace directory (used by tests and single-store helpers).
    #[allow(dead_code)]
    pub fn open(directory: &Path) -> Result<Self, String> {
        Self::open_with(directory, None, None)
    }

    /// Open a workspace directory. Shared NVD/Nuclei come from the data-dir root when provided.
    pub fn open_with(
        directory: &Path,
        nvd_mirror: Option<crate::nvd_mirror::Mirror>,
        nuclei: Option<crate::nuclei::Runtime>,
    ) -> Result<Self, String> {
        fs::create_dir_all(directory).map_err(|e| format!("Create workspace: {e}"))?;
        let lock = lock_workspace(directory)?;
        crate::backup::recover_interrupted(directory)?;
        let path = directory.join("workspace.json");
        let mut workspace: Workspace = if path.exists() {
            let (mut document, compacted) = compact::load(&path)?;
            if compacted.surfaces > 0
                || compacted.advertisements > 0
                || compacted.pending_checkpoints > 0
            {
                let backup = directory.join("workspace.before-observation-compaction.json");
                if !backup.exists() && fs::hard_link(&path, &backup).is_err() {
                    fs::copy(&path, &backup).map_err(|error| {
                        format!("Back up workspace before coalescing passive observations: {error}")
                    })?;
                }
                eprintln!(
                    "Workspace: coalesced {} repeated surfaces and {} passive advertisements; original snapshot preserved at {}",
                    compacted.surfaces,
                    compacted.advertisements,
                    backup.display()
                );
            }
            crate::auth::migrate_legacy_audit_profiles(&mut document);
            crate::import_migrate::migrate_host_observations(&mut document);
            serde_json::from_value(document)
                .map_err(|e| format!("Invalid workspace; preserve the file before recovery: {e}"))?
        } else {
            Workspace {
                version: 1,
                ..Workspace::default()
            }
        };
        if workspace.version != 1 {
            return Err("Unsupported workspace format version".into());
        }
        migrate_scan_rate_preset(&mut workspace.settings);
        if validate_persisted_settings(&workspace.settings).is_err() {
            return Err(
                "Workspace has invalid scanner settings; preserve the file before recovery".into(),
            );
        }
        if let Err(error) =
            crate::auth::validate_stored_dictionaries(&workspace.dictionary_overrides)
        {
            return Err(format!(
                "Workspace has an invalid credential dictionary; preserve the file before recovery: {error}"
            ));
        }
        crate::rules::validate(&workspace.custom_rules).map_err(|e| {
            format!("Invalid workspace rule library; preserve the file before recovery: {e}")
        })?;
        crate::vuln_intel::validate(&workspace.vulnerability_intel).map_err(|e| {
            format!("Invalid vulnerability intelligence; preserve the file before recovery: {e}")
        })?;
        crate::vuln_intel::validate_kev_ids(&workspace.kev_ids)?;
        let mut load_quarantine: Vec<crate::model::QuarantineEntry> = Vec::new();
        let mut task_events: Vec<String> = Vec::new();
        for task in &mut workspace.tasks {
            crate::surface_api::validate_task(task)?;
            if let Some(config) = &task.safe_discovery {
                crate::safe_scan::validate(config)?;
                workspace.safe_scans.insert(task.id.clone(), config.clone());
            }
            crate::nuclei::validate_report(&task.nuclei_report)?;
            if let Some(config) = &task.nuclei {
                crate::nuclei::validate(config)?;
            }
            if task.nuclei_report.status == "running" {
                task.nuclei_report.status = "interrupted".into();
            }
            crate::advanced::validate(&task.advanced)?;
            let mut bounded_client_rows = 0usize;
            let mut task_quarantine: Vec<crate::model::QuarantineEntry> = Vec::new();
            let task_id = task.id.clone();
            for asset in &mut task.assets {
                if let Err(reason) = crate::advanced::validate_report(&asset.discovery) {
                    // A discovery ledger that no longer validates is set aside rather
                    // than blocking startup; the asset keeps its services.
                    task_quarantine.push(quarantine_entry(
                        &task_id,
                        &asset.host,
                        "discovery_ledger",
                        &reason,
                        "",
                    ));
                    asset.discovery = Default::default();
                }
                for service in &mut asset.services {
                    let location = format!("{}:{}", asset.host, service.port);
                    // Bound oversized retained client observations before validating
                    // the fingerprint, so a count overflow is repaired instead of
                    // aborting startup.
                    for report in &mut service.fingerprint.web_scans {
                        if let Some(browser) = report.browser.as_mut()
                            && crate::web_scanner::browser::Report::bound_client_observations(
                                browser,
                            )
                            .is_some()
                        {
                            bounded_client_rows += 1;
                        }
                    }
                    // Per-report quarantine: one report that no longer validates is set
                    // aside and the remaining reports are kept, so a single bad origin
                    // cannot lock the operator out of the workbench.
                    let mut kept = Vec::with_capacity(service.fingerprint.web_scans.len());
                    for report in std::mem::take(&mut service.fingerprint.web_scans) {
                        match report.validate() {
                            Ok(()) => kept.push(report),
                            Err(reason) => {
                                let payload = bounded_payload(&report);
                                task_quarantine.push(quarantine_entry(
                                    &task_id,
                                    &location,
                                    "web_scan_report",
                                    &reason,
                                    &payload,
                                ));
                            }
                        }
                    }
                    service.fingerprint.web_scans = kept;
                    if let Err(reason) =
                        crate::identification::validate_fingerprint(&service.fingerprint)
                    {
                        // Record the rejected record and clear it. Keeping it in memory
                        // wrote the same unvalidated fingerprint back on the next save,
                        // so the invariant failed on every load and the quarantine list
                        // described work that was never actually done.
                        let payload = bounded_payload(&service.fingerprint);
                        service.fingerprint = crate::fingerprint::Fingerprint::default();
                        task_quarantine.push(quarantine_entry(
                            &task_id,
                            &location,
                            "fingerprint",
                            &reason,
                            &payload,
                        ));
                    }
                    if !service.valid_desktop_captures() {
                        for capture in std::mem::take(&mut service.desktop_captures) {
                            let payload = bounded_payload(&capture);
                            task_quarantine.push(quarantine_entry(
                                &task_id,
                                &location,
                                "desktop_capture",
                                "invalid remote desktop capture metadata",
                                &payload,
                            ));
                        }
                    }
                }
            }
            if !task_quarantine.is_empty() {
                let count = task_quarantine.len();
                load_quarantine.extend(task_quarantine);
                task_events.push(format!(
                    "Task {task_id}: {count} record(s) failed load-time validation and were set aside (see the quarantine list). The workspace opened; affected evidence is marked incomplete."
                ));
            }
            crate::rules::validate(&task.custom_rule_snapshot).map_err(|e| {
                format!("Invalid task rule snapshot; preserve the file before recovery: {e}")
            })?;
            if ["running", "paused", "queued"].contains(&task.status.as_str()) {
                task.status = "interrupted".into();
            }
            if bounded_client_rows > 0 {
                workspace.events.push(crate::model::Event {
                    timestamp: crate::store::now(),
                    message: format!(
                        "Task {}: {bounded_client_rows} browser report(s) carried more client-observation rows than this build retains; the excess postMessage/storage rows were dropped on load and the reports are marked limited.",
                        task.id
                    ),
                });
            }
        }
        // Apply everything the per-task load pass set aside, so the workspace opens
        // with the rejected records visible rather than silent.
        if !load_quarantine.is_empty() {
            workspace.quarantine.extend(load_quarantine);
        }
        for message in task_events {
            workspace.events.push(crate::model::Event {
                timestamp: crate::store::now(),
                message,
            });
        }
        workspace
            .task_logs
            .retain(|id, _| workspace.tasks.iter().any(|t| &t.id == id));
        for (id, log) in &mut workspace.task_logs {
            if log.events.len() > crate::task_log::LIMIT {
                log.events
                    .drain(..log.events.len() - crate::task_log::LIMIT);
            }
            log.total = log.total.max(log.events.len() as u64);
            if log.events.iter().any(|event| event.message.len() > 8192) {
                return Err(format!("Invalid task log: {id}"));
            }
        }
        for task in &workspace.tasks {
            if let Some(tuning) = task.scan_tuning {
                tuning.validate()?;
            }
            workspace
                .task_logs
                .entry(task.id.clone())
                .or_insert_with(|| {
                    let mut log = crate::task_log::Log::default();
                    for event in workspace
                        .events
                        .iter()
                        .rev()
                        .filter(|e| crate::task_log::belongs(&e.message, &task.id))
                    {
                        log.push(event.clone());
                    }
                    log
                });
        }
        workspace
            .ad_discoveries
            .retain(|id, _| workspace.tasks.iter().any(|t| &t.id == id));
        crate::ad_discovery::validate_jobs(&workspace)?;
        for job in workspace.ad_discoveries.values_mut() {
            if job.status == "running" {
                job.status = "queued".into();
            }
        }
        workspace
            .safe_scans
            .retain(|id, _| workspace.tasks.iter().any(|t| &t.id == id));
        crate::surface_api::validate_workspace(&workspace)?;
        crate::ad::validate_reports(&workspace.ad_reports)?;
        crate::detection::validate(&workspace.detection)?;
        crate::operations::validate(&workspace.operations)?;
        crate::assurance::validate(&workspace.assurance)?;
        crate::operations::bootstrap(&mut workspace);
        let activity = Arc::new(ActivityCounters::new(&workspace));
        Ok(Self {
            snapshot_writer: Default::default(),
            activity,
            last_progress_snapshot: None,
            web_sessions: Default::default(),
            workspace,
            detection_busy: false,
            path,
            active_tasks: BTreeSet::new(),
            restart_pending: Default::default(),
            scan_controls: Default::default(),
            shutting_down: AtomicBool::new(false),
            nuclei: nuclei.unwrap_or_default(),
            nvd_mirror: nvd_mirror
                .unwrap_or_else(|| crate::nvd_mirror::Mirror::application(directory)),
            _lock: lock,
        })
    }

    pub fn request_shutdown(&self) {
        for control in self.scan_controls.values() {
            control.signal("stopped");
        }
        self.web_sessions.revoke_all();
        self.shutting_down.store(true, Ordering::SeqCst);
        crate::scan_runtime::admission::release_workspace(&self.admission_key());
        self.snapshot_writer.stop();
    }

    /// Stable process-wide key for the scan admission layer. The workspace
    /// directory is unique per workspace, unlike display names.
    pub fn admission_key(&self) -> String {
        self.path
            .parent()
            .unwrap_or(self.path.as_path())
            .to_string_lossy()
            .into_owned()
    }

    pub fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::SeqCst)
    }

    pub fn has_active_scan(&self) -> bool {
        self.detection_busy
            || !self.active_tasks.is_empty()
            || self
                .workspace
                .tasks
                .iter()
                .any(|task| ["queued", "running", "paused"].contains(&task.status.as_str()))
    }

    pub fn directory(&self) -> &Path {
        self.path.parent().expect("workspace directory")
    }
    /// Data directory shared by all workspaces. Engine-managed workspaces live
    /// under `<data-dir>/workspaces/<slug>`; standalone stores are their own root.
    pub fn data_directory(&self) -> &Path {
        let directory = self.directory();
        match directory
            .parent()
            .and_then(|parent| parent.file_name())
            .and_then(|name| name.to_str())
        {
            Some("workspaces") => directory
                .parent()
                .and_then(|parent| parent.parent())
                .unwrap_or(directory),
            _ => directory,
        }
    }
    /// Monotonic committed-snapshot generation for this workspace instance.
    pub fn revision(&self) -> u64 {
        self.snapshot_writer.generation()
    }
    pub fn save(&self) -> Result<(), String> {
        if self.is_shutting_down() {
            return Err("Workspace is shutting down".into());
        }
        let outcome = self.snapshot_writer.write(
            &self.path,
            &self.workspace,
            self.snapshot_writer.revision(),
        )?;
        if let persistence::WriteOutcome::CommittedButUncertain(warning) = outcome {
            eprintln!("Workspace snapshot committed but durability is unconfirmed: {warning}");
        }
        self.activity.refresh(&self.workspace);
        Ok(())
    }

    /// Pause snapshot writes for a reversible operation such as deletion preflight.
    /// Runtime state (sessions, scan controllers) remains untouched.
    pub(crate) fn pause_persistence(&self) -> Result<(), String> {
        self.snapshot_writer.pause()
    }

    /// Undo a pause after a reversible operation has been rolled back.
    pub(crate) fn resume_persistence(&self) {
        self.snapshot_writer.resume();
    }
    pub(crate) fn prepare_progress(
        &mut self,
    ) -> Result<Option<persistence::ProgressSnapshot>, String> {
        if self.is_shutting_down() {
            return Err("Workspace is shutting down".into());
        }
        if self
            .last_progress_snapshot
            .is_some_and(|last| last.elapsed() < std::time::Duration::from_secs(30))
        {
            return Ok(None);
        }
        if !self.snapshot_writer.reserve_progress() {
            return Ok(None);
        }
        self.last_progress_snapshot = Some(std::time::Instant::now());
        Ok(Some(persistence::ProgressSnapshot {
            writer: self.snapshot_writer.clone(),
            path: self.path.clone(),
            workspace: self.workspace.clone(),
            revision: self.snapshot_writer.revision(),
        }))
    }
    pub fn event(&mut self, message: String) {
        // Bound here as well as in `Log::push`: the same string is stored in the
        // workspace event ring and in every matching task log, and an oversized
        // entry makes the workspace unopenable.
        let message = crate::task_log::bounded_message(&message);
        let event = Event {
            timestamp: now(),
            message: message.clone(),
        };
        for task in &self.workspace.tasks {
            if crate::task_log::belongs(&message, &task.id) {
                self.workspace
                    .task_logs
                    .entry(task.id.clone())
                    .or_default()
                    .push(event.clone());
            }
        }
        self.workspace.events.insert(
            0,
            Event {
                timestamp: now(),
                message,
            },
        );
        self.workspace.events.truncate(300);
    }
    pub fn task_progress(&mut self, id: &str) {
        let timestamp = now();
        if self
            .workspace
            .task_logs
            .get(id)
            .and_then(|log| log.events.back())
            .is_some_and(|event| timestamp.saturating_sub(event.timestamp) < 5)
        {
            return;
        }
        if let Some(task) = self.workspace.tasks.iter().find(|t| t.id == id) {
            let message = format!(
                "Task {id}: {} · {}/{} probes · {} assets · {} findings",
                task.phase.split(" · ").next().unwrap_or(&task.phase),
                task.checked,
                task.total,
                task.assets.len(),
                task.findings.len()
            );
            self.event(message);
        }
    }
    pub fn screenshot_dir(&self) -> Result<PathBuf, String> {
        let workspace_dir = self.directory();
        let directory = match existing_screenshot_dir(workspace_dir)? {
            Some(directory) => directory,
            None => {
                fs::create_dir_all(workspace_dir.join("screenshots"))
                    .map_err(|e| format!("Create screenshot directory: {e}"))?;
                existing_screenshot_dir(workspace_dir)?.ok_or("Screenshot directory is missing")?
            }
        };
        fs::canonicalize(directory).map_err(|e| format!("Resolve screenshot directory: {e}"))
    }

    pub(crate) fn screenshot_names(&self) -> impl Iterator<Item = &str> {
        self.workspace
            .tasks
            .iter()
            .flat_map(|task| &task.assets)
            .flat_map(|asset| &asset.services)
            .flat_map(|service| service.screenshot_names())
    }

    pub fn remove_unreferenced_screenshots(&self, names: &[String]) {
        let mut candidates: BTreeSet<_> = names
            .iter()
            .map(String::as_str)
            .filter(|name| crate::web::safe_filename(name))
            .collect();
        if candidates.is_empty() {
            return;
        }
        for stored in self.screenshot_names() {
            candidates.remove(stored);
            if candidates.is_empty() {
                return;
            }
        }
        let directory = match existing_screenshot_dir(self.directory()) {
            Ok(Some(directory)) => directory,
            Ok(None) => return,
            Err(error) => {
                eprintln!("Remove unused screenshots: {error}");
                return;
            }
        };
        for name in candidates {
            if let Err(error) = fs::remove_file(directory.join(name))
                && error.kind() != std::io::ErrorKind::NotFound
            {
                eprintln!("Remove unused screenshot: {error}");
            }
        }
    }
    pub fn read_screenshot(&self, name: &str) -> Result<Vec<u8>, String> {
        if !crate::web::safe_filename(name) || !self.screenshot_names().any(|stored| stored == name)
        {
            return Err("Screenshot is not referenced by this workspace".into());
        }
        read_screenshot_file(self.directory(), name)
    }
    pub fn change<T>(
        &mut self,
        operation: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        let snapshot = self.workspace.clone();
        match operation(self).and_then(|value| {
            self.sync_transient_indexes();
            self.save().map(|_| value)
        }) {
            Ok(value) => Ok(value),
            Err(error) => {
                self.workspace = snapshot;
                Err(error)
            }
        }
    }

    /// Commit a narrow task state transition without cloning the task inventory.
    ///
    /// `operation` must only mutate the fields captured by
    /// [`TaskTransitionJournal`]: status, phase, scheduling/progress counters,
    /// the terminal error, append mode, the Nuclei report and the transient
    /// credential vector. Changes to assets, findings, logs or other workspace
    /// state must keep using [`Store::change`], which snapshots the whole
    /// workspace.
    /// Narrow transition that also persists one workspace event in the same
    /// snapshot, matching the event written by the full transactional path.
    pub(crate) fn change_task_transition_with_event(
        &mut self,
        id: &str,
        event: &str,
        operation: impl FnOnce(&mut Task) -> Result<(), String>,
    ) -> Result<(), String> {
        self.change_task_transition_event(id, Some(event), operation)
    }

    fn change_task_transition_event(
        &mut self,
        id: &str,
        event: Option<&str>,
        operation: impl FnOnce(&mut Task) -> Result<(), String>,
    ) -> Result<(), String> {
        let task = self
            .workspace
            .tasks
            .iter_mut()
            .find(|task| task.id == id)
            .ok_or_else(|| "Task not found".to_string())?;
        let journal = TaskTransitionJournal::capture(task);
        if let Err(error) = operation(task) {
            journal.restore(task);
            return Err(error);
        }
        let event_journal = event.map(|message| {
            let logs = self
                .workspace
                .tasks
                .iter()
                .filter(|task| crate::task_log::belongs(message, &task.id))
                .map(|task| {
                    (
                        task.id.clone(),
                        self.workspace.task_logs.get(&task.id).cloned(),
                    )
                })
                .collect::<Vec<_>>();
            (self.workspace.events.clone(), logs)
        });
        if let Some(event) = event {
            self.event(event.into());
        }
        self.sync_transient_indexes();
        if let Err(error) = self.save() {
            if let Some((events, logs)) = event_journal {
                self.workspace.events = events;
                for (id, log) in logs {
                    if let Some(log) = log {
                        self.workspace.task_logs.insert(id, log);
                    } else {
                        self.workspace.task_logs.remove(&id);
                    }
                }
            }
            // The task still exists because the operation only received `&mut Task`.
            let task = self
                .workspace
                .tasks
                .iter_mut()
                .find(|task| task.id == id)
                .expect("a task transition cannot remove its task");
            journal.restore(task);
            return Err(error);
        }
        Ok(())
    }

    /// Keep the task-derived AD and safe-discovery indexes consistent with the
    /// task list. Shared by the full and narrow transactional paths.
    fn sync_transient_indexes(&mut self) {
        self.workspace
            .ad_discoveries
            .retain(|id, _| self.workspace.tasks.iter().any(|t| &t.id == id));
        self.workspace
            .ad_assessments
            .retain(|id, _| self.workspace.tasks.iter().any(|t| &t.id == id));
        self.workspace
            .safe_scans
            .retain(|id, _| self.workspace.tasks.iter().any(|t| &t.id == id));
        for task in &self.workspace.tasks {
            if let Some(config) = &task.safe_discovery {
                self.workspace
                    .safe_scans
                    .insert(task.id.clone(), config.clone());
            }
        }
    }
}

/// Rollback copy for [`Store::change_task_transition_with_event`].
///
/// Only fields that a task state transition may touch are copied, unlike the
/// whole-workspace snapshot used by [`Store::change`].
struct TaskTransitionJournal {
    status: String,
    phase: String,
    finished_at: Option<u64>,
    scheduled_at: u64,
    checked: usize,
    error: Option<String>,
    append_mode: bool,
    nuclei_report: crate::nuclei::Report,
    passwords: Vec<String>,
}

impl TaskTransitionJournal {
    fn capture(task: &Task) -> Self {
        Self {
            status: task.status.clone(),
            phase: task.phase.clone(),
            finished_at: task.finished_at,
            scheduled_at: task.scheduled_at,
            checked: task.checked,
            error: task.error.clone(),
            append_mode: task.append_mode,
            nuclei_report: task.nuclei_report.clone(),
            passwords: task.audit.passwords.clone(),
        }
    }

    fn restore(self, task: &mut Task) {
        task.status = self.status;
        task.phase = self.phase;
        task.finished_at = self.finished_at;
        task.scheduled_at = self.scheduled_at;
        task.checked = self.checked;
        task.error = self.error;
        task.append_mode = self.append_mode;
        task.nuclei_report = self.nuclei_report;
        task.audit.passwords = self.passwords;
    }
}

/// Build a load-time quarantine record.
fn quarantine_entry(
    task_id: &str,
    location: &str,
    kind: &str,
    reason: &str,
    payload: &str,
) -> crate::model::QuarantineEntry {
    crate::model::QuarantineEntry {
        at: crate::store::now(),
        task_id: task_id.to_owned(),
        location: location.to_owned(),
        kind: kind.to_owned(),
        reason: reason.chars().take(512).collect(),
        payload: payload.to_owned(),
    }
}

/// Bounded JSON copy of a rejected value for manual recovery.
fn bounded_payload<T: serde::Serialize>(value: &T) -> String {
    const LIMIT: usize = 64 * 1024;
    let text = serde_json::to_string(value).unwrap_or_else(|_| "{}".into());
    if text.len() <= LIMIT {
        return text;
    }
    let mut end = LIMIT;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…(truncated at {LIMIT} bytes)", &text[..end])
}

#[cfg(test)]
mod workspace_lock_tests {
    use super::*;
    #[test]
    fn workspace_lock_releases_with_its_owner_even_if_a_fork_retains_the_description() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-lock-owner"));
        fs::create_dir_all(&directory).unwrap();
        let owner = lock_workspace(&directory).unwrap();
        let inherited = owner.0.try_clone().unwrap();
        assert!(lock_workspace(&directory).is_err());
        drop(owner);
        let replacement = lock_workspace(&directory).unwrap();
        drop(inherited);
        assert!(lock_workspace(&directory).is_err());
        drop(replacement);
        assert!(lock_workspace(&directory).is_ok());
        fs::remove_dir_all(directory).unwrap();
    }
}
