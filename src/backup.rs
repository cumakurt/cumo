// SPDX-License-Identifier: AGPL-3.0-only
//! Authenticated, local workspace recovery with explicit preview and rollback.
use crate::{model::Workspace, store::Store};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};
#[derive(Serialize, Deserialize)]
struct Snapshot {
    version: u32,
    workspace: Workspace,
    screenshots: BTreeMap<String, String>,
}
#[derive(Serialize, Default)]
pub struct Entry {
    pub id: String,
    pub bytes: u64,
    pub modified: u64,
}
pub fn read_secret(path: &str) -> Result<String, String> {
    let path = Path::new(path);
    if !path.is_absolute() {
        return Err("Key file must be an absolute local path".into());
    }
    let m = fs::symlink_metadata(path).map_err(|_| "Key file is unavailable")?;
    if !m.is_file() || m.len() > 4096 {
        return Err("Key file must be a regular file of at most 4096 bytes".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if m.permissions().mode() & 0o077 != 0 {
            return Err("Key file permissions must be 0600 or stricter".into());
        }
    }
    let value = fs::read_to_string(path).map_err(|_| "Cannot read key file")?;
    let value = value.trim_end_matches(['\r', '\n']).to_owned();
    if !(12..=1024).contains(&value.len()) {
        return Err("Key file must contain a 12–1024 byte passphrase".into());
    }
    Ok(value)
}
fn directory(db: &Store) -> Result<PathBuf, String> {
    let path = db.directory().join("backups");
    if let Ok(m) = fs::symlink_metadata(&path)
        && !m.is_dir()
    {
        return Err("Backup directory must not be a symlink".into());
    }
    fs::create_dir_all(&path).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    }
    Ok(path)
}
fn name_valid(name: &str) -> bool {
    name.starts_with("backup-")
        && name.ends_with(".cumo.enc")
        && name.len() < 120
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}
fn read_limited(path: &Path, max: usize) -> Result<Vec<u8>, String> {
    let m = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if !m.is_file() || m.len() > max as u64 {
        return Err("Invalid or oversized backup file".into());
    }
    let mut v = Vec::new();
    File::open(path)
        .and_then(|f| f.take(max as u64 + 1).read_to_end(&mut v))
        .map_err(|e| e.to_string())?;
    if v.len() > max {
        return Err("File limit exceeded".into());
    }
    Ok(v)
}
fn atomic(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let temp = path.with_extension("tmp");
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&temp).map_err(|e| e.to_string())?;
    let result = (|| {
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|e| e.to_string())?;
        fs::rename(&temp, path).map_err(|e| e.to_string())?;
        if let Some(parent) = path.parent() {
            File::open(parent)
                .and_then(|f| f.sync_all())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}
pub fn list(db: &Store) -> Result<Vec<Entry>, String> {
    let path = directory(db)?;
    let mut entries = Vec::new();
    for file in fs::read_dir(path).map_err(|e| e.to_string())? {
        let file = file.map_err(|e| e.to_string())?;
        let name = file.file_name().to_string_lossy().into_owned();
        if !name_valid(&name) {
            continue;
        }
        let m = fs::symlink_metadata(file.path()).map_err(|e| e.to_string())?;
        if !m.is_file() {
            continue;
        }
        let modified = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .unwrap_or_default();
        entries.push((
            modified,
            Entry {
                id: name,
                bytes: m.len(),
                modified: m
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0, |t| t.as_secs()),
            },
        ));
    }
    entries.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| b.1.id.cmp(&a.1.id)));
    Ok(entries.into_iter().map(|(_, entry)| entry).collect())
}
pub fn download(db: &Store, id: &str) -> Result<Vec<u8>, String> {
    if !name_valid(id) {
        return Err("Invalid backup name".into());
    }
    read_limited(
        &directory(db)?.join(id),
        crate::backup_crypto::MAX_BYTES + 52,
    )
}
pub fn create(db: &Store, pass: &str) -> Result<String, String> {
    let mut workspace = db.workspace.clone();
    for task in &mut workspace.tasks {
        task.audit.passwords.clear();
    }
    let mut screenshots = BTreeMap::new();
    let names = workspace
        .tasks
        .iter()
        .flat_map(|t| &t.assets)
        .flat_map(|a| &a.services)
        .flat_map(|service| service.screenshot_names())
        .collect::<std::collections::BTreeSet<_>>();
    let mut total = serde_json::to_vec(&workspace)
        .map_err(|e| e.to_string())?
        .len();
    for name in names {
        let bytes = db.read_screenshot(name)?;
        total = total.saturating_add(bytes.len() * 4 / 3 + 4);
        if total > crate::backup_crypto::MAX_BYTES {
            return Err(
                "Workspace and screenshots exceed the 64 MiB encrypted backup limit".into(),
            );
        }
        screenshots.insert(name.into(), crate::digest::base64_encode(&bytes));
    }
    let archive = serde_json::to_vec(&Snapshot {
        version: 1,
        workspace,
        screenshots,
    })
    .map_err(|e| e.to_string())?;
    let bytes = crate::backup_crypto::encrypt(&archive, pass)?;
    let id = format!("{}.cumo.enc", crate::operations::id("backup"));
    atomic(&directory(db)?.join(&id), &bytes)?;
    Ok(id)
}
pub fn upload(db: &Store, bytes: &[u8]) -> Result<String, String> {
    if bytes.len() < 52
        || bytes.len() > crate::backup_crypto::MAX_BYTES + 52
        || !bytes.starts_with(b"CUMOBK01")
    {
        return Err("Invalid encrypted backup upload".into());
    }
    let id = format!("{}.cumo.enc", crate::operations::id("backup"));
    atomic(&directory(db)?.join(&id), bytes)?;
    Ok(id)
}
fn decode(db: &Store, id: &str, pass: &str) -> Result<(Snapshot, Vec<u8>), String> {
    let bytes = download(db, id)?;
    let plain = crate::backup_crypto::decrypt(&bytes, pass)?;
    let snapshot: Snapshot =
        serde_json::from_slice(&plain).map_err(|e| format!("Invalid backup snapshot: {e}"))?;
    if snapshot.version != 1
        || snapshot.workspace.version != 1
        || snapshot.workspace.tasks.len() > 200
    {
        return Err("Unsupported backup version or task count".into());
    }
    crate::model::validate_persisted_settings(&snapshot.workspace.settings)?;
    crate::rules::validate(&snapshot.workspace.custom_rules)?;
    crate::auth::validate_stored_dictionaries(&snapshot.workspace.dictionary_overrides)?;
    crate::vuln_intel::validate(&snapshot.workspace.vulnerability_intel)?;
    crate::vuln_intel::validate_kev_ids(&snapshot.workspace.kev_ids)?;
    crate::operations::validate(&snapshot.workspace.operations)?;
    crate::assurance::validate(&snapshot.workspace.assurance)?;
    crate::detection::validate(&snapshot.workspace.detection)?;
    crate::ad::validate_reports(&snapshot.workspace.ad_reports)?;
    crate::ad_discovery::validate_jobs(&snapshot.workspace)?;
    crate::surface_api::validate_workspace(&snapshot.workspace)?;
    for (name, text) in &snapshot.screenshots {
        if !crate::web::safe_filename(name) {
            return Err("Invalid backup screenshot filename".into());
        }
        let bytes = crate::digest::base64_decode(text).ok_or("Invalid screenshot encoding")?;
        if bytes.len() > 5 * 1024 * 1024 || !bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            return Err("Invalid backup PNG".into());
        }
    }
    for t in &snapshot.workspace.tasks {
        crate::surface_api::validate_task(t)?;
        crate::advanced::validate(&t.advanced)?;
        crate::auth::validate(&t.audit)?;
        crate::rules::validate(&t.custom_rule_snapshot)?;
        crate::nuclei::validate_report(&t.nuclei_report)?;
        if let Some(c) = &t.nuclei {
            crate::nuclei::validate(c)?;
        }
        for a in &t.assets {
            crate::advanced::validate_report(&a.discovery)?;
            crate::targets::Target::parse(&a.host)?;
            for s in &a.services {
                crate::identification::validate_fingerprint(&s.fingerprint)?;
                crate::auth::validate_report(&s.audit)?;
                if !s.valid_desktop_captures() {
                    return Err("Invalid backup remote desktop capture".into());
                }
                if s.port == 0 {
                    return Err("Invalid backup service port".into());
                }
                for page in &s.web_pages {
                    if !crate::web::valid_page(page, &a.host, s.port) {
                        return Err("Invalid backup page".into());
                    }
                    if let Some(name) = &page.screenshot
                        && !snapshot.screenshots.contains_key(name)
                    {
                        return Err("Backup is missing a referenced screenshot".into());
                    }
                }
                if s.screenshot_names()
                    .any(|name| !snapshot.screenshots.contains_key(name))
                {
                    return Err("Backup is missing a referenced screenshot".into());
                }
            }
        }
    }
    Ok((snapshot, bytes))
}
pub fn preview(db: &Store, id: &str, pass: &str) -> Result<Value, String> {
    let (snapshot, bytes) = decode(db, id, pass)?;
    Ok(
        json!({"id":id,"sha256":crate::operations::hash(&bytes),"tasks":snapshot.workspace.tasks.len(),"current_tasks":db.workspace.tasks.len(),"screenshots":snapshot.screenshots.len(),"cases":snapshot.workspace.operations.cases.len(),"profiles":snapshot.workspace.operations.assets.len(),"monitors":snapshot.workspace.operations.monitors.len(),"integrity":"AES-256-GCM authentication verified","effect":"Replaces workspace after making an encrypted recovery checkpoint. Restored schedules, webhooks, SLA escalation and expected-state alerts are disabled. Current central scan policy is preserved."}),
    )
}
#[derive(Serialize, Deserialize)]
struct RestoreJournal {
    stage: String,
    previous: String,
    had_previous: bool,
    workspace: Workspace,
}
const JOURNAL: &str = ".cumo-restore.json";
fn sync_directory(path: &Path) -> Result<(), String> {
    File::open(path)
        .and_then(|f| f.sync_all())
        .map_err(|e| e.to_string())
}
/// Roll back an interrupted restore before the persisted workspace is opened.
pub fn recover_interrupted(directory: &Path) -> Result<(), String> {
    let journal = directory.join(JOURNAL);
    if !journal.exists() {
        return Ok(());
    }
    let record: RestoreJournal =
        serde_json::from_slice(&read_limited(&journal, crate::backup_crypto::MAX_BYTES)?)
            .map_err(|e| format!("Invalid restore recovery journal; preserve workspace: {e}"))?;
    for (name, prefix) in [
        (&record.stage, "restore-stage-"),
        (&record.previous, "restore-previous-"),
    ] {
        if !name.starts_with(prefix)
            || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        {
            return Err("Invalid restore recovery directory; preserve workspace".into());
        }
    }
    let current = directory.join("screenshots");
    let previous = directory.join(&record.previous);
    if previous.exists() {
        if current.exists() {
            fs::remove_dir_all(&current).map_err(|e| e.to_string())?;
        }
        fs::rename(&previous, &current).map_err(|e| e.to_string())?;
    } else if !record.had_previous && current.exists() {
        fs::remove_dir_all(&current).map_err(|e| e.to_string())?;
    }
    atomic(
        &directory.join("workspace.json"),
        &serde_json::to_vec_pretty(&record.workspace).map_err(|e| e.to_string())?,
    )?;
    let stage = directory.join(&record.stage);
    if stage.exists() {
        fs::remove_dir_all(stage).map_err(|e| e.to_string())?;
    }
    fs::remove_file(journal).map_err(|e| e.to_string())?;
    sync_directory(directory)
}
pub fn restore(db: &mut Store, id: &str, pass: &str, expected: &str) -> Result<Value, String> {
    if db.nuclei.running()
        || db.has_active_scan()
        || db
            .workspace
            .operations
            .verifications
            .iter()
            .any(|v| v.status == "running")
        || db
            .workspace
            .operations
            .deliveries
            .iter()
            .any(|d| d.status == "sending")
    {
        return Err("Stop scans and wait for operation workers before restoring".into());
    }
    let (mut snapshot, bytes) = decode(db, id, pass)?;
    if crate::operations::hash(&bytes) != expected {
        return Err("Backup changed; preview it again before restoring".into());
    }
    let recovery = create(db, pass)?;
    let stage = db.directory().join(crate::operations::id("restore-stage"));
    fs::create_dir(&stage).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&stage, fs::Permissions::from_mode(0o700))
            .map_err(|e| e.to_string())?;
    }
    let prepared = (|| {
        for (name, text) in &snapshot.screenshots {
            atomic(
                &stage.join(name),
                &crate::digest::base64_decode(text).ok_or("Invalid PNG")?,
            )?;
        }
        Ok::<_, String>(())
    })();
    if let Err(e) = prepared {
        let _ = fs::remove_dir_all(&stage);
        return Err(e);
    }
    for t in &mut snapshot.workspace.tasks {
        if ["running", "queued", "paused"].contains(&t.status.as_str()) {
            t.status = "interrupted".into();
        }
        if t.nuclei_report.status == "running" {
            t.nuclei_report.status = "interrupted".into();
        }
        t.audit.passwords.clear();
    }
    for feed in crate::detection::FEEDS {
        snapshot
            .workspace
            .detection
            .schedules
            .entry(feed.into())
            .or_default()
            .interval_hours = 0;
    }
    // A restored completed source task must not silently resume network follow-ups.
    for job in snapshot.workspace.ad_discoveries.values_mut() {
        if job.status != "completed" {
            job.status = "failed".into();
            job.error =
                Some("AD follow-up cancelled by restore; explicitly create a new discovery".into());
        }
        job.source_finished_at = snapshot
            .workspace
            .tasks
            .iter()
            .find(|t| t.id == job.task_id)
            .and_then(|t| t.finished_at);
    }
    for v in &mut snapshot.workspace.operations.verifications {
        if ["queued", "running"].contains(&v.status.as_str()) {
            v.status = "inconclusive".into();
            v.error =
                Some("Verification cancelled by restore; explicitly request a new check".into());
        }
    }
    for m in &mut snapshot.workspace.operations.monitors {
        m.enabled = false;
    }
    for h in &mut snapshot.workspace.operations.webhooks {
        h.enabled = false;
    }
    for d in &mut snapshot.workspace.operations.deliveries {
        if ["pending", "sending"].contains(&d.status.as_str()) {
            d.status = "cancelled".into();
        }
    }
    snapshot.workspace.operations.backup.enabled = false;
    snapshot.workspace.assurance.policy = db.workspace.assurance.policy.clone();
    snapshot.workspace.assurance.sla.enabled = false;
    for rule in &mut snapshot.workspace.assurance.baselines {
        rule.enabled = false;
    }
    let (screenshots, previous) = (
        db.directory().join("screenshots"),
        db.directory()
            .join(crate::operations::id("restore-previous")),
    );
    let had_previous = screenshots.exists();
    let mut original = db.workspace.clone();
    for task in &mut original.tasks {
        task.audit.passwords.clear();
    }
    // Custom dictionaries already belong to the owner-only persisted workspace. They
    // must survive rollback; transient task password lists above remain excluded.
    let journal = RestoreJournal {
        stage: stage.file_name().unwrap().to_string_lossy().into_owned(),
        previous: previous.file_name().unwrap().to_string_lossy().into_owned(),
        had_previous,
        workspace: original,
    };
    atomic(
        &db.directory().join(JOURNAL),
        &serde_json::to_vec(&journal).map_err(|e| e.to_string())?,
    )?;
    let old = db.workspace.clone();
    let replacement = (|| {
        if had_previous {
            fs::rename(&screenshots, &previous).map_err(|e| e.to_string())?;
        }
        fs::rename(&stage, &screenshots).map_err(|e| e.to_string())?;
        sync_directory(db.directory())?;
        db.web_sessions.revoke_all();
        db.workspace = snapshot.workspace;
        crate::operations::bootstrap(&mut db.workspace);
        db.event("Workspace restored from an authenticated encrypted backup; automatic operations disabled".into());
        db.save()?;
        // Removing the journal commits the replacement; old screenshots survive until sync.
        fs::remove_file(db.directory().join(JOURNAL)).map_err(|e| e.to_string())?;
        Ok::<_, String>(())
    })();
    if let Err(error) = replacement {
        db.workspace = old;
        recover_interrupted(db.directory())
            .map_err(|recovery| format!("Restore failed: {error}; recovery: {recovery}"))?;
        return Err(error);
    }
    sync_directory(db.directory())?;
    if had_previous {
        fs::remove_dir_all(previous).map_err(|e| {
            format!("Restored successfully; previous screenshot cleanup failed: {e}")
        })?;
    }
    Ok(json!({"ok":true,"recovery_checkpoint":recovery}))
}
pub fn retain(db: &Store, keep: usize) -> Result<(), String> {
    for entry in list(db)?.into_iter().skip(keep) {
        fs::remove_file(directory(db)?.join(entry.id)).map_err(|e| e.to_string())?;
    }
    Ok(())
}
