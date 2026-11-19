// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-workspace registry under `--data-dir` with shared NVD and Nuclei runtime.
use crate::{
    nuclei,
    nvd_mirror::Mirror,
    scanner::SharedStore,
    store::{ActivityCounters, Store, now},
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    thread,
    time::Duration,
};

const CATALOG_VERSION: u32 = 1;
const MAX_WORKSPACES: usize = 16;

#[derive(Clone, Serialize, Deserialize, Debug)]
pub struct WorkspaceEntry {
    pub id: String,
    pub name: String,
    pub slug: String,
    pub created_at: u64,
}

#[derive(Clone, Serialize, Deserialize, Debug)]
struct Catalog {
    version: u32,
    active_id: String,
    entries: Vec<WorkspaceEntry>,
}

pub struct Engine {
    root: PathBuf,
    catalog: Mutex<Catalog>,
    stores: Mutex<HashMap<String, SharedStore>>,
    /// Activity counters shared with each store. Kept outside `stores` so
    /// `list()` never has to lock a busy workspace.
    activity: Mutex<HashMap<String, Arc<ActivityCounters>>>,
    nvd: Mirror,
    nuclei: nuclei::Runtime,
    background_workers: std::sync::atomic::AtomicBool,
}

impl Engine {
    pub fn open(root: &Path) -> Result<Arc<Self>, String> {
        fs::create_dir_all(root).map_err(|e| format!("Create data directory: {e}"))?;
        migrate_legacy_layout(root)?;
        let catalog_path = root.join("workspaces.json");
        let catalog = if catalog_path.exists() {
            let bytes =
                fs::read(&catalog_path).map_err(|e| format!("Read workspaces.json: {e}"))?;
            let catalog: Catalog = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Invalid workspaces.json: {e}"))?;
            if catalog.version != CATALOG_VERSION {
                return Err("Unsupported workspaces catalog version".into());
            }
            if catalog.entries.is_empty() {
                return Err("workspaces.json has no entries".into());
            }
            if !catalog.entries.iter().any(|e| e.id == catalog.active_id) {
                return Err("workspaces.json active_id is missing".into());
            }
            catalog
        } else {
            let entry = WorkspaceEntry {
                id: new_id(),
                name: "Default".into(),
                slug: "default".into(),
                created_at: now(),
            };
            let dir = root.join("workspaces").join(&entry.slug);
            fs::create_dir_all(&dir).map_err(|e| format!("Create default workspace: {e}"))?;
            let catalog = Catalog {
                version: CATALOG_VERSION,
                active_id: entry.id.clone(),
                entries: vec![entry],
            };
            save_catalog(root, &catalog)?;
            catalog
        };

        let nvd = Mirror::application(root);
        let nuclei = nuclei::Runtime::default();
        let mut stores = HashMap::new();
        let mut activity = HashMap::new();
        for entry in &catalog.entries {
            let (store, counters) = open_workspace_store(root, entry, &nvd, &nuclei)?;
            stores.insert(entry.id.clone(), store);
            activity.insert(entry.id.clone(), counters);
        }
        let engine = Arc::new(Self {
            root: root.to_path_buf(),
            catalog: Mutex::new(catalog),
            stores: Mutex::new(stores),
            activity: Mutex::new(activity),
            nvd,
            nuclei,
            background_workers: std::sync::atomic::AtomicBool::new(false),
        });
        Ok(engine)
    }

    pub fn start_workers(self: &Arc<Self>) {
        self.background_workers
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let stores = self.stores.lock().expect("workspace map").clone();
        for store in stores.values() {
            crate::scanner::start_scheduler(store.clone());
            crate::operations_worker::start(store.clone());
            crate::detection::start(store.clone());
        }
    }

    pub fn nvd(&self) -> Mirror {
        self.nvd.clone()
    }

    pub fn resolve(
        &self,
        header_id: Option<&str>,
    ) -> Result<(WorkspaceEntry, SharedStore), String> {
        let catalog = self
            .catalog
            .lock()
            .map_err(|_| "Workspace catalog lock failed")?;
        let id = header_id
            .filter(|value| !value.is_empty())
            .unwrap_or(catalog.active_id.as_str());
        let entry = catalog
            .entries
            .iter()
            .find(|entry| entry.id == id)
            .cloned()
            .ok_or_else(|| "Workspace not found".to_string())?;
        drop(catalog);
        let stores = self
            .stores
            .lock()
            .map_err(|_| "Workspace map lock failed")?;
        let store = stores
            .get(&entry.id)
            .cloned()
            .ok_or_else(|| "Workspace store is unavailable".to_string())?;
        Ok((entry, store))
    }

    pub fn list(&self) -> Result<Value, String> {
        let catalog = self
            .catalog
            .lock()
            .map_err(|_| "Workspace catalog lock failed")?;
        let activity = self
            .activity
            .lock()
            .map_err(|_| "Workspace activity lock failed")?;
        let mut entries = Vec::new();
        for entry in &catalog.entries {
            // Read shared atomics only: a busy workspace must never block the
            // catalog listing. Missing counters (legacy/test stores) report zero.
            let (running, queued, paused) = activity
                .get(&entry.id)
                .map(|counters| counters.snapshot())
                .unwrap_or((0, 0, 0));
            entries.push(json!({
                "id": entry.id,
                "name": entry.name,
                "slug": entry.slug,
                "created_at": entry.created_at,
                "active": entry.id == catalog.active_id,
                "running": running,
                "queued": queued,
                "paused": paused,
            }));
        }
        Ok(json!({
            "active_id": catalog.active_id,
            "workspaces": entries,
            "max": MAX_WORKSPACES,
        }))
    }

    pub fn create(&self, name: &str) -> Result<Value, String> {
        let name = name.trim();
        if name.is_empty() || name.len() > 80 {
            return Err("Workspace name must be 1–80 characters".into());
        }
        let mut catalog = self
            .catalog
            .lock()
            .map_err(|_| "Workspace catalog lock failed")?;
        if catalog.entries.len() >= MAX_WORKSPACES {
            return Err(format!("At most {MAX_WORKSPACES} workspaces are allowed"));
        }
        let base = slugify(name);
        let mut slug = base.clone();
        let mut index = 2u32;
        while catalog.entries.iter().any(|entry| entry.slug == slug)
            || self.root.join("workspaces").join(&slug).exists()
        {
            slug = format!("{base}-{index}");
            index += 1;
            if index > 10_000 {
                return Err("Could not allocate a unique workspace directory".into());
            }
        }
        let entry = WorkspaceEntry {
            id: new_id(),
            name: name.into(),
            slug: slug.clone(),
            created_at: now(),
        };
        let dir = self.root.join("workspaces").join(&entry.slug);
        fs::create_dir_all(&dir).map_err(|e| format!("Create workspace directory: {e}"))?;
        let (store, counters) =
            match open_workspace_store(&self.root, &entry, &self.nvd, &self.nuclei) {
                Ok(opened) => opened,
                Err(error) => {
                    let _ = fs::remove_dir_all(&dir);
                    return Err(error);
                }
            };
        if self
            .background_workers
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            crate::scanner::start_scheduler(store.clone());
            crate::operations_worker::start(store.clone());
            crate::detection::start(store.clone());
        }
        {
            let mut stores = self
                .stores
                .lock()
                .map_err(|_| "Workspace map lock failed")?;
            stores.insert(entry.id.clone(), store);
            let mut activity = self
                .activity
                .lock()
                .map_err(|_| "Workspace activity lock failed")?;
            activity.insert(entry.id.clone(), counters);
        }
        catalog.entries.push(entry.clone());
        if let Err(error) = save_catalog(&self.root, &catalog) {
            catalog.entries.pop();
            {
                if let Ok(mut stores) = self.stores.lock()
                    && let Some(store) = stores.remove(&entry.id)
                    && let Ok(db) = store.lock()
                {
                    db.request_shutdown();
                }
                if let Ok(mut activity) = self.activity.lock() {
                    activity.remove(&entry.id);
                }
            }
            let _ = fs::remove_dir_all(&dir);
            return Err(error);
        }
        Ok(json!({"id": entry.id, "name": entry.name, "slug": entry.slug}))
    }

    pub fn select(&self, id: &str) -> Result<Value, String> {
        let mut catalog = self
            .catalog
            .lock()
            .map_err(|_| "Workspace catalog lock failed")?;
        if !catalog.entries.iter().any(|entry| entry.id == id) {
            return Err("Workspace not found".into());
        }
        let mut next = catalog.clone();
        next.active_id = id.into();
        save_catalog(&self.root, &next)?;
        *catalog = next;
        Ok(json!({"ok": true, "active_id": id}))
    }

    fn delete_block_reason(db: &crate::store::Store) -> Option<&'static str> {
        if db.has_active_scan() {
            return Some("Stop or finish scans in this workspace before deleting it");
        }
        if db.nuclei.running() {
            return Some("Wait for Nuclei to finish in this workspace before deleting it");
        }
        if db
            .workspace
            .operations
            .verifications
            .iter()
            .any(|v| matches!(v.status.as_str(), "queued" | "running"))
        {
            return Some("Wait for verification jobs to finish before deleting this workspace");
        }
        if db
            .workspace
            .operations
            .deliveries
            .iter()
            .any(|d| d.status == "sending")
        {
            return Some("Wait for webhook deliveries to finish before deleting this workspace");
        }
        None
    }

    pub fn delete(&self, id: &str) -> Result<Value, String> {
        let mut catalog = self
            .catalog
            .lock()
            .map_err(|_| "Workspace catalog lock failed")?;
        if catalog.entries.len() <= 1 {
            return Err("The last workspace cannot be deleted".into());
        }
        let index = catalog
            .entries
            .iter()
            .position(|entry| entry.id == id)
            .ok_or("Workspace not found")?;
        let entry = catalog.entries[index].clone();
        let dir = self.root.join("workspaces").join(&entry.slug);
        let pending = self
            .root
            .join("workspaces")
            .join(format!("{}.deleting", entry.slug));
        let store = {
            let stores = self
                .stores
                .lock()
                .map_err(|_| "Workspace map lock failed")?;
            stores
                .get(id)
                .cloned()
                .ok_or("Workspace store is unavailable")?
        };
        let previous = catalog.clone();
        // Reversible preflight: pause persistence and move the directory aside
        // before any irreversible runtime shutdown. Every failure up to the
        // removal attempt can restore both the catalog and the writer state.
        {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            if let Some(reason) = Self::delete_block_reason(&db) {
                return Err(reason.into());
            }
            if pending.exists() {
                return Err(format!(
                    "A previous delete left {} in place; move it aside before retrying",
                    pending.display()
                ));
            }
            db.pause_persistence()?;
            if dir.exists()
                && let Err(error) = fs::rename(&dir, &pending)
            {
                db.resume_persistence();
                return Err(format!("Prepare workspace removal: {error}"));
            }
            let mut next = catalog.clone();
            next.entries.remove(index);
            if next.active_id == id {
                next.active_id = next.entries[0].id.clone();
            }
            if let Err(error) = save_catalog(&self.root, &next) {
                db.resume_persistence();
                if pending.exists()
                    && let Err(restore) = fs::rename(&pending, &dir)
                {
                    return Err(format!("{error}; restore workspace directory: {restore}"));
                }
                return Err(error);
            }
            *catalog = next;
        }
        // Keep the catalog transaction exclusive until removal either commits or
        // rolls back. Otherwise restoring `previous` can erase a workspace that
        // another request created (or undo its selection) during filesystem I/O.
        #[cfg(test)]
        test_hooks::before_removal();
        // The directory removal is the first irreversible step. If it fails the
        // catalog and directory are restored so the workspace stays usable.
        if pending.exists()
            && let Err(error) = fs::remove_dir_all(&pending)
        {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            let restore_error = if pending.exists() {
                fs::rename(&pending, &dir).err().map(|e| e.to_string())
            } else {
                None
            };
            if let Some(restore) = restore_error {
                // The catalog entry stays removed: it must not point at a missing
                // directory. The runtime cannot be reconstructed reliably here.
                db.request_shutdown();
                drop(db);
                drop(catalog);
                if let Ok(mut stores) = self.stores.lock() {
                    stores.remove(id);
                }
                if let Ok(mut activity) = self.activity.lock() {
                    activity.remove(id);
                }
                return Err(format!(
                    "Remove workspace directory: {error}; deletion is committed but the original directory could not be restored: {restore}"
                ));
            }
            db.resume_persistence();
            if let Err(restore) = save_catalog(&self.root, &previous) {
                return Err(format!(
                    "Remove workspace directory: {error}; catalog rollback failed: {restore}"
                ));
            }
            *catalog = previous;
            return Err(format!(
                "Remove workspace directory: {error}; deletion was rolled back"
            ));
        }
        drop(catalog);
        // Commit: stop workers and remove any path a straggling worker recreated.
        {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            db.request_shutdown();
        }
        thread::sleep(Duration::from_millis(250));
        if pending.exists()
            && let Err(error) = fs::remove_dir_all(&pending)
        {
            if let Ok(mut stores) = self.stores.lock() {
                stores.remove(id);
            }
            if let Ok(mut activity) = self.activity.lock() {
                activity.remove(id);
            }
            return Err(format!(
                "Workspace deletion is committed but leftover files could not be removed: {error}; remove {} manually",
                pending.display()
            ));
        }
        {
            let mut stores = self
                .stores
                .lock()
                .map_err(|_| "Workspace map lock failed")?;
            stores.remove(id);
            if let Ok(mut activity) = self.activity.lock() {
                activity.remove(id);
            }
        }
        Ok(
            json!({"ok": true, "active_id": self.catalog.lock().map_err(|_| "Workspace catalog lock failed")?.active_id}),
        )
    }
}

fn open_workspace_store(
    root: &Path,
    entry: &WorkspaceEntry,
    nvd: &Mirror,
    nuclei: &nuclei::Runtime,
) -> Result<(SharedStore, Arc<ActivityCounters>), String> {
    let directory = root.join("workspaces").join(&entry.slug);
    let pending = root
        .join("workspaces")
        .join(format!("{}.deleting", entry.slug));
    // A delete that was interrupted between "rename aside" and "update catalog"
    // leaves the catalog pointing at a missing directory. Without this, opening the
    // workspace created an empty one and the real data stayed orphaned in
    // `<slug>.deleting`, so the operator saw a working but silently emptied
    // inventory. Finish the interrupted delete check before creating anything.
    if !directory.exists() {
        if pending.is_dir() {
            fs::rename(&pending, &directory).map_err(|error| {
                format!(
                    "Workspace '{}' was left mid-delete ({}); restore it: {error}",
                    entry.name,
                    pending.display()
                )
            })?;
            eprintln!(
                "Workspace '{}': restored an interrupted delete from {}",
                entry.name,
                pending.display()
            );
        } else {
            // A known workspace whose directory is gone is data loss, not a fresh
            // workspace. Refuse loudly instead of silently starting empty; the
            // catalog only reaches this point for workspaces that already existed.
            return Err(format!(
                "Workspace '{}' has no data directory at {}; restore a backup before starting Cumo",
                entry.name,
                directory.display()
            ));
        }
    }
    let store = Store::open_with(directory.as_path(), Some(nvd.clone()), Some(nuclei.clone()))?;
    let counters = store.activity.clone();
    Ok((Arc::new(Mutex::new(store)), counters))
}

#[cfg(test)]
mod test_hooks {
    // Keep the probe local to the deleting thread so parallel engine tests cannot
    // consume another test's callback.
    std::thread_local! {
        pub(super) static BEFORE_REMOVAL: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
            const { std::cell::RefCell::new(None) };
    }

    pub(super) fn before_removal() {
        if let Some(probe) = BEFORE_REMOVAL.with(|probe| probe.borrow_mut().take()) {
            probe();
        }
    }
}

fn save_catalog(root: &Path, catalog: &Catalog) -> Result<(), String> {
    let path = root.join("workspaces.json");
    let temporary = root.join("workspaces.json.tmp");
    let bytes =
        serde_json::to_vec_pretty(catalog).map_err(|e| format!("Serialize catalog: {e}"))?;
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|e| format!("Open workspaces catalog: {e}"))?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|e| format!("Write workspaces catalog: {e}"))?;
    fs::rename(&temporary, &path).map_err(|e| format!("Commit workspaces catalog: {e}"))?;
    Ok(())
}

fn migrate_legacy_layout(root: &Path) -> Result<(), String> {
    let legacy = root.join("workspace.json");
    let catalog_path = root.join("workspaces.json");
    if catalog_path.exists() || !legacy.exists() {
        return Ok(());
    }
    let target = root.join("workspaces").join("default");
    fs::create_dir_all(&target).map_err(|e| format!("Create migrated workspace: {e}"))?;
    let dest_json = target.join("workspace.json");
    if !dest_json.exists() {
        fs::rename(&legacy, &dest_json).map_err(|e| format!("Move legacy workspace.json: {e}"))?;
    }
    let legacy_shots = root.join("screenshots");
    let dest_shots = target.join("screenshots");
    if legacy_shots.exists() && !dest_shots.exists() {
        fs::rename(&legacy_shots, &dest_shots)
            .map_err(|e| format!("Move legacy screenshots: {e}"))?;
    }
    let legacy_lock = root.join(".cumo.lock");
    let _ = fs::remove_file(legacy_lock);
    let entry = WorkspaceEntry {
        id: new_id(),
        name: "Default".into(),
        slug: "default".into(),
        created_at: now(),
    };
    let catalog = Catalog {
        version: CATALOG_VERSION,
        active_id: entry.id.clone(),
        entries: vec![entry],
    };
    save_catalog(root, &catalog)?;
    Ok(())
}

fn slugify(name: &str) -> String {
    let mut slug = name
        .chars()
        .map(|ch| {
            if ch.is_ascii_alphanumeric() {
                ch.to_ascii_lowercase()
            } else {
                '-'
            }
        })
        .collect::<String>();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    let slug = slug.trim_matches('-').to_owned();
    if slug.is_empty() {
        "workspace".into()
    } else {
        slug.chars().take(48).collect()
    }
}

fn new_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("ws-{nanos}-{}", std::process::id())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_rollback_serializes_concurrent_catalog_mutations() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(crate::operations::id("cumo-delete-catalog-race"));
        let engine = Engine::open(&root).unwrap();
        let candidate = engine.create("Failed removal candidate").unwrap();
        let id = candidate["id"].as_str().unwrap();
        let directory = root
            .join("workspaces")
            .join(candidate["slug"].as_str().unwrap());
        fs::write(directory.join("keep.txt"), b"preserved").unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o555)).unwrap();
        let (begin, ready) = std::sync::mpsc::channel();
        let (started, waiting) = std::sync::mpsc::channel();
        let hook_engine = engine.clone();
        test_hooks::BEFORE_REMOVAL.with(|probe| {
            *probe.borrow_mut() = Some(Box::new(move || {
                // This exact point used to release the catalog before a failed
                // removal could replace it with an earlier whole-catalog copy.
                assert!(
                    matches!(
                        hook_engine.catalog.try_lock(),
                        Err(std::sync::TryLockError::WouldBlock)
                    ),
                    "concurrent catalog writes must wait until deletion can no longer roll back"
                );
                begin.send(()).unwrap();
                waiting.recv_timeout(Duration::from_secs(5)).unwrap();
            }));
        });
        let worker_engine = engine.clone();
        let worker = thread::spawn(move || {
            ready.recv_timeout(Duration::from_secs(5)).unwrap();
            started.send(()).unwrap();
            let created = worker_engine.create("Concurrent workspace").unwrap();
            worker_engine
                .select(created["id"].as_str().unwrap())
                .unwrap();
            created
        });
        let error = engine.delete(id).unwrap_err();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        let created = worker.join().unwrap();
        assert!(error.contains("rolled back"), "{error}");
        assert_eq!(fs::read(directory.join("keep.txt")).unwrap(), b"preserved");
        assert_eq!(
            engine.list().unwrap()["workspaces"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            engine.resolve(None).unwrap().0.id,
            created["id"].as_str().unwrap()
        );
        drop(engine);
        let engine = Engine::open(&root).unwrap();
        assert_eq!(
            engine.list().unwrap()["workspaces"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
        assert_eq!(
            engine.resolve(None).unwrap().0.id,
            created["id"].as_str().unwrap()
        );
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_selection_preserves_the_active_workspace_in_memory_and_on_disk() {
        let root = std::env::temp_dir().join(crate::operations::id("cumo-select-rollback"));
        let engine = Engine::open(&root).unwrap();
        let original = engine.list().unwrap()["active_id"]
            .as_str()
            .unwrap()
            .to_owned();
        let created = engine.create("Selection candidate").unwrap();
        let id = created["id"].as_str().unwrap();
        fs::create_dir(root.join("workspaces.json.tmp")).unwrap();

        assert!(engine.select(id).is_err());
        assert_eq!(engine.list().unwrap()["active_id"], original);
        assert_eq!(engine.resolve(None).unwrap().0.id, original);
        let persisted: Catalog =
            serde_json::from_slice(&fs::read(root.join("workspaces.json")).unwrap()).unwrap();
        assert_eq!(persisted.active_id, original);

        fs::remove_dir(root.join("workspaces.json.tmp")).unwrap();
        engine.select(id).unwrap();
        assert_eq!(engine.resolve(None).unwrap().0.id, id);
        drop(engine);
        let engine = Engine::open(&root).unwrap();
        assert_eq!(engine.resolve(None).unwrap().0.id, id);
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_deletion_does_not_disable_later_persistence() {
        let root = std::env::temp_dir().join(crate::operations::id("cumo-delete-persistence"));
        let engine = Engine::open(&root).unwrap();
        let created = engine.create("Persistence after failed delete").unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        let slug = engine.list().unwrap()["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap()["slug"]
            .as_str()
            .unwrap()
            .to_owned();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let template: crate::model::Task =
            serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        let store = engine.resolve(Some(&id)).unwrap().1;
        let task = |task_id: &str| {
            let mut task = template.clone();
            task.id = task_id.into();
            task.status = "stopped".into();
            task
        };
        store
            .lock()
            .unwrap()
            .change(|db| {
                db.workspace.tasks.push(task("first"));
                Ok(())
            })
            .unwrap();
        fs::write(
            root.join("workspaces").join(format!("{slug}.deleting")),
            b"pending",
        )
        .unwrap();
        assert!(engine.delete(&id).is_err());
        store
            .lock()
            .unwrap()
            .change(|db| {
                db.workspace.tasks.push(task("second"));
                Ok(())
            })
            .unwrap();
        drop(store);
        drop(engine);
        // A rejected deletion must leave a writer that still commits new mutations.
        let engine = Engine::open(&root).unwrap();
        let reopened = engine.resolve(Some(&id)).unwrap().1;
        assert!(
            reopened
                .lock()
                .unwrap()
                .workspace
                .tasks
                .iter()
                .any(|task| task.id == "second"),
            "a mutation after a recoverable deletion failure must reach disk"
        );
        drop(reopened);
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn failed_catalog_commit_does_not_remove_or_shutdown_a_workspace() {
        let root = std::env::temp_dir().join(crate::operations::id("cumo-delete-rollback"));
        let engine = Engine::open(&root).unwrap();
        let created = engine.create("Retained fixture").unwrap();
        let id = created["id"].as_str().unwrap();
        fs::create_dir(root.join("workspaces.json.tmp")).unwrap();
        assert!(engine.delete(id).is_err());
        assert_eq!(
            engine.list().unwrap()["workspaces"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(
            !engine
                .resolve(Some(id))
                .unwrap()
                .1
                .lock()
                .unwrap()
                .is_shutting_down()
        );
        fs::remove_dir(root.join("workspaces.json.tmp")).unwrap();
        engine.select(id).unwrap();
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn delete_rolls_back_when_the_workspace_directory_cannot_be_removed() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(crate::operations::id("cumo-delete-dir"));
        let engine = Engine::open(&root).unwrap();
        let created = engine.create("Kept after failed delete").unwrap();
        let id = created["id"].as_str().unwrap();
        let slug = engine.list().unwrap()["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap()["slug"]
            .as_str()
            .unwrap()
            .to_owned();
        let workspace_dir = root.join("workspaces").join(&slug);
        fs::write(workspace_dir.join("keep.txt"), b"keep").unwrap();
        // Non-writable so removal fails before any child is unlinked.
        fs::set_permissions(&workspace_dir, fs::Permissions::from_mode(0o555)).unwrap();
        let error = engine.delete(id).unwrap_err();
        fs::set_permissions(&workspace_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(error.contains("rolled back"), "{error}");
        assert_eq!(fs::read(workspace_dir.join("keep.txt")).unwrap(), b"keep");
        assert!(
            !root
                .join("workspaces")
                .join(format!("{slug}.deleting"))
                .exists()
        );
        assert_eq!(
            engine.list().unwrap()["workspaces"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(
            !engine
                .resolve(Some(id))
                .unwrap()
                .1
                .lock()
                .unwrap()
                .is_shutting_down()
        );
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn interrupted_delete_restores_the_workspace_instead_of_opening_it_empty() {
        let root = std::env::temp_dir().join(crate::operations::id("cumo-interrupted-delete"));
        let engine = Engine::open(&root).unwrap();
        let created = engine.create("Interrupted").unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        let slug = engine.list().unwrap()["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap()["slug"]
            .as_str()
            .unwrap()
            .to_owned();
        let store = engine.resolve(Some(&id)).unwrap().1;
        store
            .lock()
            .unwrap()
            .change(|db| {
                let sample: serde_json::Value =
                    serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
                let mut survivor: crate::model::Task =
                    serde_json::from_value(sample["tasks"][0].clone()).unwrap();
                survivor.id = "survivor".into();
                survivor.name = "Survivor".into();
                db.workspace.tasks.push(survivor);
                Ok(())
            })
            .unwrap();
        // The workspace file lock is held for the life of the store, so release
        // both handles before simulating a restart.
        drop(store);
        drop(engine);

        // Simulate a crash after the directory was renamed aside but before the
        // catalog was updated: the entry still exists, the directory does not.
        let workspaces = root.join("workspaces");
        fs::rename(
            workspaces.join(&slug),
            workspaces.join(format!("{slug}.deleting")),
        )
        .unwrap();

        let reopened = Engine::open(&root).unwrap();
        let data = reopened
            .resolve(Some(&id))
            .unwrap()
            .1
            .lock()
            .unwrap()
            .workspace
            .tasks
            .iter()
            .map(|task| task.id.clone())
            .collect::<Vec<_>>();
        assert_eq!(
            data,
            vec!["survivor".to_owned()],
            "an interrupted delete must restore the data, never open an empty workspace"
        );
        assert!(!workspaces.join(format!("{slug}.deleting")).exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn missing_workspace_data_is_a_startup_error_not_a_silent_empty_workspace() {
        let root = std::env::temp_dir().join(crate::operations::id("cumo-missing-data"));
        let engine = Engine::open(&root).unwrap();
        let created = engine.create("Lost").unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        let slug = engine.list().unwrap()["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap()["slug"]
            .as_str()
            .unwrap()
            .to_owned();
        drop(engine);
        fs::remove_dir_all(root.join("workspaces").join(&slug)).unwrap();

        let error = Engine::open(&root).err().expect("must refuse to start");
        assert!(
            error.contains("no data directory"),
            "unexpected error: {error}"
        );
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn delete_does_not_commit_when_removal_cannot_start() {
        let root = std::env::temp_dir().join(crate::operations::id("cumo-delete-pending"));
        let engine = Engine::open(&root).unwrap();
        let created = engine.create("Blocked rename").unwrap();
        let id = created["id"].as_str().unwrap();
        let slug = engine.list().unwrap()["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap()["slug"]
            .as_str()
            .unwrap()
            .to_owned();
        fs::write(
            root.join("workspaces").join(format!("{slug}.deleting")),
            b"pending",
        )
        .unwrap();
        assert!(engine.delete(id).is_err());
        assert!(root.join("workspaces").join(&slug).is_dir());
        assert_eq!(
            engine.list().unwrap()["workspaces"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        assert!(
            !engine
                .resolve(Some(id))
                .unwrap()
                .1
                .lock()
                .unwrap()
                .is_shutting_down()
        );
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn legacy_workspace_migrates_and_create_select_delete_work() {
        let root = std::env::temp_dir().join(format!("cumo-engine-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("workspace.json"),
            br#"{"version":1,"settings":{"timeout_ms":600,"workers":16,"theme":"light"},"tasks":[],"events":[]}"#,
        )
        .unwrap();
        fs::create_dir_all(root.join("screenshots")).unwrap();
        fs::write(root.join("screenshots/keep.png"), b"png").unwrap();
        let engine = Engine::open(&root).unwrap();
        assert!(!root.join("workspace.json").exists());
        assert!(root.join("workspaces/default/workspace.json").exists());
        assert!(
            root.join("workspaces/default/screenshots/keep.png")
                .exists()
        );
        let listed = engine.list().unwrap();
        assert_eq!(listed["workspaces"].as_array().unwrap().len(), 1);
        let created = engine.create("Lab network").unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        engine.select(&id).unwrap();
        assert_eq!(engine.list().unwrap()["active_id"], id);
        let second = engine.create("Second").unwrap();
        engine.delete(second["id"].as_str().unwrap()).unwrap();
        assert_eq!(
            engine.list().unwrap()["workspaces"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn create_rolls_back_when_catalog_save_fails() {
        let root = std::env::temp_dir().join(format!(
            "cumo-engine-rollback-{}-{}",
            std::process::id(),
            now()
        ));
        let _ = fs::remove_dir_all(&root);
        let engine = Engine::open(&root).unwrap();
        let catalog = root.join("workspaces.json");
        fs::remove_file(&catalog).unwrap();
        // A directory at the catalog path makes atomic save fail.
        fs::create_dir(&catalog).unwrap();
        let before = engine.list().unwrap()["workspaces"]
            .as_array()
            .unwrap()
            .len();
        let error = engine.create("Orphan candidate").unwrap_err();
        assert!(error.to_lowercase().contains("catalog") || error.contains("workspaces"));
        assert_eq!(
            engine.list().unwrap()["workspaces"]
                .as_array()
                .unwrap()
                .len(),
            before
        );
        assert!(!root.join("workspaces/orphan-candidate").exists());
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn delete_rejects_active_verification_and_sending_delivery() {
        use crate::operations::{Delivery, Verification};
        // Gate logic is checked on an isolated store so the ops worker cannot reclaim
        // injected running/sending rows before delete observes them.
        let directory = std::env::temp_dir().join(format!(
            "cumo-engine-delete-gate-{}-{}",
            std::process::id(),
            now()
        ));
        let _ = fs::remove_dir_all(&directory);
        let mut store = crate::store::Store::open(&directory).unwrap();
        store.workspace.operations.verifications.push(Verification {
            id: "v1".into(),
            status: "queued".into(),
            ..Default::default()
        });
        assert!(
            Engine::delete_block_reason(&store)
                .unwrap()
                .contains("verification")
        );
        store.workspace.operations.verifications.clear();
        store.workspace.operations.deliveries.push(Delivery {
            id: "d1".into(),
            status: "sending".into(),
            ..Default::default()
        });
        assert!(
            Engine::delete_block_reason(&store)
                .unwrap()
                .contains("webhook")
        );
        store.workspace.operations.deliveries.clear();
        assert!(Engine::delete_block_reason(&store).is_none());

        // Integration path: queued verification is not reclaimed by the ops worker.
        let root = std::env::temp_dir().join(format!(
            "cumo-engine-delete-int-{}-{}",
            std::process::id(),
            now()
        ));
        let _ = fs::remove_dir_all(&root);
        let engine = Engine::open(&root).unwrap();
        let created = engine.create("Ops busy").unwrap();
        let id = created["id"].as_str().unwrap().to_owned();
        {
            let (_, shared) = engine.resolve(Some(&id)).unwrap();
            let mut db = shared.lock().unwrap();
            db.workspace.operations.verifications.push(Verification {
                id: "v-queued".into(),
                status: "queued".into(),
                ..Default::default()
            });
        }
        assert!(engine.delete(&id).unwrap_err().contains("verification"));
        {
            let (_, shared) = engine.resolve(Some(&id)).unwrap();
            let mut db = shared.lock().unwrap();
            db.workspace.operations.verifications.clear();
        }
        engine.delete(&id).unwrap();
        let _ = fs::remove_dir_all(&root);
        let _ = fs::remove_dir_all(&directory);
    }

    fn activity_counts(listed: &Value, id: &str) -> (u64, u64, u64) {
        let entry = listed["workspaces"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .expect("workspace entry");
        (
            entry["running"].as_u64().unwrap(),
            entry["queued"].as_u64().unwrap(),
            entry["paused"].as_u64().unwrap(),
        )
    }

    #[test]
    fn workspace_activity_counts_follow_committed_status_without_locking_the_store() {
        let root = std::env::temp_dir().join(crate::operations::id("cumo-engine-activity"));
        let engine = Engine::open(&root).unwrap();
        let (entry, store) = engine.resolve(None).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut template: crate::model::Task =
            serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        template.id = "activity-fixture".into();
        template.status = "running".into();
        store
            .lock()
            .unwrap()
            .change(|db| {
                db.workspace.tasks.push(template);
                Ok(())
            })
            .unwrap();
        assert_eq!(
            activity_counts(&engine.list().unwrap(), &entry.id),
            (1, 0, 0)
        );
        let set_status = |status: &str| {
            store
                .lock()
                .unwrap()
                .change(|db| {
                    db.workspace
                        .tasks
                        .iter_mut()
                        .find(|task| task.id == "activity-fixture")
                        .unwrap()
                        .status = status.into();
                    Ok(())
                })
                .unwrap();
        };
        set_status("paused");
        assert_eq!(
            activity_counts(&engine.list().unwrap(), &entry.id),
            (0, 0, 1)
        );
        set_status("queued");
        assert_eq!(
            activity_counts(&engine.list().unwrap(), &entry.id),
            (0, 1, 0)
        );
        set_status("stopped");
        assert_eq!(
            activity_counts(&engine.list().unwrap(), &entry.id),
            (0, 0, 0)
        );

        // A locked store must not block listing: counters are read from atomics.
        set_status("running");
        let guard = store.lock().unwrap();
        let listing_engine = engine.clone();
        let workspace_id = entry.id.clone();
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            sender.send(listing_engine.list()).unwrap();
        });
        let reply = receiver
            .recv_timeout(Duration::from_secs(2))
            .expect("Engine::list must not wait for a locked workspace");
        drop(guard);
        worker.join().unwrap();
        assert_eq!(activity_counts(&reply.unwrap(), &workspace_id), (1, 0, 0));

        drop(store);
        drop(engine);
        fs::remove_dir_all(root).unwrap();
    }
}
