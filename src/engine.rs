// SPDX-License-Identifier: AGPL-3.0-only
//! Multi-workspace registry under `--data-dir` with shared NVD and Nuclei runtime.
use crate::{nuclei, nvd_mirror::Mirror, scanner::SharedStore, store::Store, store::now};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    fs::{self},
    io::Write,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, atomic::Ordering},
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
        for entry in &catalog.entries {
            let store = open_workspace_store(root, entry, &nvd, &nuclei)?;
            stores.insert(entry.id.clone(), store);
        }

        let engine = Arc::new(Self {
            root: root.to_path_buf(),
            catalog: Mutex::new(catalog),
            stores: Mutex::new(stores),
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
        let stores = self
            .stores
            .lock()
            .map_err(|_| "Workspace map lock failed")?;
        let mut entries = Vec::new();
        for entry in &catalog.entries {
            let (running, queued, paused) = stores
                .get(&entry.id)
                .and_then(|store| store.lock().ok())
                .map(|db| {
                    let mut running = 0usize;
                    let mut queued = 0usize;
                    let mut paused = 0usize;
                    for task in &db.workspace.tasks {
                        match task.status.as_str() {
                            "running" => running += 1,
                            "queued" => queued += 1,
                            "paused" => paused += 1,
                            _ => {}
                        }
                    }
                    (running, queued, paused)
                })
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
        let store = match open_workspace_store(&self.root, &entry, &self.nvd, &self.nuclei) {
            Ok(store) => store,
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
        catalog.active_id = id.into();
        save_catalog(&self.root, &catalog)?;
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
        {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            if let Some(reason) = Self::delete_block_reason(&db) {
                return Err(reason.into());
            }
            // Stop writers before the directory moves. The catalog commit is rolled
            // back when the files cannot be removed, so a failed delete stays usable.
            db.request_shutdown();
            if pending.exists() {
                db.shutting_down.store(false, Ordering::SeqCst);
                return Err(format!(
                    "A previous delete left {} in place; move it aside before retrying",
                    pending.display()
                ));
            }
            if dir.exists()
                && let Err(error) = fs::rename(&dir, &pending)
            {
                db.shutting_down.store(false, Ordering::SeqCst);
                return Err(format!("Prepare workspace removal: {error}"));
            }
            let mut next = catalog.clone();
            next.entries.remove(index);
            if next.active_id == id {
                next.active_id = next.entries[0].id.clone();
            }
            if let Err(error) = save_catalog(&self.root, &next) {
                if pending.exists() {
                    let _ = fs::rename(&pending, &dir);
                }
                db.shutting_down.store(false, Ordering::SeqCst);
                return Err(error);
            }
            *catalog = next;
        }
        drop(catalog);
        // Workers poll about once per second; give them a moment to observe shutdown.
        thread::sleep(Duration::from_millis(250));
        if pending.exists()
            && let Err(error) = fs::remove_dir_all(&pending)
        {
            let mut catalog = self
                .catalog
                .lock()
                .map_err(|_| "Workspace catalog lock failed")?;
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            if pending.exists() {
                let _ = fs::rename(&pending, &dir);
            }
            if let Err(restore) = save_catalog(&self.root, &previous) {
                return Err(format!(
                    "Remove workspace directory: {error}; catalog rollback failed: {restore}"
                ));
            }
            *catalog = previous;
            db.shutting_down.store(false, Ordering::SeqCst);
            return Err(format!(
                "Remove workspace directory: {error}; deletion was rolled back"
            ));
        }
        {
            let mut stores = self
                .stores
                .lock()
                .map_err(|_| "Workspace map lock failed")?;
            stores.remove(id);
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
) -> Result<SharedStore, String> {
    let dir = root.join("workspaces").join(&entry.slug);
    let store = Store::open_with(dir.as_path(), Some(nvd.clone()), Some(nuclei.clone()))?;
    Ok(Arc::new(Mutex::new(store)))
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
}
