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
    nvd: Mirror,
    nuclei: nuclei::Runtime,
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

        let nvd = Mirror::new(root);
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
        });
        Ok(engine)
    }

    pub fn start_workers(self: &Arc<Self>) {
        let stores = self.stores.lock().expect("workspace map").clone();
        for store in stores.values() {
            crate::scanner::start_scheduler(store.clone());
            crate::operations_worker::start(store.clone());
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
        let store = open_workspace_store(&self.root, &entry, &self.nvd, &self.nuclei)?;
        crate::scanner::start_scheduler(store.clone());
        crate::operations_worker::start(store.clone());
        {
            let mut stores = self
                .stores
                .lock()
                .map_err(|_| "Workspace map lock failed")?;
            stores.insert(entry.id.clone(), store);
        }
        catalog.entries.push(entry.clone());
        save_catalog(&self.root, &catalog)?;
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
        {
            let stores = self
                .stores
                .lock()
                .map_err(|_| "Workspace map lock failed")?;
            let store = stores.get(id).ok_or("Workspace store is unavailable")?;
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            if db.has_active_scan() {
                return Err("Stop or finish scans in this workspace before deleting it".into());
            }
            // Ask scheduler/ops workers to exit before the directory is removed.
            db.request_shutdown();
        }
        catalog.entries.remove(index);
        if catalog.active_id == id {
            catalog.active_id = catalog.entries[0].id.clone();
        }
        save_catalog(&self.root, &catalog)?;
        drop(catalog);
        // Workers poll about once per second; give them a moment to observe shutdown.
        thread::sleep(Duration::from_millis(250));
        {
            let mut stores = self
                .stores
                .lock()
                .map_err(|_| "Workspace map lock failed")?;
            stores.remove(id);
        }
        let dir = self.root.join("workspaces").join(&entry.slug);
        if dir.exists() {
            fs::remove_dir_all(&dir).map_err(|e| format!("Remove workspace directory: {e}"))?;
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
}
