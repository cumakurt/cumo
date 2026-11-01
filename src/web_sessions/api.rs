// SPDX-License-Identifier: AGPL-3.0-only
//! Resolve observations under the workspace lock; perform all remote work after release.
use super::*;
use crate::scanner::SharedStore;
use serde::Deserialize;
use serde_json::{Value, json};

pub fn observed_binding(
    db: &crate::store::Store,
    task_id: &str,
    asset_host: &str,
    port: u16,
    scheme: &str,
    root: &str,
) -> Result<Binding, String> {
    if db.is_shutting_down() {
        return Err("Workspace is shutting down".into());
    }
    let task = db
        .workspace
        .tasks
        .iter()
        .find(|task| task.id == task_id)
        .ok_or("Observed task not found")?;
    if ["queued", "running", "paused"].contains(&task.status.as_str()) {
        return Err("Session operations require a finished observed task".into());
    }
    let service = task
        .assets
        .iter()
        .find(|asset| asset.host == asset_host)
        .and_then(|asset| asset.services.iter().find(|s| s.port == port))
        .ok_or("Observed endpoint not found")?;
    if !["http", "https"].contains(&scheme) || !service.web_pages.iter().any(|p| p.scheme == scheme)
    {
        return Err("HTTP scheme was not observed on this endpoint".into());
    }
    if !task.http_proxy.is_empty() {
        return Err("Native session proxy transport is unavailable; no direct credential connection substituted".into());
    }
    let host = crate::targets::Target::parse(asset_host)?.host;
    let ip = service
        .fingerprint
        .resolved_address
        .as_deref()
        .unwrap_or(&host)
        .parse::<IpAddr>()
        .map_err(
            |_| "Session traffic requires an observed literal IP or pinned resolved address",
        )?;
    let binding = Binding {
        task_id: task_id.into(),
        asset_host: asset_host.into(),
        host,
        address: SocketAddr::new(ip, port),
        interface: task.network_interface.clone(),
        tls: scheme == "https",
        root: root.into(),
    };
    binding.validate()?;
    Ok(binding)
}
pub fn binding_live(store: &SharedStore, binding: &Binding) -> bool {
    store
        .lock()
        .ok()
        .and_then(|db| {
            if db.workspace.assurance.policy.enabled {
                return None;
            }
            observed_binding(
                &db,
                &binding.task_id,
                &binding.asset_host,
                binding.address.port(),
                if binding.tls { "https" } else { "http" },
                &binding.root,
            )
            .ok()
        })
        .is_some_and(|current| current.same_endpoint(binding))
}
/// Interactive recording spans several requests, so it cannot hold the detection busy gate.
/// Availability is checked before the renderer starts; the renderer itself is serialized by
/// the driver and every accepted command passes the same transport and scope gates as replay.
fn record(
    store: &SharedStore,
    registry: &Registry,
    operation: &str,
    body: &[u8],
) -> Result<Value, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Start {
        session: Create,
        start: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reference {
        id: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Sequenced {
        id: String,
        sequence: u64,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Command {
        id: String,
        sequence: u64,
        command: Value,
    }
    match operation {
        "start" => {
            let start: Start =
                serde_json::from_slice(body).map_err(|_| "Invalid recording start request")?;
            crate::detection_api::available(store)?;
            let binding = {
                let db = store.lock().map_err(|_| "Workspace lock failed")?;
                observed_binding(
                    &db,
                    &start.session.task_id,
                    &start.session.host,
                    start.session.port,
                    &start.session.scheme,
                    &start.session.root,
                )?
            };
            Ok(json!({
                "recording": registry.start_recording(binding, start.session, start.start)?
            }))
        }
        "view" => {
            let reference: Reference =
                serde_json::from_slice(body).map_err(|_| "Invalid recording reference request")?;
            reference_check(&reference.id)?;
            registry.recording_view(&reference.id)
        }
        "cancel" => {
            let reference: Reference =
                serde_json::from_slice(body).map_err(|_| "Invalid recording reference request")?;
            reference_check(&reference.id)?;
            Ok(json!({"recording": registry.recording_cancel(&reference.id)?}))
        }
        "replay" => {
            let reference: Reference =
                serde_json::from_slice(body).map_err(|_| "Invalid recording reference request")?;
            reference_check(&reference.id)?;
            crate::detection_api::available(store)?;
            let recording = registry.recording_replay(&reference.id)?;
            Ok(json!({
                "recording": recording,
                "session": registry.snapshot(&reference.id)?,
            }))
        }
        "finish" => {
            let sequenced: Sequenced =
                serde_json::from_slice(body).map_err(|_| "Invalid recording finish request")?;
            reference_check(&sequenced.id)?;
            Ok(json!({
                "recording": registry.recording_finish(&sequenced.id, sequenced.sequence)?
            }))
        }
        "command" => {
            let command: Command =
                serde_json::from_slice(body).map_err(|_| "Invalid recording command request")?;
            reference_check(&command.id)?;
            Ok(json!({
                "recording": registry.recording_command(
                    &command.id,
                    command.sequence,
                    command.command,
                )?
            }))
        }
        _ => Err("Session endpoint not found".into()),
    }
}
fn reference_check(id: &str) -> Result<(), String> {
    if id.is_empty() || id.len() > 100 {
        return Err("Invalid recording reference".into());
    }
    Ok(())
}
pub fn dispatch(
    store: &SharedStore,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Value, String> {
    let registry = store
        .lock()
        .map_err(|_| "Workspace lock failed")?
        .web_sessions
        .clone();
    if method == "GET" && path == "/api/native/web-sessions" {
        return Ok(json!({"sessions":registry.list()?}));
    }
    if method != "POST" || body.len() > 131072 {
        return Err("Use a session POST request of at most 128 KiB".into());
    }
    if let Some(operation) = path.strip_prefix("/api/native/web-sessions/record/") {
        return record(store, &registry, operation, body);
    }
    if path == "/api/native/web-sessions/create" {
        let input: Create =
            serde_json::from_slice(body).map_err(|_| "Invalid session creation request")?;
        input.validate()?;
        let _busy = crate::detection_api::begin(store)?;
        let binding = {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            observed_binding(
                &db,
                &input.task_id,
                &input.host,
                input.port,
                &input.scheme,
                &input.root,
            )?
        };
        let mut budget = if input.browser_login.is_some() {
            Budget::new(64, 2621440, 30)
        } else {
            Budget::new(16, 524288, 30)
        };
        let snapshot = registry.create(binding.clone(), input, &mut budget, &mut || {
            binding_live(store, &binding)
        })?;
        return Ok(
            json!({"session":snapshot,"network_requests":budget.requests,"bytes":budget.bytes,"unknown_bytes":budget.unknown_bytes}),
        );
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Reference {
        id: String,
    }
    let reference: Reference =
        serde_json::from_slice(body).map_err(|_| "Invalid session reference request")?;
    if reference.id.len() > 100 {
        return Err("Invalid session reference".into());
    }
    match path {
        "/api/native/web-sessions/revoke" => Ok(json!({"session":registry.revoke(&reference.id)?})),
        "/api/native/web-sessions/refresh" => {
            let _busy = crate::detection_api::begin(store)?;
            let binding = registry.binding(&reference.id)?;
            if !binding_live(store, &binding) {
                return Err(
                    "Observed endpoint or workspace policy changed; recreate session".into(),
                );
            }
            let mut budget = Budget::new(16, 524288, 30);
            let snapshot = registry.refresh(&reference.id, &mut budget, &mut || {
                binding_live(store, &binding)
            })?;
            Ok(
                json!({"session":snapshot,"network_requests":budget.requests,"bytes":budget.bytes,"unknown_bytes":budget.unknown_bytes}),
            )
        }
        _ => Err("Session endpoint not found".into()),
    }
}
