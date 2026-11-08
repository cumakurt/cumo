// SPDX-License-Identifier: AGPL-3.0-only
//! Safe scope preview and task creation, sharing the standard scanner lifecycle.
use crate::{
    model::{NewTask, task_endpoints},
    safe_scan::Config,
    scanner::SharedStore,
};
use serde::Deserialize;
use serde_json::{Value, json};
pub fn validate_workspace(w: &crate::model::Workspace) -> Result<(), String> {
    if w.safe_scans.len() > 200 {
        return Err("Safe scan profile limit exceeded".into());
    }
    if w.tasks.iter().any(|task| {
        task.assets.iter().any(|asset| {
            asset
                .services
                .iter()
                .any(|service| service.web_pages.len() > crate::web::MAX_WEB_PAGES)
        })
    }) {
        return Err("A service contains more web endpoints than the supported limit".into());
    }
    if w.tasks.iter().any(|t| {
        t.safe_discovery
            .as_ref()
            .is_some_and(|config| w.safe_scans.get(&t.id) != Some(config))
    }) {
        return Err("Safe task snapshot is missing its persisted profile index".into());
    }
    for (id, config) in &w.safe_scans {
        crate::safe_scan::validate(config)?;
        if !w
            .tasks
            .iter()
            .any(|t| &t.id == id && t.safe_discovery.as_ref() == Some(config))
        {
            return Err("Safe scan profile differs from its task snapshot".into());
        }
    }
    Ok(())
}
pub fn validate_task(task: &crate::model::Task) -> Result<(), String> {
    if let Some(config) = &task.safe_discovery {
        let request: NewTask = serde_json::from_value(json!({
            "name":task.name,"targets":task.targets,"exclusions":task.exclusions,
            "ports":task.ports,"nuclei":task.nuclei.is_some(),"advanced":task.advanced,
            "audit":task.audit,"safe_discovery":config
        }))
        .map_err(|_| "Invalid safe task snapshot")?;
        validate_new(&request, config)?;
    }
    Ok(())
}
pub fn validate_new(r: &NewTask, config: &Config) -> Result<(), String> {
    crate::safe_scan::validate(config)?;
    let (hosts, ports) = task_endpoints(r)?;
    if hosts.len() > 4096
        || r.audit.enabled
        || r.nuclei != Some(false)
        || r.advanced.web_scanner.enabled
        || r.advanced.extended_checks
        || r.advanced.trace_route
        || r.advanced.local_neighbor
        || r.advanced.host_liveness
        || r.advanced.icmp_ping
        || r.advanced.mdns
        || r.advanced.upnp
        || r.advanced.netbios
        || r.advanced.llmnr
        || !r.advanced.tcp
        || r.advanced.udp != config.sql_browser
        || (config.sql_browser && r.advanced.udp_ports != "1434")
    {
        return Err("Safe scans allow at most 4096 explicit targets, bounded TCP, optional SQL Browser UDP/1434, and no credential/multicast/external-template operations".into());
    }
    if hosts
        .iter()
        .any(|h| crate::targets::Target::parse(h).is_ok_and(|t| t.scheme.is_some()))
        || config.port_hints.keys().any(|port| !ports.contains(port))
    {
        return Err(
            "Use IP/hostname/CIDR targets and custom protocol hints only for selected ports".into(),
        );
    }
    Ok(())
}
pub fn dispatch(
    store: &SharedStore,
    method: &str,
    path: &str,
    body: &[u8],
) -> Result<Value, String> {
    if method != "POST" || body.len() > 16384 {
        return Err("Safe scan endpoint requires a bounded JSON POST".into());
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        authorized: bool,
        targets: String,
        #[serde(default)]
        exclusions: String,
        #[serde(default)]
        ports: String,
        #[serde(default)]
        config: Config,
        #[serde(default)]
        auto_ad: bool,
    }
    let r: Input =
        serde_json::from_slice(body).map_err(|_| "Invalid safe scan scope/configuration")?;
    if !r.authorized {
        return Err(
            "Explicit authorization is required before previewing or scanning this scope".into(),
        );
    }
    let ports = if r.ports.trim().is_empty() {
        crate::safe_scan::DEFAULT_PORTS.into()
    } else {
        r.ports
    };
    let mut request = json!({"name":"Safe attack surface discovery","targets":r.targets,"exclusions":r.exclusions,"ports":ports,"safe_discovery":r.config,"nuclei":false,"assessments":true,"advanced":{"tcp":true,"host_liveness":false,"icmp_ping":false,"udp":r.config.sql_browser,"udp_ports":"1434","mdns":false,"upnp":false,"netbios":false,"llmnr":false,"extended_checks":false}});
    let parsed: NewTask =
        serde_json::from_value(request.clone()).map_err(|_| "Invalid safe scan configuration")?;
    validate_new(&parsed, &r.config)?;
    let (hosts, selected_ports) = task_endpoints(&parsed)?;
    let auto_ad = r.auto_ad && hosts.iter().all(|h| h.parse::<std::net::IpAddr>().is_ok());
    if path == "/api/surface/preview" {
        return Ok(
            json!({"scope":r.targets,"exclusions":r.exclusions,"targets":hosts.iter().take(32).collect::<Vec<_>>(),"target_count":hosts.len(),"tcp_ports":selected_ports,"udp_ports":if r.config.sql_browser{vec![1434]}else{vec![]},"automatic_ad":auto_ad,"automatic_ad_ports":if auto_ad{vec![88,389,445,636]}else{vec![]},"discovery_connections":hosts.len()*selected_ports.len(),"connections_per_service":3,"negotiation_timeout_seconds":6,"concurrency":16,"discovery_rate_per_second":100,"read_only":true}),
        );
    }
    if path != "/api/surface/scan" {
        return Err("Safe scan route not found".into());
    }
    request["ad_discovery"] = json!(auto_ad);
    let mut result = crate::api::dispatch(
        store,
        "POST",
        "/api/tasks",
        &serde_json::to_vec(&request).map_err(|e| e.to_string())?,
    )?;
    result["automatic_ad"] = json!(auto_ad);
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn safe_scope_disallows_authentication_and_unselected_protocol_hints() {
        let mut r:NewTask=serde_json::from_value(json!({"name":"fixture","targets":"server.example.test","ports":"22","nuclei":false,"advanced":{"host_liveness":false,"extended_checks":false}})).unwrap();
        assert!(validate_new(&r, &Config::default()).is_ok());
        r.audit.enabled = true;
        assert!(validate_new(&r, &Config::default()).is_err());
    }
}

#[cfg(test)]
mod api_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    #[test]
    fn preview_is_offline_and_creation_snapshots_safe_scope() {
        let path = std::env::temp_dir().join(crate::operations::id("cumo-safe-preview"));
        let store = Arc::new(Mutex::new(crate::store::Store::open(&path).unwrap()));
        let r = json!({"authorized":true,"targets":"192.0.2.0/30","exclusions":"192.0.2.3","ports":"22,389","auto_ad":true});
        let preview = dispatch(
            &store,
            "POST",
            "/api/surface/preview",
            &serde_json::to_vec(&r).unwrap(),
        )
        .unwrap();
        assert_eq!(preview["target_count"], 2);
        assert!(store.lock().unwrap().workspace.tasks.is_empty());
        let result = dispatch(
            &store,
            "POST",
            "/api/surface/scan",
            &serde_json::to_vec(&r).unwrap(),
        )
        .unwrap();
        let db = store.lock().unwrap();
        let task = &db.workspace.tasks[0];
        assert_eq!(result["id"], task.id);
        assert!(task.safe_discovery.is_some());
        assert!(task.nuclei.is_none());
        assert!(!task.audit.enabled);
        assert!(!task.advanced.host_liveness);
        assert!(db.workspace.ad_discoveries.contains_key(&task.id));
        let roundtrip: crate::model::Task =
            serde_json::from_value(serde_json::to_value(task).unwrap()).unwrap();
        assert!(roundtrip.safe_discovery.is_some());
        validate_task(&roundtrip).unwrap();
        let mut invalid = roundtrip;
        invalid.audit.enabled = true;
        assert!(validate_task(&invalid).is_err());
        invalid.audit.enabled = false;
        invalid.advanced.host_liveness = true;
        assert!(validate_task(&invalid).is_err());
    }
    #[test]
    fn custom_ports_and_sql_browser_cannot_escape_declared_scope() {
        let r:NewTask=serde_json::from_value(json!({"name":"fixture","targets":"192.0.2.10","ports":"22","nuclei":false,"advanced":{"host_liveness":false,"extended_checks":false},"safe_discovery":{"port_hints":{"445":"smb"}}})).unwrap();
        assert!(validate_new(&r, r.safe_discovery.as_ref().unwrap()).is_err());
    }
}
