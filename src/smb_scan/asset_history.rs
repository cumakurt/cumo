// SPDX-License-Identifier: AGPL-3.0-only
//! Read only recorded observations. Timestamps refer to the source scan.
use super::{SharedStore, fs, load, valid_identifier};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
struct Request {
    task: String,
    host: String,
    #[serde(default)]
    offset: usize,
}

#[derive(Clone, Serialize)]
struct Observation {
    stamp: u64,
    source_id: String,
    source: String,
    state: String,
    detail: String,
    findings: Option<usize>,
}

pub(super) fn read(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    if body.len() > 4096 {
        return Err("History request is too large".into());
    }
    let q: Request = serde_json::from_slice(body).map_err(|_| "Invalid history request")?;
    let mut events = Vec::new();
    let root = {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        let w = &db.workspace;
        if !w
            .tasks
            .iter()
            .any(|t| t.id == q.task && t.assets.iter().any(|a| a.host == q.host))
        {
            return Err("Asset not found in this workspace".into());
        }
        let ports: BTreeSet<_> = w
            .tasks
            .iter()
            .flat_map(|t| &t.assets)
            .filter(|a| a.host == q.host)
            .flat_map(|a| &a.services)
            .filter(|s| s.port > 0 && s.protocol.eq_ignore_ascii_case("tcp"))
            .map(|s| s.port)
            .collect();
        for t in &w.tasks {
            let mut observations = BTreeMap::new();
            for service in t
                .assets
                .iter()
                .filter(|a| a.host == q.host)
                .flat_map(|a| &a.services)
            {
                if ports.contains(&service.port) && service.protocol.eq_ignore_ascii_case("tcp") {
                    observations.insert(service.port, ("open", service.basis.as_str()));
                }
            }
            if let Some(host) = w
                .assurance
                .coverage
                .get(&t.id)
                .and_then(|r| r.hosts.get(&q.host))
            {
                for (values, state) in [
                    (&host.responded, "open"),
                    (&host.refused, "closed"),
                    (&host.silent, "no_response"),
                    (&host.errors, "error"),
                ] {
                    for port in values.iter().filter(|p| ports.contains(p)) {
                        let (status, reason) =
                            host.reasons.get(port).map_or((state, "TCP probe"), |p| {
                                (p.state.as_str(), p.reason.as_str())
                            });
                        observations.insert(*port, (status, reason));
                    }
                }
            }
            for (port, (state, reason)) in observations {
                events.push((
                    "TCP",
                    port.to_string(),
                    Observation {
                        stamp: t.finished_at.unwrap_or(t.created_at),
                        source_id: t.id.clone(),
                        source: t.name.clone(),
                        state: state.into(),
                        detail: reason.into(),
                        findings: None,
                    },
                ));
            }
        }
        db.data_directory().join("smb-scans")
    };
    let mut unreadable = 0;
    match fs::read_dir(&root) {
        Ok(entries) => {
            for entry in entries {
                let Ok(entry) = entry else {
                    unreadable += 1;
                    continue;
                };
                let id = entry.file_name().to_string_lossy().into_owned();
                if !valid_identifier(&id) || !entry.path().is_dir() {
                    continue;
                }
                let Ok(scan) = load(&root, &id) else {
                    unreadable += 1;
                    continue;
                };
                for host in scan.hosts.iter().filter(|h| h.host == q.host) {
                    let observation = |state: &str, detail: &str, findings| Observation {
                        stamp: scan.finished_at.unwrap_or(scan.created_at),
                        source_id: id.clone(),
                        source: scan.name.clone(),
                        state: state.into(),
                        detail: detail.into(),
                        findings,
                    };
                    if host.shares.is_empty() || host.status != "completed" {
                        events.push((
                            "SMB host",
                            q.host.clone(),
                            observation(&host.status, host.error.as_deref().unwrap_or(""), None),
                        ));
                    }
                    for share in &host.shares {
                        let state = if share.truncated && share.status == "completed" {
                            "partial"
                        } else {
                            &share.status
                        };
                        events.push((
                            "SMB",
                            share.name.clone(),
                            observation(
                                state,
                                share.error.as_deref().unwrap_or(""),
                                (state == "completed"
                                    || !share.findings.is_empty()
                                    || !share.access_findings.is_empty())
                                .then_some(share.findings.len() + share.access_findings.len()),
                            ),
                        ));
                    }
                }
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err("Could not read SMB scan history".into()),
    }
    events.sort_by(|a, b| {
        a.2.stamp
            .cmp(&b.2.stamp)
            .then_with(|| a.2.source_id.cmp(&b.2.source_id))
            .then_with(|| a.0.cmp(b.0))
            .then_with(|| a.1.cmp(&b.1))
    });
    let total = events.len();
    let end = total.saturating_sub(q.offset);
    let start = end.saturating_sub(50);
    let mut rows = Vec::new();
    let mut prior = BTreeMap::new();
    for (i, (kind, subject, event)) in events.iter().take(end).enumerate() {
        let previous = prior.insert((*kind, subject.to_lowercase()), event);
        if i >= start {
            rows.push(json!({"kind":kind,"subject":subject,"current":event,"previous":previous.filter(|p| p.stamp<event.stamp)}));
        }
    }
    rows.reverse();
    Ok(json!({"rows":rows,"total":total,"unreadable":unreadable}))
}
