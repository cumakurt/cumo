// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded actual probe outcomes, separate from positive service inventory.
use crate::{model::*, store::now};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
pub const MAX_RECORDS: usize = 50000;
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Run {
    pub started_at: u64,
    pub finished_at: u64,
    pub policy_revision: u64,
    pub policy_snapshot: Option<crate::scan_policy::Policy>,
    pub mode: String,
    pub truncated: bool,
    pub recorded: usize,
    pub hosts: BTreeMap<String, Host>,
    pub resolution_errors: BTreeMap<String, String>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Host {
    #[serde(default)]
    pub udp: Vec<crate::advanced::UdpObservation>,
    pub address: String,
    pub responded: Vec<u16>,
    pub refused: Vec<u16>,
    pub silent: Vec<u16>,
    pub errors: Vec<u16>,
    pub reasons: BTreeMap<u16, crate::scan_runtime::Probe>,
}
pub fn begin(w: &mut Workspace, id: &str) {
    let policy_revision = w.assurance.policy.revision;
    w.assurance.coverage.insert(
        id.into(),
        Run {
            started_at: now(),
            policy_revision,
            policy_snapshot: Some(w.assurance.policy.clone()),
            ..Default::default()
        },
    );
    while w.assurance.coverage.len() > 30 {
        let Some(oldest) = w
            .assurance
            .coverage
            .iter()
            .filter(|(key, _)| key.as_str() != id)
            .min_by_key(|(_, r)| r.started_at)
            .map(|(key, _)| key.clone())
        else {
            break;
        };
        w.assurance.coverage.remove(&oldest);
    }
}
/// Retain attempted datagram evidence without asserting that the host is alive.
pub fn record_udp(
    w: &mut Workspace,
    id: &str,
    host: &str,
    ip: &str,
    observations: &[crate::advanced::UdpObservation],
) {
    let Some(run) = w.assurance.coverage.get_mut(id) else {
        return;
    };
    if observations.is_empty() {
        return;
    }
    if run.recorded >= MAX_RECORDS {
        run.truncated = true;
        return;
    }
    let entry = run.hosts.entry(host.into()).or_default();
    entry.address = ip.into();
    entry.udp = observations.iter().take(128).cloned().collect();
    run.recorded += 1;
}

pub fn record(w: &mut Workspace, id: &str, host: &str, ip: &str, port: u16, state: &str) {
    let Some(run) = w.assurance.coverage.get_mut(id) else {
        return;
    };
    if run.recorded >= MAX_RECORDS {
        run.truncated = true;
        return;
    }
    let h = run.hosts.entry(host.into()).or_default();
    h.address = ip.into();
    let values = match state {
        "responded" => &mut h.responded,
        "refused" => &mut h.refused,
        "no_positive_response" | "no_response" => &mut h.silent,
        _ => &mut h.errors,
    };
    values.push(port);
    run.recorded += 1;
}
pub fn record_probe(
    w: &mut Workspace,
    id: &str,
    host: &str,
    ip: &str,
    port: u16,
    probe: crate::scan_runtime::Probe,
) {
    if !probe.valid() {
        return;
    }
    let Some(run) = w.assurance.coverage.get_mut(id) else {
        return;
    };
    if run.recorded >= MAX_RECORDS {
        run.truncated = true;
        return;
    }
    let legacy = match probe.state.as_str() {
        "open" => "responded",
        "closed" => "refused",
        "filtered" | "unreachable" | "no_response" => "no_response",
        _ => "error",
    };
    record(w, id, host, ip, port, legacy);
    if let Some(run) = w.assurance.coverage.get_mut(id)
        && let Some(entry) = run.hosts.get_mut(host)
    {
        entry.reasons.insert(port, probe);
    }
}
pub fn finish(w: &mut Workspace, id: &str) {
    if let Some(run) = w.assurance.coverage.get_mut(id) {
        run.finished_at = now();
        for h in run.hosts.values_mut() {
            for values in [
                &mut h.responded,
                &mut h.refused,
                &mut h.silent,
                &mut h.errors,
            ] {
                values.sort_unstable();
                values.dedup();
            }
        }
    }
}
pub fn validate(runs: &BTreeMap<String, Run>) -> Result<(), String> {
    for run in runs.values() {
        if let Some(policy) = &run.policy_snapshot {
            crate::scan_policy::validate(policy)?;
        }
    }
    if runs.len() > 30
        || runs.values().any(|r| {
            r.recorded > MAX_RECORDS
                || r.hosts.len() > 65536
                || r.hosts.values().any(|host| {
                    crate::advanced::validate_report(&crate::advanced::Report {
                        udp: host.udp.clone(),
                        ..Default::default()
                    })
                    .is_err()
                        || host.reasons.len() > MAX_RECORDS
                        || host
                            .reasons
                            .iter()
                            .any(|(port, probe)| *port == 0 || !probe.valid())
                })
                || r.resolution_errors.len() > 65536
                || r.hosts
                    .values()
                    .map(|h| h.responded.len() + h.refused.len() + h.silent.len() + h.errors.len())
                    .sum::<usize>()
                    > MAX_RECORDS
        })
    {
        return Err("Invalid coverage ledger bounds".into());
    }
    Ok(())
}
fn has(values: &[u16], port: u16) -> bool {
    values.contains(&port)
}
pub fn outcome(
    w: &Workspace,
    t: &Task,
    host: &str,
    port: u16,
    protocol: &str,
) -> (&'static str, u64) {
    if protocol == "icmp" {
        if let Some(ping) = t
            .assets
            .iter()
            .find(|a| a.host == host)
            .and_then(|a| a.discovery.ping.as_ref())
        {
            return (
                match ping.status.as_str() {
                    "responded" => "responded",
                    "unknown" => "no_response",
                    "unavailable" => "unavailable",
                    _ => "error",
                },
                t.finished_at.unwrap_or(t.created_at),
            );
        }
        return (
            if w.assurance.coverage.contains_key(&t.id) {
                "not_attempted"
            } else {
                "not_recorded"
            },
            0,
        );
    }
    if protocol == "udp" {
        if let Some(probe) = t
            .assets
            .iter()
            .find(|a| a.host == host)
            .and_then(|a| a.discovery.udp.iter().find(|p| p.port == port))
            .or_else(|| {
                w.assurance
                    .coverage
                    .get(&t.id)
                    .and_then(|r| r.hosts.get(host))
                    .and_then(|h| h.udp.iter().find(|p| p.port == port))
            })
        {
            return (
                match probe.status.as_str() {
                    "responded" => "responded",
                    "unknown" => "no_response",
                    "closed" => "refused",
                    _ => "error",
                },
                t.finished_at.unwrap_or(t.created_at),
            );
        }
        return (
            if w.assurance.coverage.contains_key(&t.id) {
                "not_attempted"
            } else {
                "not_recorded"
            },
            0,
        );
    }
    if let Some(run) = w.assurance.coverage.get(&t.id) {
        let stamp = if run.finished_at > 0 {
            run.finished_at
        } else {
            run.started_at
        };
        if let Some(h) = run.hosts.get(host) {
            for (values, state) in [
                (&h.responded, "responded"),
                (&h.refused, "refused"),
                (
                    &h.silent,
                    if run.mode == "pcap" {
                        "no_positive_response"
                    } else {
                        "no_response"
                    },
                ),
                (&h.errors, "error"),
            ] {
                if has(values, port) {
                    return (state, stamp);
                }
            }
        }
        if run.resolution_errors.contains_key(host) {
            return ("resolution_error", stamp);
        }
        return (
            if run.truncated || run.mode == "pcap" {
                "not_recorded"
            } else {
                "not_attempted"
            },
            0,
        );
    }
    if t.assets.iter().find(|a| a.host == host).is_some_and(|a| {
        a.services
            .iter()
            .any(|s| s.port == port && s.protocol.eq_ignore_ascii_case("tcp"))
    }) {
        return (
            "historical_observation",
            t.finished_at.unwrap_or(t.created_at),
        );
    }
    ("not_recorded", 0)
}
pub fn page(w: &Workspace, q: &BTreeMap<String, String>) -> Result<Value, String> {
    let t = w
        .tasks
        .iter()
        .find(|t| Some(&t.id) == q.get("task"))
        .ok_or("Select a source scan")?;
    let protocol = q.get("protocol").map(String::as_str).unwrap_or("tcp");
    if !["tcp", "udp", "icmp"].contains(&protocol) {
        return Err("Invalid coverage protocol".into());
    }
    let filter = q.get("host").cloned().unwrap_or_default().to_lowercase();
    let hosts = crate::targets::expand_with_exclusions(&t.targets, &t.exclusions)?
        .into_iter()
        .filter(|h| h.to_lowercase().contains(&filter))
        .collect::<Vec<_>>();
    let defaults = if protocol == "icmp" {
        if t.advanced.icmp_ping {
            vec![0]
        } else {
            vec![]
        }
    } else if protocol == "udp" {
        crate::advanced::ports(&t.advanced)?
    } else if t.advanced.tcp {
        parse_ports(&t.ports)?
    } else {
        vec![]
    };
    let selected = q
        .get("port")
        .filter(|p| !p.is_empty())
        .map(|p| p.parse::<u16>().map_err(|_| "Invalid coverage port"))
        .transpose()?;
    if selected == Some(0) {
        return Err("Invalid coverage port".into());
    }
    let offset = q
        .get("offset")
        .and_then(|p| p.parse::<usize>().ok())
        .unwrap_or(0);
    // Store widths, not a port vector per host: a /16 × all ports must not allocate billions of entries.
    let plan = hosts
        .iter()
        .map(|host| {
            let explicit = if protocol == "tcp" {
                crate::targets::explicit_port(host)
            } else {
                None
            };
            let width = if let Some(port) = selected {
                usize::from(
                    explicit.map_or_else(|| defaults.binary_search(&port).is_ok(), |p| p == port),
                )
            } else {
                explicit.map_or(defaults.len(), |_| 1)
            };
            (host, explicit, width)
        })
        .collect::<Vec<_>>();
    let total: usize = plan.iter().map(|(_, _, width)| *width).sum();
    let mut skip = offset;
    let mut rows = vec![];
    for (host, explicit, width) in plan {
        if skip >= width {
            skip -= width;
            continue;
        }
        let singleton = selected.or(explicit).map(|p| [p]);
        let ports = singleton
            .as_ref()
            .map_or(defaults.as_slice(), |p| p.as_slice());
        for port in ports.iter().copied().take(width).skip(skip) {
            let (state, observed_at) = outcome(w, t, host, port, protocol);
            let probe = w
                .assurance
                .coverage
                .get(&t.id)
                .and_then(|r| r.hosts.get(host))
                .and_then(|h| h.reasons.get(&port));
            rows.push(json!({"detail":probe,"host":host,"port":if protocol=="icmp"{None}else{Some(port)},"protocol":protocol,"state":state,"observed_at":observed_at,"stale":observed_at>0&&now().saturating_sub(observed_at)>86400}));
            if rows.len() == 50 {
                break;
            }
        }
        skip = 0;
        if rows.len() == 50 {
            break;
        }
    }
    Ok(
        json!({"task":t.id,"rows":rows,"total":total,"offset":offset,"limit":50,"ledger":w.assurance.coverage.get(&t.id).map(|r|json!({"started_at":r.started_at,"finished_at":r.finished_at,"mode":r.mode,"policy_revision":r.policy_revision,"policy_snapshot":r.policy_snapshot,"recorded":r.recorded,"truncated":r.truncated,"resolution_errors":r.resolution_errors})),"note":"Freshness threshold: 24 hours. No reply is not proof of a closed service. Missing historical or truncated records are unknown."}),
    )
}
