// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit saved port-state selectors, including recorded nonresponding UDP probes.
use crate::{model::Workspace, native_saved_analysis::Selection};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
pub fn analyze(workspace: &Workspace, selections: &[Selection]) -> Value {
    let lookup = selections
        .iter()
        .enumerate()
        .map(|(index, s)| {
            (
                (
                    s.task_id.as_str(),
                    s.host.as_str(),
                    s.port,
                    s.transport.as_str(),
                ),
                index,
            )
        })
        .collect::<BTreeMap<_, _>>();
    let mut found = BTreeMap::new();
    for task in &workspace.tasks {
        let time = task.finished_at.unwrap_or(task.created_at);
        for asset in &task.assets {
            for service in asset
                .services
                .iter()
                .filter(|s| s.protocol.eq_ignore_ascii_case("TCP"))
            {
                if let Some(&index) =
                    lookup.get(&(task.id.as_str(), asset.host.as_str(), service.port, "TCP"))
                {
                    found.insert(
                        index,
                        (
                            asset.host.as_str(),
                            service.port,
                            "TCP",
                            "observed_service",
                            time,
                        ),
                    );
                }
            }
            for probe in &asset.discovery.udp {
                if let Some(&index) =
                    lookup.get(&(task.id.as_str(), asset.host.as_str(), probe.port, "UDP"))
                {
                    let status = match probe.status.as_str() {
                        "responded" => "responded",
                        "unknown" => "unknown",
                        "closed" => "closed",
                        "error" => "error",
                        _ => "unsupported_recorded_state",
                    };
                    found.insert(
                        index,
                        (asset.host.as_str(), probe.port, "UDP", status, time),
                    );
                }
            }
        }
    }
    let matched = found.len();
    let mut latest = BTreeMap::new();
    let mut ties = BTreeSet::new();
    for (index, (host, port, transport, status, time)) in found {
        let key = (host, transport, port);
        if let Some((_, _, prior_time)) = latest.get(&key) {
            if *prior_time == time {
                ties.insert(key);
            }
            if *prior_time >= time {
                continue;
            }
            ties.remove(&key);
        }
        latest.insert(key, (index, status, time));
    }
    let mut groups = BTreeMap::<(&str, &str), Vec<Value>>::new();
    for ((host, transport, port), (index, status, time)) in &latest {
        let selection = &selections[*index];
        let label = crate::targets::Target::parse(host)
            .map(|target| target.host)
            .unwrap_or_else(|_| "Unsupported saved host label".into());
        groups.entry((transport,status)).or_default().push(json!({"selection":index,"task_id":selection.task_id,"host":label,"port":port,"transport":transport,"observed_at":time}));
    }
    let rows=groups.into_iter().map(|((transport,status),records)|json!({"transport":transport,"recorded_state":status,"record_count":records.len(),"endpoints":records.into_iter().take(16).collect::<Vec<_>>()})).collect::<Vec<_>>();
    json!({"id":"native-saved-port-states","groups":rows,"selected_latest":latest.len(),"matched":matched,"unmatched":selections.len().saturating_sub(matched),"historical_records_omitted":matched.saturating_sub(latest.len()),"ambiguous_timestamp_endpoints":ties.len(),"evidence":"Only explicitly selected saved service/probe records are grouped by their recorded transport/state. TCP service observations are not a complete TCP state inventory. UDP unknown, closed and error stay distinct and never become responding/open or securely closed verdicts. Latest selection uses recorded host/transport/port, equal times preserve first explicit source with ambiguity, and unmatched/history/display limits remain explicit. No target request, alias merge, unselected-history expansion or present-day availability inference occurs."})
}
