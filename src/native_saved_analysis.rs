// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded offline correlations of explicitly selected saved observations; never network or credentials.
use crate::model::{Service, Workspace};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
const MAX_ENDPOINTS: usize = 10000;
const MAX_GROUPS: usize = 100;
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub task_id: String,
    pub host: String,
    pub port: u16,
    pub transport: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub endpoints: Vec<Selection>,
    #[serde(default)]
    pub state_endpoints: Vec<Selection>,
}
struct Endpoint<'a> {
    index: usize,
    host: String,
    logical_host: &'a str,
    port: u16,
    transport: &'static str,
    service: Option<&'a Service>,
    time: u64,
    task_id: &'a str,
}
impl Endpoint<'_> {
    fn value(&self) -> Value {
        json!({"selection":self.index,"task_id":self.task_id,"observed_at":self.time,"host":self.host,"port":self.port,"transport":self.transport})
    }
}
fn host_label(value: &str) -> String {
    crate::targets::Target::parse(value)
        .map(|target| target.host)
        .unwrap_or_else(|_| "Unsupported saved host label".into())
}
fn certificate(value: &str) -> Option<String> {
    let plain = value.replace(':', "");
    (plain.len() == 64 && plain.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| plain.to_ascii_lowercase())
}
fn ssh_fingerprint(value: &str) -> Option<String> {
    let encoded = value.strip_prefix("SHA256:")?;
    if encoded.len() != 43 {
        return None;
    }
    let bytes = crate::digest::base64_decode(&format!("{encoded}="))?;
    (bytes.len() == 32 && crate::digest::base64_encode(&bytes).trim_end_matches('=') == encoded)
        .then(|| value.into())
}
fn recorded_protocol(service: &Service) -> Option<String> {
    if let Some(detection) = &service.fingerprint.service_detection
        && detection.status == "confirmed"
        && !detection.protocol.is_empty()
        && detection.protocol.len() <= 80
    {
        let protocol = detection.protocol.to_ascii_uppercase();
        return Some(if protocol == "HTTP" && detection.transport == "tls" {
            "HTTPS".into()
        } else {
            protocol
        });
    }
    crate::native_inventory::confirmed_protocol(&service.fingerprint.protocol_checks)
        .map(str::to_ascii_uppercase)
}
fn default_ports(protocol: &str) -> Option<(&'static str, &'static [u16])> {
    match protocol {
        "SSH" | "SSH2" => Some(("SSH", &[22])),
        "FTP" | "FTPS" => Some(("FTP", &[21, 990])),
        "SMTP" | "SMTPS" => Some(("SMTP", &[25, 465, 587])),
        "IMAP" | "IMAPS" => Some(("IMAP", &[143, 993])),
        "POP3" | "POP3S" => Some(("POP3", &[110, 995])),
        "HTTP" => Some(("HTTP", &[80])),
        "HTTPS" => Some(("HTTPS", &[443])),
        "DNS" => Some(("DNS", &[53])),
        "LDAP" | "LDAPS" => Some(("LDAP", &[389, 636, 3268, 3269])),
        "SMB" | "SMB2" => Some(("SMB", &[139, 445])),
        "RDP" => Some(("RDP", &[3389])),
        "MYSQL" | "MARIADB" => Some(("MySQL", &[3306])),
        "POSTGRESQL" | "POSTGRES" => Some(("PostgreSQL", &[5432])),
        "MSSQL" | "TDS" => Some(("MSSQL", &[1433])),
        "AMQP" | "AMQPS" => Some(("AMQP", &[5671, 5672])),
        "FINGER" => Some(("Finger", &[79])),
        "NRPE" => Some(("NRPE", &[5666])),
        "RMI REGISTRY" => Some(("RMI registry", &[1099])),
        _ => None,
    }
}
fn audit_protocol(value: &str) -> &str {
    match value {
        "rdp" | "ssh" | "ftp" | "ftps" | "smtp-starttls" | "smtps" | "http-basic"
        | "https-basic" | "http-form" | "https-form" | "mysql" | "postgres" | "mssql" | "smb"
        | "snmp" | "mqtt" | "vnc" => value,
        _ => "other recorded audit protocol",
    }
}
fn valid_selector(selection: &Selection) -> bool {
    !selection.task_id.is_empty()
        && selection.task_id.len() <= 128
        && !selection.host.is_empty()
        && selection.host.len() <= 2048
        && selection.port > 0
        && matches!(selection.transport.as_str(), "TCP" | "UDP")
        && !selection.host.chars().any(char::is_control)
        && !selection.task_id.chars().any(char::is_control)
}
fn offset(service: &Service) -> Option<i64> {
    let rows = service
        .fingerprint
        .protocol_checks
        .iter()
        .filter(|r| r.id == "native-http-date" && r.status == "observed")
        .collect::<Vec<_>>();
    let [row] = rows.as_slice() else {
        return None;
    };
    let values = row.details.get("Difference from request start seconds")?;
    let [value] = values.as_slice() else {
        return None;
    };
    let digits = value.strip_prefix('-').unwrap_or(value);
    if digits.is_empty()
        || digits.len() > 12
        || !digits.bytes().all(|b| b.is_ascii_digit())
        || (digits.len() > 1 && digits.starts_with('0'))
        || value == "-0"
    {
        return None;
    }
    let value = value.parse::<i64>().ok()?;
    (value.unsigned_abs() <= 315576000000).then_some(value)
}
fn median(values: &mut [i64]) -> Option<String> {
    if values.is_empty() {
        return None;
    }
    values.sort_unstable();
    let sum = if values.len() % 2 == 1 {
        i128::from(values[values.len() / 2]) * 2
    } else {
        i128::from(values[values.len() / 2 - 1]) + i128::from(values[values.len() / 2])
    };
    Some(format!(
        "{}{}{}",
        if sum < 0 { "-" } else { "" },
        sum.abs() / 2,
        if sum.abs() % 2 == 1 { ".5" } else { "" }
    ))
}
pub fn analyze(workspace: &Workspace, mut request: Request) -> Result<Value, String> {
    if request
        .endpoints
        .len()
        .saturating_add(request.state_endpoints.len())
        > MAX_ENDPOINTS
    {
        return Err("Saved analysis supports at most 10000 selected endpoints".into());
    }
    let mut selections = BTreeMap::new();
    let mut tasks = BTreeSet::new();
    for selection in &mut request.endpoints {
        selection.transport.make_ascii_uppercase();
    }
    for (index, selection) in request.endpoints.iter().enumerate() {
        if !valid_selector(selection) {
            return Err("Invalid saved-analysis endpoint scope".into());
        }
        tasks.insert(selection.task_id.as_str());
        if selections
            .insert(
                (
                    selection.task_id.as_str(),
                    selection.host.as_str(),
                    selection.port,
                    selection.transport.as_str(),
                ),
                index,
            )
            .is_some()
        {
            return Err("Duplicate saved-analysis endpoint selector".into());
        }
    }
    let mut all_states = request.endpoints.clone();
    let mut state_seen = all_states.iter().cloned().collect::<BTreeSet<_>>();
    for selection in &mut request.state_endpoints {
        selection.transport.make_ascii_uppercase();
        if !valid_selector(selection) {
            return Err("Invalid saved-analysis state scope".into());
        }
        if !state_seen.insert(selection.clone()) {
            return Err("Duplicate saved-analysis state selector".into());
        }
        all_states.push(selection.clone());
    }
    let recorded_states = crate::native_saved_states::analyze(workspace, &all_states);
    let mut found = BTreeMap::new();
    for task in workspace
        .tasks
        .iter()
        .filter(|task| tasks.contains(task.id.as_str()))
    {
        let time = task.finished_at.unwrap_or(task.created_at);
        for asset in &task.assets {
            for service in asset.services.iter().filter(|s| s.is_endpoint()) {
                if !service.protocol.eq_ignore_ascii_case("tcp") {
                    continue;
                }
                if let Some(&index) =
                    selections.get(&(task.id.as_str(), asset.host.as_str(), service.port, "TCP"))
                {
                    found.insert(
                        index,
                        Endpoint {
                            index,
                            host: host_label(&asset.host),
                            logical_host: &asset.host,
                            port: service.port,
                            transport: "TCP",
                            service: Some(service),
                            time,
                            task_id: &task.id,
                        },
                    );
                }
            }
            for probe in asset
                .discovery
                .udp
                .iter()
                .filter(|probe| probe.status == "responded")
            {
                if let Some(&index) =
                    selections.get(&(task.id.as_str(), asset.host.as_str(), probe.port, "UDP"))
                {
                    found.insert(
                        index,
                        Endpoint {
                            index,
                            host: host_label(&asset.host),
                            logical_host: &asset.host,
                            port: probe.port,
                            transport: "UDP",
                            service: None,
                            time,
                            task_id: &task.id,
                        },
                    );
                }
            }
        }
    }
    let matched = found.len();
    let mut latest: BTreeMap<(&str, &str, u16), Endpoint<'_>> = BTreeMap::new();
    let mut time_ties = BTreeSet::new();
    for endpoint in found.into_values() {
        let key = (endpoint.logical_host, endpoint.transport, endpoint.port);
        if latest
            .get(&key)
            .is_some_and(|prior| endpoint.time == prior.time)
        {
            time_ties.insert(key);
        }
        if latest
            .get(&key)
            .is_none_or(|prior| endpoint.time > prior.time)
        {
            time_ties.remove(&key);
            latest.insert(key, endpoint);
        }
    }
    let endpoints = latest.into_values().collect::<Vec<_>>();
    let mut ports: BTreeMap<(&str, u16), Vec<usize>> = BTreeMap::new();
    let mut fingerprints: BTreeMap<(&str, String), BTreeSet<usize>> = BTreeMap::new();
    let mut unusual = Vec::new();
    let mut audits: BTreeMap<&str, (usize, BTreeSet<usize>)> = BTreeMap::new();
    let mut attempts = 0usize;
    let mut audit_errors = 0usize;
    for (position, endpoint) in endpoints.iter().enumerate() {
        ports
            .entry((endpoint.transport, endpoint.port))
            .or_default()
            .push(position);
        let Some(service) = endpoint.service else {
            continue;
        };
        if let Some(info) = &service.fingerprint.certificate
            && let Some(fingerprint) = certificate(&info.sha256)
        {
            fingerprints
                .entry(("TLS certificate SHA-256", fingerprint))
                .or_default()
                .insert(position);
        }
        for row in service
            .fingerprint
            .protocol_checks
            .iter()
            .filter(|row| row.id == "native-ssh-hostkey" && row.status == "observed")
        {
            if let Some(values) = row.details.get("SHA-256 fingerprint")
                && let [value] = values.as_slice()
                && let Some(fingerprint) = ssh_fingerprint(value)
            {
                fingerprints
                    .entry(("SSH host-key SHA-256", fingerprint))
                    .or_default()
                    .insert(position);
            }
        }
        if let Some(protocol) = recorded_protocol(service)
            && let Some((profile, expected)) = default_ports(&protocol)
            && !expected.contains(&endpoint.port)
        {
            unusual.push(
                json!({"endpoint":endpoint.value(),"profile":profile,"profile_ports":expected}),
            );
        }
        attempts = attempts.saturating_add(service.audit.attempts);
        audit_errors = audit_errors.saturating_add(service.audit.errors.len());
        for accepted in &service.audit.matches {
            let entry = audits
                .entry(audit_protocol(&accepted.protocol))
                .or_default();
            entry.0 = entry.0.saturating_add(1);
            entry.1.insert(position);
        }
    }
    let refs = |positions: &[usize]| {
        positions
            .iter()
            .take(16)
            .map(|&position| endpoints[position].value())
            .collect::<Vec<_>>()
    };
    let host_count = |positions: &[usize]| {
        positions
            .iter()
            .map(|&position| endpoints[position].logical_host)
            .collect::<BTreeSet<_>>()
            .len()
    };
    let port_count = ports.len();
    let port_rows=ports.into_iter().take(MAX_GROUPS).map(|((transport,port),positions)|json!({"transport":transport,"port":port,"endpoint_count":positions.len(),"host_count":host_count(&positions),"endpoints":refs(&positions)})).collect::<Vec<_>>();
    let repeated = fingerprints
        .into_iter()
        .filter(|(_, positions)| positions.len() > 1)
        .collect::<Vec<_>>();
    let repeated_count = repeated.len();
    let duplicate_rows=repeated.into_iter().take(MAX_GROUPS).map(|((kind,fingerprint),positions)|{
        let positions=positions.into_iter().collect::<Vec<_>>();json!({"kind":kind,"fingerprint":fingerprint,"endpoint_count":positions.len(),"host_count":host_count(&positions),"endpoints":refs(&positions)})
    }).collect::<Vec<_>>();
    let unusual_count = unusual.len();
    unusual.truncate(MAX_GROUPS);
    let accepted_count = audits.values().map(|entry| entry.0).sum::<usize>();
    let audit_rows=audits.into_iter().map(|(protocol,(count,positions))|{let positions=positions.into_iter().collect::<Vec<_>>();json!({"protocol":protocol,"accepted_records":count,"endpoint_count":positions.len(),"endpoints":refs(&positions)})}).collect::<Vec<_>>();
    let mut offset_values = Vec::new();
    let mut offset_rows = Vec::new();
    for endpoint in &endpoints {
        if let Some(value) = endpoint.service.and_then(offset) {
            offset_values.push(value);
            if offset_rows.len() < 100 {
                offset_rows
                    .push(json!({"endpoint":endpoint.value(),"reported_offset_seconds":value}));
            }
        }
    }
    let offset_count = offset_values.len();
    let offset_median = median(&mut offset_values);
    let clock_offsets = json!({"id":"native-saved-clock-offsets","records":offset_rows,"total_records":offset_count,"median_advertised_seconds":offset_median,"minimum_advertised_seconds":offset_values.first(),"maximum_advertised_seconds":offset_values.last(),"unsupported_selected_endpoints":endpoints.len().saturating_sub(offset_count),"evidence":"Only a unique supported observed HTTP Date difference from the original request start is summarized. Values remain unverified historical advertisements, including network delay, proxy/caching and source-clock effects. Median/min/max are descriptive for selected endpoint records, not independent clock measurements, device identity, synchronization, trusted freshness, current drift, policy compliance or a vulnerability. Other protocols, ambiguous/malformed/missing offsets and unselected records remain unassessed. No request, clock setting or credential replay occurs."});
    Ok(json!({
        "schema":"cumo-saved-analysis-v1","calculated_at":crate::store::now(),
        "scope":{"requested":request.endpoints.len(),"state_requested":request.state_endpoints.len(),"matched":matched,"selected_latest":endpoints.len(),"unmatched":request.endpoints.len().saturating_sub(matched),"historical_records_omitted":matched.saturating_sub(endpoints.len()),"ambiguous_timestamp_endpoints":time_ties.len(),"endpoint_limit":MAX_ENDPOINTS,"group_limit":MAX_GROUPS,"reference_limit":16},
        "reverse_index":{"id":"native-saved-reverse-index","groups":port_rows,"total_groups":port_count},
        "duplicates":{"id":"native-saved-duplicates","groups":duplicate_rows,"total_groups":repeated_count},
        "nondefault_ports":{"id":"native-saved-nondefault-ports","records":unusual,"total_records":unusual_count},
        "recorded_states":recorded_states,
        "clock_offsets":clock_offsets,
        "credential_summary":{"id":"native-saved-credential-summary","protocols":audit_rows,"attempt_records":attempts,"accepted_records":accepted_count,"error_records":audit_errors},
        "evidence":"Offline snapshot of explicitly selected saved TCP and responding UDP records, newest per recorded host text/transport/port. Equal latest timestamps preserve the first selected source with an explicit ambiguity count, not an inferred chronology. Unknown/unmatched selectors and omitted history remain explicit. No DNS/IP alias merging, new probe, credential replay or target expansion. Fingerprint equality is recorded key/certificate reuse only, not device identity, cloning, key trust or vulnerability. Nondefault ports use a limited recorded-confirmed-protocol profile, not exhaustive service assignments or policy violations. Credential summaries count accepted attempt records, not unique/current credentials; usernames, passwords, indexes, dictionary/factory/cookie identifiers and error contents are omitted. Absence in saved data cannot establish network absence or secure configuration."
    }))
}
#[cfg(test)]
#[path = "native_saved_analysis_tests.rs"]
mod tests;
