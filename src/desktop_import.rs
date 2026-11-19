// SPDX-License-Identifier: AGPL-3.0-only
//! Offline allowlisted projections of rdpshot host and vncshot result reports.
use crate::{
    fingerprint::Fingerprint,
    model::{Asset, Service, Task},
    protocol_checks::ResultRow,
    store::{Store, now},
    tls::CertificateInfo,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

const MAX_REPORT_BYTES: usize = 4 * 1024 * 1024;
const MAX_ROWS: usize = 1024;
const IMPORT_PHASE: &str = "imported desktop evidence";

pub(crate) fn is_imported_evidence(task: &Task) -> bool {
    task.status == "imported" && task.phase == IMPORT_PHASE
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Source {
    Rdpshot,
    Vncshot,
}

impl Source {
    fn names(self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::Rdpshot => ("rdpshot", "RDP", "imported-rdpshot"),
            Self::Vncshot => ("vncshot", "VNC", "imported-vncshot"),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Import {
    source: Source,
    document: Value,
}

struct Observation {
    host: IpAddr,
    time: Option<u64>,
    service: Service,
}

fn printable(value: &Value, maximum: usize) -> Option<String> {
    value
        .as_str()
        .filter(|text| {
            !text.is_empty() && text.len() <= maximum && !text.chars().any(char::is_control)
        })
        .map(str::to_owned)
}

fn timestamp(value: &Value) -> Option<i64> {
    crate::time_format::report_timestamp(value.as_str()?)
}

fn certificate(source: Source, value: &Value) -> Option<CertificateInfo> {
    let digest_key = match source {
        Source::Rdpshot => "fingerprint_sha256",
        Source::Vncshot => "sha256_fingerprint",
    };
    let sha256 = printable(&value[digest_key], 95)?;
    let certificate = CertificateInfo {
        sha256,
        subject: printable(&value["subject"], 512).unwrap_or_default(),
        issuer: printable(&value["issuer"], 512).unwrap_or_default(),
        not_before: timestamp(&value["not_before"]).filter(|time| *time > 0),
        not_after: timestamp(&value["not_after"]).filter(|time| *time > 0),
        ..Default::default()
    };
    certificate.valid_metadata().then_some(certificate)
}

fn named_fields(
    value: &Value,
    details: &mut BTreeMap<String, Vec<String>>,
    fields: &[(&str, &str)],
) {
    for (key, label) in fields {
        if let Some(text) = printable(&value[*key], 160) {
            details.insert((*label).into(), vec![text]);
        }
    }
}

fn rdp_details(service: &Value, details: &mut BTreeMap<String, Vec<String>>) -> Option<()> {
    if let Some(code) = service["negotiation_failure_code"].as_u64()
        && let Ok(code) = u32::try_from(code)
    {
        details.insert(
            "Recorded negotiation rejection".into(),
            vec![format!("0x{code:08x}")],
        );
    } else {
        let label = match service["negotiated_protocol"].as_u64()? {
            0 => "Standard RDP",
            1 => "TLS",
            2 => "CredSSP",
            4 => "RDSTLS",
            8 => "CredSSP extended",
            16 => "RDS AAD authentication",
            _ => return None,
        };
        details.insert("Recorded security selection".into(), vec![label.into()]);
    }
    if service["nla_required"] == true {
        details.insert("NLA".into(), vec!["Reported as required by source".into()]);
    }
    named_fields(
        service,
        details,
        &[
            ("tls_version", "Reported TLS version"),
            ("tls_cipher_suite", "Reported TLS cipher"),
            ("encryption_level", "Reported standard RDP encryption level"),
        ],
    );
    Some(())
}

fn vnc_details(row: &Value, details: &mut BTreeMap<String, Vec<String>>) {
    if let Some(types) = row["security_types"].as_array() {
        let types: BTreeSet<_> = types
            .iter()
            .take(32)
            .filter_map(|value| printable(value, 80))
            .collect();
        if !types.is_empty() {
            details.insert(
                "Reported security advertisements".into(),
                types.into_iter().collect(),
            );
        }
    }
    if row["passwordless"] == true {
        details.insert(
            "Reported access outcome".into(),
            vec!["Source reported a session without authentication".into()],
        );
    }
    if row["tls"] == true {
        details.insert(
            "Reported encrypted security option".into(),
            vec!["Advertised; announcement alone does not establish encrypted access".into()],
        );
    }
    named_fields(
        &row["certificate"],
        details,
        &[
            ("tls_version", "Reported TLS version"),
            ("cipher_suite", "Reported TLS cipher"),
        ],
    );
    if let (Some(width), Some(height)) =
        (row["screen_width"].as_u64(), row["screen_height"].as_u64())
        && (1..=8192).contains(&width)
        && (1..=8192).contains(&height)
    {
        details.insert(
            "Reported screen size".into(),
            vec![format!("{width} × {height}")],
        );
    }
}

fn observation(source: Source, row: &Value, time: u64) -> Option<Observation> {
    let (tool, protocol, check_id) = source.names();
    let mut details = BTreeMap::from([("Source".into(), vec![tool.into()])]);
    let (host, port, metadata, recorded) = match source {
        Source::Rdpshot if row["state"] == "open" => {
            let service = row.get("service")?;
            rdp_details(service, &mut details)?;
            (
                &row["endpoint"]["address"],
                &row["endpoint"]["port"],
                service,
                &row["updated_at"],
            )
        }
        Source::Vncshot if row["open"] == true && row["rfb"] == true => {
            vnc_details(row, &mut details);
            (&row["ip"], &row["port"], row, &row["timestamp"])
        }
        _ => return None,
    };
    let host: IpAddr = host.as_str()?.parse().ok()?;
    let port = u16::try_from(port.as_u64()?)
        .ok()
        .filter(|port| *port != 0)?;
    let endpoint = crate::native_wire::Endpoint {
        address: (host, port).into(),
        host: "",
        interface: "",
        tls: false,
    };
    if !endpoint.is_unicast() {
        return None;
    }
    let recorded = timestamp(recorded)
        .and_then(|stamp| u64::try_from(stamp).ok())
        .filter(|stamp| *stamp > 0 && *stamp <= time);
    if let Some(stamp) = recorded {
        details.insert(
            "Source observation (UTC)".into(),
            vec![crate::time_format::unix_utc(stamp)],
        );
    }
    let evidence = format!(
        "Historical {tool} report evidence; Cumo did not revalidate this endpoint, certificate trust or effective access policy."
    );
    let service = Service {
        port,
        protocol: "TCP".into(),
        name: protocol.into(),
        basis: format!("Imported {tool} report"),
        evidence: evidence.clone(),
        web_pages: vec![],
        desktop_captures: vec![],
        web_probe_error: None,
        fingerprint: Fingerprint {
            service_name: Some(protocol.into()),
            certificate: certificate(source, &metadata["certificate"]),
            protocol_checks: vec![ResultRow {
                id: check_id.into(),
                title: format!("{protocol} posture reported by {tool}"),
                status: "observed".into(),
                severity: "info".into(),
                evidence,
                details,
                ..Default::default()
            }],
            ..Default::default()
        },
        audit: Default::default(),
        exposure_observations: vec![],
    };
    Some(Observation {
        host,
        time: recorded,
        service,
    })
}

pub(crate) fn import(db: &mut Store, body: &[u8]) -> Result<Value, String> {
    if body.len() > MAX_REPORT_BYTES {
        return Err("Remote desktop report exceeds 4 MiB".into());
    }
    if db.workspace.tasks.len() >= 200 {
        return Err("Export and remove tasks before exceeding 200 tasks".into());
    }
    let input: Import = serde_json::from_slice(body)
        .map_err(|_| "Invalid remote desktop report request".to_owned())?;
    let rows = match input.source {
        Source::Rdpshot => input.document.as_array(),
        Source::Vncshot if input.document["tool"] == "vncshot" => input.document["results"].as_array(),
        Source::Vncshot => None,
    }.ok_or("Expected an rdpshot hosts.json array or a vncshot JSON results document matching the selected source")?;
    if rows.is_empty() || rows.len() > MAX_ROWS {
        return Err("Remote desktop report must contain 1–1024 rows".into());
    }
    let time = now();
    let mut observed = BTreeMap::<_, Observation>::new();
    for row in rows {
        let Some(record) = observation(input.source, row, time) else {
            continue;
        };
        let key = (record.host, record.service.port);
        if observed
            .get(&key)
            .is_none_or(|previous| record.time > previous.time)
        {
            observed.insert(key, record);
        }
    }
    if observed.is_empty() {
        return Err(
            "No observed RDP or VNC endpoints with valid IP addresses and ports were found".into(),
        );
    }
    let count = observed.len();
    let earliest = observed.values().filter_map(|row| row.time).min();
    let latest = observed.values().filter_map(|row| row.time).max();
    let mut assets = BTreeMap::<IpAddr, Vec<Service>>::new();
    let mut ports = BTreeSet::new();
    for row in observed.into_values() {
        crate::identification::validate_fingerprint(&row.service.fingerprint)?;
        ports.insert(row.service.port);
        assets.entry(row.host).or_default().push(row.service);
    }
    let (tool, _, _) = input.source.names();
    let task_id = crate::operations::id("desktop-import");
    let targets = assets
        .keys()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    let task = Task {
        id: task_id.clone(),
        name: format!("{tool} evidence import"),
        targets,
        exclusions: String::new(),
        ports: ports
            .into_iter()
            .map(|port| port.to_string())
            .collect::<Vec<_>>()
            .join(","),
        status: "imported".into(),
        created_at: earliest.unwrap_or(0),
        finished_at: latest,
        scheduled_at: 0,
        checked: count,
        total: count,
        assets: assets
            .into_iter()
            .map(|(host, services)| Asset {
                host: host.to_string(),
                services,
                notes: String::new(),
                tags: String::new(),
                discovery: Default::default(),
            })
            .collect(),
        findings: vec![],
        error: None,
        assessments: false,
        advanced: crate::advanced::Options {
            tcp: true,
            host_liveness: false,
            ..Default::default()
        },
        scan_tuning: None,
        web_scan: false,
        safe_discovery: None,
        nuclei: None,
        nuclei_report: Default::default(),
        rule_ids: None,
        custom_rule_snapshot: vec![],
        phase: IMPORT_PHASE.into(),
        discovery_mode: String::new(),
        random_scan_ip: false,
        deep_analysis: false,
        audit: Default::default(),
        append_mode: false,
        network_interface: String::new(),
        http_proxy: String::new(),
    };
    crate::operations::register_imports(&mut db.workspace, std::slice::from_ref(&task));
    db.workspace.tasks.insert(0, task);
    db.event(format!(
        "Imported {count} remote desktop observations from {tool}"
    ));
    Ok(json!({"task_id":task_id,"imported":count,"skipped":rows.len()-count}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    #[test]
    fn imports_both_report_formats_as_historical_metadata() {
        let dir = std::env::temp_dir().join(crate::operations::id("desktop-report-test"));
        let store = Arc::new(Mutex::new(Store::open(&dir).unwrap()));
        let post = |route, value: Value| {
            crate::api::dispatch(&store, "POST", route, &serde_json::to_vec(&value).unwrap())
        };
        let route = "/api/import/remote-desktop";
        let rdp = post(route, json!({"source":"rdpshot","document":[
            {"endpoint":{"address":"192.0.2.10","port":3390},"state":"open",
             "updated_at":"2025-01-02T03:04:05.123+03:00",
             "service":{"negotiated_protocol":2,"nla_required":true,"tls_version":"TLS 1.2",
                "login_users":["PRIVATE_ACCOUNT_FIXTURE"], "evidence":{"secret":"PRIVATE_TEXT_FIXTURE"}}},
            {"endpoint":{"address":"192.0.2.10","port":3390},"state":"open",
             "updated_at":"2024-01-01T00:00:00Z", "service":{"negotiated_protocol":0}},
            {"endpoint":{"address":"192.0.2.11","port":3389},"state":"closed"},
            {"endpoint":{"address":"192.0.2.12","port":3389},"state":"open",
             "service":{"negotiated_protocol":1}}
        ]})).unwrap();
        assert_eq!(
            (rdp["imported"].as_u64(), rdp["skipped"].as_u64()),
            (Some(2), Some(2))
        );
        let vnc = post(route, json!({"source":"vncshot","document":{
            "tool":"vncshot","results":[
                {"ip":"2001:db8::42","port":5990,"open":true,"rfb":true,"tls":true,
                 "timestamp":"2025-02-03T04:05:06Z","security_types":["VeNCrypt","VNC authentication"],
                 "certificate":{"sha256_fingerprint":"01".repeat(32),"subject":"Fixture certificate",
                     "not_before":"2025-01-01T00:00:00Z","not_after":"2025-12-31T23:59:59Z"},
                 "password":"PRIVATE_PASSWORD_FIXTURE","note":"PRIVATE_NOTE_FIXTURE",
                 "screenshot":"../../PRIVATE_FILE_FIXTURE.png"},
                {"ip":"192.0.2.11","port":5900,"open":true,"rfb":false},
                {"ip":"224.0.0.1","port":5900,"open":true,"rfb":true}
            ]
        }})).unwrap();
        assert_eq!(
            (vnc["imported"].as_u64(), vnc["skipped"].as_u64()),
            (Some(1), Some(2))
        );
        assert!(post(route, json!({"source":"rdpshot","document":{"results":[]}})).is_err());
        let rdp_id = rdp["task_id"].as_str().unwrap();
        let rerun = format!("/api/tasks/{rdp_id}/rerun");
        assert!(post(&rerun, json!({})).is_err());
        assert!(
            post(
                "/api/operations/monitor",
                json!({
                    "source_task":rdp_id,"name":"Fixture","interval_seconds":3600,"enabled":true
                })
            )
            .is_err()
        );
        let exported = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
        let roundtrip_dir = dir.join("roundtrip");
        let roundtrip = Arc::new(Mutex::new(Store::open(&roundtrip_dir).unwrap()));
        crate::api::dispatch(
            &roundtrip,
            "POST",
            "/api/import",
            &serde_json::to_vec(&exported).unwrap(),
        )
        .unwrap();
        let restored = roundtrip.lock().unwrap();
        assert_eq!(restored.workspace.tasks.len(), 2);
        assert!(restored.workspace.tasks.iter().all(is_imported_evidence));
        assert_eq!(restored.workspace.tasks[1].total, 2);
        drop(restored);
        drop(roundtrip);
        drop(store);
        let db = Store::open(&dir).unwrap();
        assert_eq!(db.workspace.tasks.len(), 2);
        assert!(db.workspace.tasks.iter().all(is_imported_evidence));
        assert!(!db.has_active_scan());
        assert!(crate::operations::certificates(&db.workspace).is_empty());
        let vnc = &db.workspace.tasks[0].assets[0].services[0];
        assert_eq!(vnc.fingerprint.protocol_checks[0].id, "imported-vncshot");
        assert!(
            vnc.fingerprint
                .certificate
                .as_ref()
                .unwrap()
                .not_after
                .is_some()
        );
        let rdp = &db.workspace.tasks[1].assets[0].services[0];
        assert_eq!(
            rdp.fingerprint.protocol_checks[0].details["Recorded security selection"],
            ["CredSSP"]
        );
        assert!(rdp.fingerprint.service_detection.is_none() && vnc.desktop_captures.is_empty());
        let persisted = serde_json::to_string(&db.workspace).unwrap();
        assert!(!persisted.contains("PRIVATE_"));
        drop(db);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
