// SPDX-License-Identifier: AGPL-3.0-only
//! Reproducible workspace-state and persistence measurements for `cumo-dev`.
//!
//! The development binary links only `serde` and `serde_json`, so it cannot call
//! `crate::api::dispatch` or `Store` directly. This harness therefore rebuilds
//! the JSON shape of the `/api/state`, summary, revision and paged-detail
//! responses from a deterministic synthetic fixture and measures construction
//! plus serialization. The persistence measurement replays `Store::change`:
//! workspace clone, snapshot serialization, and durable temporary-file rename.
//!
//! Constant API catalogs that live in the main binary (factory credentials,
//! exposure rules, dictionaries, Nuclei status and vulnerability intelligence)
//! are represented by empty placeholders. Arrays that scale with the fixture
//! (assets, services, findings, web pages and web-scan detail) are complete.
//! No network probe is performed and the temporary workspace is removed.

use serde_json::{Value, json};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    process,
    time::Instant,
};

const DEFAULT_SERVICES: &str = "1000,5000,10000";
const DEFAULT_SAMPLES: usize = 20;
const DEFAULT_WARMUPS: usize = 3;
const MAX_SERVICES: usize = 100_000;
const SERVICES_PER_ASSET: usize = 8;
const FINDINGS_PER_SERVICE: usize = 1;
const WEB_PAGES_PER_SERVICE: usize = 3;
const WEB_SERVICE_EVERY: usize = 5;
const EVENT_COUNT: usize = 200;
const FINDING_REOPEN_EVERY: usize = 11;
const FIXED_TIMESTAMP: u64 = 1_700_000_000;
const FIXED_REVISION: u64 = 42;
const TASK_ID: &str = "bench-task";
const PAGE_LIMIT: usize = 100;
const BUF_WRITER_CAPACITY: usize = 262_144;
const PROFILE: &str = if cfg!(debug_assertions) {
    "debug"
} else {
    "release"
};

/// Fixed port/protocol/name tuples keep every run reproducible.
const PORTS: [(u16, &str); 8] = [
    (22, "ssh"),
    (80, "http"),
    (443, "https"),
    (445, "smb"),
    (3389, "rdp"),
    (3306, "mysql"),
    (5432, "postgresql"),
    (8080, "http-proxy"),
];

const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];

pub fn run(args: &[String]) -> Result<(), String> {
    let options = Options::parse(args)?;
    for services in &options.services {
        let workspace = TempWorkspace::create(*services)?;
        run_size(&workspace, *services, options.samples, options.warmups)?;
    }
    Ok(())
}

struct Options {
    services: Vec<usize>,
    samples: usize,
    warmups: usize,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut sizes = Vec::new();
        let mut samples = DEFAULT_SAMPLES;
        let mut warmups = DEFAULT_WARMUPS;
        let mut index = 0;
        while index < args.len() {
            let key = args[index].as_str();
            let value = args
                .get(index + 1)
                .ok_or_else(|| format!("{key} requires a value"))?;
            match key {
                "--services" => {
                    for part in value.split(',') {
                        let size = parse_positive(part, "--services")?;
                        if size > MAX_SERVICES {
                            return Err(format!(
                                "--services values must not exceed {MAX_SERVICES}"
                            ));
                        }
                        if !sizes.contains(&size) {
                            sizes.push(size);
                        }
                    }
                }
                "--samples" => samples = parse_positive(value, "--samples")?,
                "--warmups" => warmups = parse_positive(value, "--warmups")?,
                other => return Err(format!("Unknown bench-state option: {other}")),
            }
            index += 2;
        }
        if sizes.is_empty() {
            for part in DEFAULT_SERVICES.split(',') {
                sizes.push(parse_positive(part, "--services")?);
            }
        }
        Ok(Self {
            services: sizes,
            samples,
            warmups,
        })
    }
}

fn parse_positive(value: &str, key: &str) -> Result<usize, String> {
    let number = value
        .trim()
        .parse::<usize>()
        .map_err(|_| format!("{key} requires a positive integer, got {value:?}"))?;
    if number == 0 {
        return Err(format!("{key} requires a positive integer"));
    }
    Ok(number)
}

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn create(services: usize) -> Result<Self, String> {
        let path =
            std::env::temp_dir().join(format!("cumo-dev-bench-state-{}-{services}", process::id()));
        if path.exists() {
            fs::remove_dir_all(&path)
                .map_err(|error| format!("Reset benchmark workspace: {error}"))?;
        }
        fs::create_dir_all(&path)
            .map_err(|error| format!("Create benchmark workspace: {error}"))?;
        Ok(Self { path })
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn run_size(
    workspace: &TempWorkspace,
    services: usize,
    samples: usize,
    warmups: usize,
) -> Result<(), String> {
    let web_services = web_service_count(services);
    println!(
        "{}",
        json!({
            "bench": "cumo-dev bench-state",
            "profile": PROFILE,
            "services": services,
            "assets": asset_count(services),
            "findings": services * FINDINGS_PER_SERVICE,
            "web_services": web_services,
            "web_pages": web_services * WEB_PAGES_PER_SERVICE,
            "events": EVENT_COUNT,
            "samples": samples,
            "warmups": warmups,
        })
    );

    report("state_full", services, samples, warmups, || {
        serialize(&state_value(services, false))
    })?;
    report("state_summary", services, samples, warmups, || {
        serialize(&state_value(services, true))
    })?;
    report("state_revision", services, samples, warmups, || {
        serialize(&json!({"revision": FIXED_REVISION, "tasks": 1}))
    })?;
    report("task_detail_page", services, samples, warmups, || {
        measure_task_detail_page(services)
    })?;

    // Store::change clones the current workspace before applying one mutation.
    let database = database_value(services);
    report("mutation_clone_save", services, samples, warmups, || {
        mutation_once(&database, &workspace.path.join("workspace.json"))
    })?;
    Ok(())
}

fn report(
    metric: &str,
    services: usize,
    samples: usize,
    warmups: usize,
    mut measure: impl FnMut() -> Result<usize, String>,
) -> Result<(), String> {
    for _ in 0..warmups {
        measure()?;
    }
    let mut durations = Vec::with_capacity(samples);
    let mut bytes = 0;
    for _ in 0..samples {
        let start = Instant::now();
        bytes = measure()?;
        durations.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    durations.sort_unstable_by(f64::total_cmp);
    println!(
        "{}",
        json!({
            "metric": metric,
            "profile": PROFILE,
            "services": services,
            "samples": samples,
            "warmups": warmups,
            "median_ms": round_ms(median(&durations)),
            "p95_ms": round_ms(percentile(&durations, 95.0)),
            "bytes": bytes,
        })
    );
    Ok(())
}

fn median(sorted: &[f64]) -> f64 {
    let middle = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    }
}

/// Nearest-rank percentile; `sorted` must already be ascending.
fn percentile(sorted: &[f64], percentile: f64) -> f64 {
    let rank = ((percentile / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn round_ms(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

fn serialize(value: &Value) -> Result<usize, String> {
    serde_json::to_vec(value)
        .map(|bytes| bytes.len())
        .map_err(|error| format!("Serialize benchmark payload: {error}"))
}

fn measure_task_detail_page(services: usize) -> Result<usize, String> {
    let mut task = task_value(services, true);
    apply_page(&mut task, 0, PAGE_LIMIT)?;
    serialize(&json!({"task": task, "events": events_value()}))
}

/// Mirrors `api::apply_workspace_page`: page nested arrays and record totals.
fn apply_page(value: &mut Value, offset: usize, limit: usize) -> Result<(), String> {
    for key in ["assets", "findings"] {
        let Some(array) = value.get_mut(key).and_then(Value::as_array_mut) else {
            continue;
        };
        let total = array.len();
        *array = array.iter().skip(offset).take(limit).cloned().collect();
        value["pagination"][key] = json!({
            "offset": offset,
            "limit": limit,
            "total": total,
        });
    }
    Ok(())
}

/// Replays the durable snapshot path from `store::persistence::write_locked`.
fn mutation_once(database: &Value, path: &Path) -> Result<usize, String> {
    let mut copy = database.clone();
    let events = copy
        .get_mut("events")
        .and_then(Value::as_array_mut)
        .ok_or("Benchmark database is missing its events array")?;
    events.push(json!({
        "timestamp": FIXED_TIMESTAMP,
        "message": "Synthetic benchmark mutation",
    }));

    let temporary = path.with_extension("json.tmp");
    let mut options = OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(&temporary)
        .map_err(|error| format!("Open benchmark snapshot: {error}"))?;
    {
        let mut writer = BufWriter::with_capacity(BUF_WRITER_CAPACITY, &mut file);
        serde_json::to_writer(&mut writer, &copy)
            .map_err(|error| format!("Serialize benchmark snapshot: {error}"))?;
        writer
            .flush()
            .map_err(|error| format!("Write benchmark snapshot: {error}"))?;
    }
    file.sync_all()
        .map_err(|error| format!("Sync benchmark snapshot: {error}"))?;
    fs::rename(&temporary, path).map_err(|error| format!("Commit benchmark snapshot: {error}"))?;
    if let Some(parent) = path.parent() {
        File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| format!("Sync benchmark directory: {error}"))?;
    }
    fs::metadata(path)
        .map(|metadata| metadata.len() as usize)
        .map_err(|error| format!("Stat benchmark snapshot: {error}"))
}

fn asset_count(services: usize) -> usize {
    services.div_ceil(SERVICES_PER_ASSET)
}

fn web_service_count(services: usize) -> usize {
    (0..services)
        .filter(|index| index % WEB_SERVICE_EVERY == WEB_SERVICE_EVERY - 1)
        .count()
}

fn host_for(asset: usize) -> String {
    format!("10.0.{}.{}", asset / 250, asset % 250 + 1)
}

fn state_value(services: usize, summary: bool) -> Value {
    let tasks = if summary {
        json!([summary_task_value(services)])
    } else {
        json!([task_value(services, true)])
    };
    let mut value = json!({
        "version": 1,
        "settings": settings_value(),
        "revision": FIXED_REVISION,
        "tasks": tasks,
        "events": events_value(),
        "custom_rules": [],
        "operations_status": {"alerts": 0, "monitors": 0},
        "nvd_imported_at": null,
        "kev_imported_at": null,
    });
    if !summary {
        // Constant catalogs are not linked into the development binary.
        value["vulnerability_intel_status"] = json!({
            "records": 0,
            "cves": 0,
            "kev_ids": 0,
            "kev_matches": 0,
            "epss_scores": 0,
            "nvd_imported_at": null,
            "kev_imported_at": null,
            "epss_imported_at": null,
            "mirror": null,
        });
        value["nuclei_status"] = json!({"enabled": true, "available": false});
        value["factory_credentials"] = json!([]);
        value["exposure_rules"] = json!([]);
        value["dictionaries"] = json!([]);
    }
    value
}

fn summary_task_value(services: usize) -> Value {
    json!({
        "id": TASK_ID,
        "name": "Benchmark workspace",
        "targets": "10.0.0.0/8",
        "ports": "22,80,443,445,3389,3306,5432,8080",
        "status": "completed",
        "phase": "done",
        "checked": services,
        "total": services,
        "created_at": FIXED_TIMESTAMP,
        "scheduled_at": FIXED_TIMESTAMP,
        "finished_at": FIXED_TIMESTAMP + 120,
        "error": null,
        "append_mode": false,
        "web_scan": false,
        "asset_count": asset_count(services),
        "service_count": services,
        "finding_count": services * FINDINGS_PER_SERVICE,
        "open_finding_count": open_finding_count(services),
    })
}

fn task_value(services: usize, api_fields: bool) -> Value {
    let mut task = json!({
        "web_scan": false,
        "safe_discovery": null,
        "nuclei": null,
        "nuclei_report": {},
        "id": TASK_ID,
        "name": "Benchmark workspace",
        "targets": "10.0.0.0/8",
        "exclusions": "",
        "ports": "22,80,443,445,3389,3306,5432,8080",
        "status": "completed",
        "created_at": FIXED_TIMESTAMP,
        "scheduled_at": FIXED_TIMESTAMP,
        "finished_at": FIXED_TIMESTAMP + 120,
        "checked": services,
        "total": services,
        "assets": assets_value(services),
        "findings": findings_value(services),
        "error": null,
        "assessments": true,
        "advanced": advanced_value(),
        "rule_ids": null,
        "custom_rule_snapshot": [],
        "phase": "done",
        "discovery_mode": "socket",
        "random_scan_ip": true,
        "deep_analysis": true,
        "audit": audit_value(),
        "append_mode": false,
        "network_interface": "",
        "http_proxy": "",
    });
    if api_fields {
        task["web_execution"] = json!(web_execution_value(services));
        task["web_finding_contexts"] = json!(finding_contexts_value(services));
        task["speed_limits"] = json!({
            "tcp_workers": 16,
            "web_workers": 8,
            "timeout_ms": 600,
        });
    }
    task
}

/// Equivalent of the workspace snapshot plus scalar/host containers.
fn database_value(services: usize) -> Value {
    json!({
        "detection": {},
        "ad_reports": [],
        "ad_discoveries": {},
        "safe_scans": {},
        "assurance": {},
        "operations": {},
        "version": 1,
        "settings": settings_value(),
        "tasks": [task_value(services, false)],
        "events": events_value(),
        "task_logs": {},
        "custom_rules": [],
        "dictionary_overrides": {},
        "vulnerability_intel": [],
        "nvd_imported_at": null,
        "kev_ids": [],
        "kev_imported_at": null,
        "epss_scores": {},
        "epss_imported_at": null,
    })
}

fn assets_value(services: usize) -> Value {
    let mut assets = Vec::with_capacity(asset_count(services));
    let mut index = 0;
    while index < services {
        let count = SERVICES_PER_ASSET.min(services - index);
        let asset_index = assets.len();
        let host = host_for(asset_index);
        let services = (0..count)
            .map(|slot| service_value(&host, index + slot))
            .collect::<Vec<_>>();
        assets.push(json!({
            "host": host,
            "services": services,
            "notes": "",
            "tags": "",
            "discovery": {
                "host_checks": [],
                "identity_evidence": [],
                "address": null,
                "ping": null,
                "liveness": null,
                "udp": [],
                "os_fingerprint": null,
                "network_path": null,
                "neighbor": null,
            },
        }));
        index += count;
    }
    Value::Array(assets)
}

fn service_value(host: &str, index: usize) -> Value {
    let (port, name) = PORTS[index % PORTS.len()];
    let has_web_pages = index % WEB_SERVICE_EVERY == WEB_SERVICE_EVERY - 1;
    let web_pages = if has_web_pages {
        (0..WEB_PAGES_PER_SERVICE)
            .map(|page| {
                json!({
                    "url": format!("http://{host}:{port}/page{page}"),
                    "scheme": "http",
                    "status_code": 200,
                    "content_type": "text/html; charset=utf-8",
                    "title": format!("Benchmark page {page}"),
                    "screenshot": null,
                    "screenshot_error": null,
                    "authenticated": false,
                })
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let fingerprint = if has_web_pages || index.is_multiple_of(3) {
        typical_fingerprint(host, port, has_web_pages)
    } else {
        empty_fingerprint()
    };
    json!({
        "port": port,
        "protocol": "tcp",
        "name": name,
        "evidence": format!("Synthetic {name} banner on {host}:{port}"),
        "basis": "banner",
        "web_pages": web_pages,
        "desktop_captures": [],
        "web_probe_error": null,
        "fingerprint": fingerprint,
        "audit": audit_value(),
        "exposure_observations": [],
    })
}

fn empty_fingerprint() -> Value {
    json!({
        "identity_evidence": [],
        "service_detection": null,
        "safe_observation": null,
        "resolved_address": null,
        "inventory_cpes": [],
        "inventory_checks": [],
        "protocol_checks": [],
        "detection_checks": [],
        "certificate": null,
        "mac_address": null,
        "hardware_vendor": null,
        "service_name": null,
        "vendor": null,
        "product": null,
        "version": null,
        "operating_system": null,
        "os_confidence": "",
        "device_class": null,
        "os_hints": [],
        "tcp_stack": null,
        "edge_services": [],
        "fid": null,
        "web_fids": {},
        "hostname": null,
        "technologies": [],
        "packages": [],
        "evidence": [],
        "errors": [],
    })
}

fn typical_fingerprint(host: &str, port: u16, has_web_pages: bool) -> Value {
    let mut fingerprint = empty_fingerprint();
    fingerprint["resolved_address"] = json!(format!("{host}:{port}"));
    fingerprint["service_name"] = json!("synthetic-service");
    fingerprint["technologies"] = json!([{
        "name": "nginx",
        "version": "1.24.0",
        "evidence": "Server header",
    }]);
    fingerprint["evidence"] = json!(["synthetic banner"]);
    if has_web_pages {
        fingerprint["web_scans"] = json!([web_report(host, port)]);
    }
    fingerprint
}

fn web_report(host: &str, port: u16) -> Value {
    let origin = format!("http://{host}:{port}");
    json!({
        "version": 1,
        "assessed_at": FIXED_TIMESTAMP,
        "origin": origin,
        "root": format!("{origin}/"),
        "status": "complete",
        "requests": 12,
        "bytes": 4096,
        "blocked": 0,
        "pages": [],
        "surfaces": [],
        "limitations": [],
        "coverage": {},
        "templates": {},
        "api": {},
    })
}

fn findings_value(services: usize) -> Value {
    let findings = (0..services * FINDINGS_PER_SERVICE)
        .map(|index| {
            let (port, name) = PORTS[index % PORTS.len()];
            let host = host_for(index / SERVICES_PER_ASSET);
            let severity = SEVERITIES[index % SEVERITIES.len()];
            json!({
                "id": format!("bench-finding-{index}"),
                "host": host,
                "port": port,
                "title": format!("Synthetic {name} exposure {index}"),
                "severity": severity,
                "evidence": format!("Synthetic evidence for {host}:{port}"),
                "recommendation": "Review the synthetic fixture finding",
                "rule_id": format!("bench-rule-{}", index % 7),
                "status": if index % FINDING_REOPEN_EVERY == 0 {
                    "verified_issue"
                } else {
                    "open"
                },
                "history": [],
                "finding_type": "exposure_observation",
                "confidence": "observed",
                "vulnerability_id": null,
                "cvss_score": null,
                "known_exploited": false,
                "epss_score": null,
                "epss_percentile": null,
                "references": [],
            })
        })
        .collect::<Vec<_>>();
    Value::Array(findings)
}

fn open_finding_count(services: usize) -> usize {
    (0..services * FINDINGS_PER_SERVICE)
        .filter(|index| index % FINDING_REOPEN_EVERY != 0)
        .count()
}

fn web_execution_value(services: usize) -> Vec<Value> {
    (0..services)
        .filter(|index| index % WEB_SERVICE_EVERY == WEB_SERVICE_EVERY - 1)
        .map(|index| {
            let (port, _) = PORTS[index % PORTS.len()];
            json!({
                "origin": format!("http://{}:{port}", host_for(index / SERVICES_PER_ASSET)),
                "rule_checks": [],
                "families": [],
            })
        })
        .collect()
}

fn finding_contexts_value(services: usize) -> Vec<Value> {
    (0..services * FINDINGS_PER_SERVICE)
        .map(|index| {
            let (port, _) = PORTS[index % PORTS.len()];
            json!({
                "finding_id": format!("bench-finding-{index}"),
                "origin": format!("http://{}:{port}", host_for(index / SERVICES_PER_ASSET)),
                "path": "/",
                "surface": "",
            })
        })
        .collect()
}

fn events_value() -> Value {
    Value::Array(
        (0..EVENT_COUNT)
            .map(|index| {
                json!({
                    "timestamp": FIXED_TIMESTAMP + index as u64,
                    "message": format!("Synthetic task event {index}"),
                })
            })
            .collect(),
    )
}

fn settings_value() -> Value {
    json!({
        "nuclei": {
            "enabled": true,
            "binary_path": "/usr/local/cumo/nuclei/nuclei",
            "templates_path": "/usr/local/cumo/nuclei/templates",
            "extra_template_paths": [],
            "repositories": [],
            "rate_limit": 100,
            "concurrency": 25,
            "bulk_size": 25,
            "timeout_seconds": 7,
            "retries": 1,
            "max_host_errors": 15,
            "max_minutes": 60,
            "headless": false,
            "fuzzing": false,
            "oast": false,
            "interactsh_server": "",
            "minimum_severity": "info",
            "allow_unsigned": false,
        },
        "timeout_ms": 600,
        "workers": 16,
        "theme": "light",
        "language": "en",
        "scan_mode": "pcap",
        "scan_rate_preset": "normal",
        "scan_rate": 2000,
        "socket_concurrency": 256,
        "random_scan_ip": true,
        "deep_analysis": true,
        "network_interface": "",
        "http_proxy": "",
        "exclude_printers": false,
        "report_org_name": "",
        "report_cover_title": "",
        "report_cover_blurb": "",
        "report_logo_png_base64": "",
    })
}

/// Representative subset of `advanced::Options`; unchanged fields do not scale.
fn advanced_value() -> Value {
    json!({
        "tcp": true,
        "web_scanner": {"enabled": true, "max_pages": 200},
        "udp": false,
        "udp_ports": "",
        "icmp_ping": false,
        "host_liveness": true,
        "mdns": false,
        "upnp": false,
        "netbios": false,
        "llmnr": false,
        "os_fingerprinting": false,
        "trace_route": false,
        "trace_port": 33434,
        "trace_hops": 30,
        "local_neighbor": false,
        "arp_discovery": false,
        "extended_checks": true,
        "discovery_profile": "",
        "sap_control": false,
        "coap_resource": "",
        "dns_zone": "",
        "dns_record_types": [],
        "ldap_search_base": "",
        "http_metadata_paths": [],
        "http_virtual_hosts": [],
        "socks_echo_target": "",
        "ssh_userauth_username": "",
        "ssh_userauth_public_key": "",
        "ssh_userauth_hostkey": "",
        "mms_identify": false,
        "afp_guest_inventory": false,
        "nrpe_checks": [],
        "ftp_data_ports": [],
        "cics_inventory": false,
        "netbus_inventory": false,
        "netbus_anonymous_check": false,
        "known_tls_fingerprints": [],
        "dns_candidates": [],
        "dns_ipv6_scope": "",
        "irc_guest_inventory": false,
        "irc_channels": [],
        "tftp_filenames": [],
        "tftp_transfer_ports": [],
        "smb_inventory": false,
        "smb_server_inventory": false,
        "smb_account_inventory": false,
        "smb_service_inventory": false,
        "smb_registry_inventory": false,
        "profinet_cm_lookup": false,
        "ntp_monitor_inventory": false,
        "sip_user_candidates": [],
        "kerberos_realm": "",
        "kerberos_user_candidates": [],
        "oracle_sid": "",
    })
}

fn audit_value() -> Value {
    json!({
        "enabled": false,
        "factory_defaults": true,
        "safety_profile": "conservative",
        "dictionary_source": "auto",
        "protocols": [],
        "usernames": [],
        "domain": "",
        "http_path": "/",
        "mssql_ca_certificates": "",
        "omp_ca_certificates": "",
        "form_username_field": "username",
        "form_password_field": "password",
        "max_attempts": 3,
        "delay_ms": 2000,
        "credential_mode": "",
    })
}
