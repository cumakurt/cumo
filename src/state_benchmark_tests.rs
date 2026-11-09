// SPDX-License-Identifier: AGPL-3.0-only
#![cfg(test)]
//! Ignored production-path benchmark for workspace polling and persistence.
//!
//! `cumo-dev bench-state` is a separate binary that links only `serde` and
//! `serde_json`, so it cannot call `api::dispatch` or `Store`. It rebuilds the
//! response payload from a synthetic fixture instead. These tests build a real
//! `Store` fixture and measure the same code paths the HTTP server uses, so the
//! numbers include production projection and serialization work.
//!
//! The fixture is deterministic and in-memory only: no probe, socket or HTTP
//! request is performed. Run manually with:
//!
//! ```text
//! CUMO_BENCH_SERVICES=1000,5000 \
//!   cargo test --release --offline --bin cumo state_benchmark -- \
//!   --ignored --nocapture --test-threads=1
//! ```

use crate::{
    api,
    fingerprint::{Fingerprint, Technology},
    model::{Asset, Event, Finding, Service, Task, WebPage, Workspace},
    scanner::SharedStore,
    store::Store,
};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
    process,
    sync::{Arc, Mutex},
    time::Instant,
};

const DEFAULT_SERVICES: &str = "1000,5000";
const DEFAULT_SAMPLES: usize = 20;
const WARMUPS: usize = 3;
const MAX_SERVICES: usize = 100_000;
const SERVICES_PER_ASSET: usize = 8;
const WEB_SERVICE_EVERY: usize = 5;
const WEB_PAGES_PER_SERVICE: usize = 3;
const EVENT_COUNT: usize = 200;
const FINDING_REOPEN_EVERY: usize = 11;
const FIXED_TIMESTAMP: u64 = 1_700_000_000;
const TASK_ID: &str = "bench-task";
const PAGE_LIMIT: usize = 100;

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

#[test]
#[ignore = "manual benchmark; builds large synthetic workspaces"]
fn state_benchmark_production_paths() -> Result<(), String> {
    let sizes = services_from_env()?;
    let samples = positive_env("CUMO_BENCH_SAMPLES", DEFAULT_SAMPLES)?;
    for services in sizes {
        run_size(services, samples, WARMUPS)?;
    }
    Ok(())
}

fn services_from_env() -> Result<Vec<usize>, String> {
    let raw = std::env::var("CUMO_BENCH_SERVICES").unwrap_or_else(|_| DEFAULT_SERVICES.to_owned());
    let mut sizes = Vec::new();
    for part in raw
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
    {
        let size: usize = part
            .parse()
            .map_err(|_| format!("CUMO_BENCH_SERVICES requires positive integers, got {part:?}"))?;
        if size == 0 || size > MAX_SERVICES {
            return Err(format!(
                "CUMO_BENCH_SERVICES values must be between 1 and {MAX_SERVICES}"
            ));
        }
        if !sizes.contains(&size) {
            sizes.push(size);
        }
    }
    if sizes.is_empty() {
        return Err("CUMO_BENCH_SERVICES must contain at least one size".into());
    }
    Ok(sizes)
}

fn positive_env(name: &str, default: usize) -> Result<usize, String> {
    match std::env::var(name) {
        Ok(raw) => {
            let value: usize = raw
                .trim()
                .parse()
                .map_err(|_| format!("{name} requires a positive integer, got {raw:?}"))?;
            if value == 0 {
                return Err(format!("{name} requires a positive integer"));
            }
            Ok(value)
        }
        Err(_) => Ok(default),
    }
}

fn run_size(services: usize, samples: usize, warmups: usize) -> Result<(), String> {
    let workspace = synthetic_workspace(services);
    let workspace_bytes =
        serde_json::to_vec(&workspace).map_err(|error| format!("Serialize fixture: {error}"))?;

    let main_directory = TempWorkspace::create(&format!("main-{services}"))?;
    let progress_directory = TempWorkspace::create(&format!("progress-{services}"))?;
    let store = open_store(main_directory.path(), workspace)?;

    let detail_path = format!("/api/tasks/{TASK_ID}/workspace?offset=0&limit={PAGE_LIMIT}");

    report("state_full", services, samples, warmups, || {
        dispatch_serialized(&store, "/api/state")
    })?;
    report("state_summary", services, samples, warmups, || {
        dispatch_serialized(&store, "/api/state?view=summary")
    })?;
    report("state_revision", services, samples, warmups, || {
        dispatch_serialized(&store, "/api/state/revision")
    })?;
    report("task_detail_page", services, samples, warmups, || {
        dispatch_serialized(&store, &detail_path)
    })?;
    report("mutation_clone_save", services, samples, warmups, || {
        mutation_once(&store)
    })?;
    report(
        "progress_prepare_commit",
        services,
        samples,
        warmups,
        || progress_once(progress_directory.path(), &workspace_bytes),
    )?;
    Ok(())
}

fn open_store(directory: &Path, workspace: Workspace) -> Result<SharedStore, String> {
    let mut store = Store::open(directory)?;
    store.workspace = workspace;
    store.save()?;
    Ok(Arc::new(Mutex::new(store)))
}

/// Production `GET` dispatch plus response serialization, as the server emits it.
fn dispatch_serialized(store: &SharedStore, path: &str) -> Result<(f64, usize), String> {
    let start = Instant::now();
    let value = api::dispatch(store, "GET", path, b"")?;
    let bytes = serde_json::to_vec(&value)
        .map_err(|error| format!("Serialize {path}: {error}"))?
        .len();
    Ok((elapsed_ms(start), bytes))
}

/// Full `Store::change` cycle: workspace clone, mutation, durable snapshot save.
fn mutation_once(store: &SharedStore) -> Result<(f64, usize), String> {
    let start = Instant::now();
    let path = {
        let mut store = store.lock().map_err(|_| "Workspace lock failed")?;
        store.change(|db| {
            db.workspace.events.push(Event {
                timestamp: FIXED_TIMESTAMP,
                message: "Synthetic benchmark mutation".into(),
            });
            Ok(())
        })?;
        store.path.clone()
    };
    let elapsed = elapsed_ms(start);
    let bytes = fs::metadata(&path)
        .map_err(|error| format!("Stat benchmark snapshot: {error}"))?
        .len() as usize;
    Ok((elapsed, bytes))
}

/// `prepare_progress` + `commit` cycle.
///
/// Production throttles progress snapshots to one per 30 seconds per `Store`, so
/// each sample opens a fresh store from the same fixture and times only the
/// progress cycle, not the fixture load.
fn progress_once(directory: &Path, workspace_bytes: &[u8]) -> Result<(f64, usize), String> {
    let path = directory.join("workspace.json");
    fs::write(&path, workspace_bytes)
        .map_err(|error| format!("Prepare progress fixture: {error}"))?;
    let mut store = Store::open(directory)?;
    let start = Instant::now();
    let snapshot = store
        .prepare_progress()?
        .ok_or_else(|| "progress snapshot was unexpectedly throttled".to_owned())?;
    snapshot.commit()?;
    let elapsed = elapsed_ms(start);
    let bytes = fs::metadata(&path)
        .map_err(|error| format!("Stat progress snapshot: {error}"))?
        .len() as usize;
    Ok((elapsed, bytes))
}

fn report(
    metric: &str,
    services: usize,
    samples: usize,
    warmups: usize,
    mut measure: impl FnMut() -> Result<(f64, usize), String>,
) -> Result<(), String> {
    for _ in 0..warmups {
        measure()?;
    }
    let mut durations = Vec::with_capacity(samples);
    let mut bytes = 0;
    for _ in 0..samples {
        let (elapsed, sample_bytes) = measure()?;
        durations.push(elapsed);
        bytes = sample_bytes;
    }
    durations.sort_unstable_by(f64::total_cmp);
    println!(
        "{}",
        json!({
            "profile": profile(),
            "services": services,
            "samples": samples,
            "warmups": warmups,
            "metric": metric,
            "median_ms": round_ms(median(&durations)),
            "p95_ms": round_ms(percentile(&durations, 95.0)),
            "bytes": bytes,
        })
    );
    Ok(())
}

fn profile() -> &'static str {
    if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    }
}

fn elapsed_ms(start: Instant) -> f64 {
    start.elapsed().as_secs_f64() * 1000.0
}

/// Nearest-rank percentile; `sorted` must already be ascending.
fn percentile(sorted: &[f64], percentile: f64) -> f64 {
    let rank = ((percentile / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.saturating_sub(1).min(sorted.len() - 1)]
}

fn median(sorted: &[f64]) -> f64 {
    let middle = sorted.len() / 2;
    if sorted.len().is_multiple_of(2) {
        (sorted[middle - 1] + sorted[middle]) / 2.0
    } else {
        sorted[middle]
    }
}

fn round_ms(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn create(label: &str) -> Result<Self, String> {
        let path =
            std::env::temp_dir().join(format!("cumo-state-benchmark-{}-{label}", process::id()));
        if path.exists() {
            fs::remove_dir_all(&path)
                .map_err(|error| format!("Reset benchmark workspace: {error}"))?;
        }
        fs::create_dir_all(&path)
            .map_err(|error| format!("Create benchmark workspace: {error}"))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn synthetic_workspace(services: usize) -> Workspace {
    let mut task = sample_task();
    task.id = TASK_ID.into();
    task.name = "Benchmark workspace".into();
    task.status = "completed".into();
    task.phase = "done".into();
    task.ports = PORTS
        .iter()
        .map(|(port, _)| port.to_string())
        .collect::<Vec<_>>()
        .join(",");
    task.checked = services;
    task.total = services;
    task.finished_at = Some(FIXED_TIMESTAMP + 120);
    task.assets = synthetic_assets(services);
    task.findings = synthetic_findings(services);
    Workspace {
        version: 1,
        tasks: vec![task],
        events: synthetic_events(),
        ..Workspace::default()
    }
}

/// Deserialized from the shipped sample so the fixture tracks the real schema.
fn sample_task() -> Task {
    let document: serde_json::Value =
        serde_json::from_str(include_str!("../examples/sample-tasks.json"))
            .expect("sample task fixture is valid JSON");
    serde_json::from_value(document["tasks"][0].clone())
        .expect("sample task fixture matches the Task schema")
}

fn asset_count(services: usize) -> usize {
    services.div_ceil(SERVICES_PER_ASSET)
}

fn host_for(asset_index: usize) -> String {
    format!("10.0.{}.{}", asset_index / 250, asset_index % 250 + 1)
}

fn synthetic_assets(services: usize) -> Vec<Asset> {
    (0..asset_count(services))
        .map(|asset_index| {
            let host = host_for(asset_index);
            let start = asset_index * SERVICES_PER_ASSET;
            let end = (start + SERVICES_PER_ASSET).min(services);
            Asset {
                host: host.clone(),
                services: (start..end)
                    .map(|index| synthetic_service(&host, index))
                    .collect(),
                notes: String::new(),
                tags: String::new(),
                discovery: Default::default(),
            }
        })
        .collect()
}

fn synthetic_service(host: &str, index: usize) -> Service {
    let (port, name) = PORTS[index % PORTS.len()];
    let has_web_pages = index % WEB_SERVICE_EVERY == WEB_SERVICE_EVERY - 1;
    let web_pages = if has_web_pages {
        (0..WEB_PAGES_PER_SERVICE)
            .map(|page| WebPage {
                url: format!("http://{host}:{port}/page{page}"),
                scheme: "http".into(),
                status_code: 200,
                content_type: "text/html; charset=utf-8".into(),
                title: format!("Benchmark page {page}"),
                screenshot: None,
                screenshot_error: None,
                authenticated: false,
            })
            .collect()
    } else {
        Vec::new()
    };
    Service {
        port,
        protocol: "tcp".into(),
        name: name.into(),
        evidence: format!("Synthetic {name} banner on {host}:{port}"),
        basis: "banner".into(),
        web_pages,
        desktop_captures: Vec::new(),
        web_probe_error: None,
        fingerprint: if has_web_pages {
            typical_fingerprint(host, port)
        } else {
            Fingerprint::default()
        },
        audit: Default::default(),
        exposure_observations: Vec::new(),
    }
}

fn typical_fingerprint(host: &str, port: u16) -> Fingerprint {
    Fingerprint {
        resolved_address: Some(format!("{host}:{port}")),
        service_name: Some("synthetic-service".into()),
        technologies: vec![Technology {
            name: "nginx".into(),
            version: Some("1.24.0".into()),
            evidence: "Server header".into(),
        }],
        evidence: vec!["synthetic banner".into()],
        web_scans: vec![web_report(host, port)],
        ..Fingerprint::default()
    }
}

fn web_report(host: &str, port: u16) -> crate::web_scanner::Report {
    let origin = format!("http://{host}:{port}");
    serde_json::from_value(json!({
        "version": 1,
        "assessed_at": FIXED_TIMESTAMP,
        "origin": origin,
        "root": "",
        "status": "complete",
        "requests": 12,
        "bytes": 0,
        "blocked": 0,
        "pages": [],
        "surfaces": [],
        "limitations": [],
        "coverage": {},
        "templates": {},
        "api": {},
    }))
    .expect("synthetic web scan report is valid")
}

fn synthetic_findings(services: usize) -> Vec<Finding> {
    (0..services)
        .map(|index| {
            let (port, name) = PORTS[index % PORTS.len()];
            let host = host_for(index / SERVICES_PER_ASSET);
            Finding {
                id: format!("bench-finding-{index}"),
                host,
                port,
                title: format!("Synthetic {name} exposure {index}"),
                severity: SEVERITIES[index % SEVERITIES.len()].into(),
                evidence: format!("Synthetic evidence for a {name} service"),
                recommendation: "Review the synthetic fixture finding".into(),
                rule_id: format!("bench-rule-{}", index % 7),
                status: if index % FINDING_REOPEN_EVERY == 0 {
                    "verified_issue"
                } else {
                    "open"
                }
                .into(),
                history: Vec::new(),
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: Vec::new(),
            }
        })
        .collect()
}

fn synthetic_events() -> Vec<Event> {
    (0..EVENT_COUNT)
        .map(|index| Event {
            timestamp: FIXED_TIMESTAMP + index as u64,
            message: format!("Synthetic task event {index}"),
        })
        .collect()
}
