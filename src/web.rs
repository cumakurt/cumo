// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    model::{Service, WebPage},
    scanner::SharedStore,
};
use serde::Serialize;
use std::{
    io::{Read, Write},
    net::SocketAddr,
    path::Path,
    process::{Command, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

pub fn valid_page(page: &WebPage, host: &str, port: u16) -> bool {
    let Ok(target) = crate::targets::Target::parse(host) else {
        return false;
    };
    let expected = crate::targets::http_url(&page.scheme, &target.host, port, &target.path);
    matches!(page.scheme.as_str(), "http" | "https")
        && target
            .scheme
            .as_ref()
            .is_none_or(|scheme| *scheme == page.scheme)
        && target.port.is_none_or(|selected| selected == port)
        && page.url == expected
        && (100..=599).contains(&page.status_code)
        && page.title.len() <= 2000
        && page.content_type.len() <= 512
}
fn resolve_target(command: &mut Command, host: &str, address: SocketAddr) {
    if host.parse::<std::net::IpAddr>().is_err() {
        command.args([
            "--resolve",
            &format!(
                "{host}:{}:{}",
                address.port(),
                crate::targets::authority(&address.ip().to_string())
            ),
        ]);
    }
}

pub fn safe_filename(name: &str) -> bool {
    name.len() > 4
        && name.len() <= 220
        && name.ends_with(".png")
        && name[..name.len() - 4]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

fn response_headers(text: &str) -> Option<(u16, String, String)> {
    text.split("\r\n\r\n")
        .filter_map(|block| {
            let mut lines = block.lines();
            let first = lines.next()?;
            if !first.starts_with("HTTP/") {
                return None;
            }
            let status = first.split_whitespace().nth(1)?.parse::<u16>().ok()?;
            if !(100..=599).contains(&status) {
                return None;
            }
            let content_type = lines
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
                .map(|(_, value)| value.trim().chars().take(512).collect())
                .unwrap_or_default();
            Some((
                status,
                content_type,
                block
                    .lines()
                    .map(|line| {
                        if let Some((name, value)) = line.split_once(':')
                            && name.eq_ignore_ascii_case("set-cookie")
                        {
                            let (cookie, attributes) = value.split_once(';').unwrap_or((value, ""));
                            let cookie_name = cookie.trim().split('=').next().unwrap_or("cookie");
                            format!("Set-Cookie: {cookie_name}=[redacted];{attributes}")
                        } else {
                            line.to_string()
                        }
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
                    .chars()
                    .take(2048)
                    .collect(),
            ))
        })
        .last()
}

pub fn discover(service: &mut Service, address: SocketAddr, host: &str, timeout: Duration) {
    let Ok(target) = crate::targets::Target::parse(host) else {
        service.web_probe_error = Some("Invalid web target".into());
        return;
    };
    let host = target.host.as_str();
    let schemes = target
        .scheme
        .as_deref()
        .map_or_else(|| vec!["http", "https"], |scheme| vec![scheme]);
    for scheme in schemes {
        let url = crate::targets::http_url(scheme, host, address.port(), &target.path);
        let mut command = Command::new("curl");
        resolve_target(&mut command, host, address);
        let output = command
            .args([
                "--disable",
                "--silent",
                "--show-error",
                "--head",
                "--http1.1",
                "--noproxy",
                "*",
                "--proto",
                "=http,https",
                "--insecure",
                "--connect-timeout",
                &format!("{:.3}", timeout.as_secs_f64()),
                "--max-time",
                "3",
                "--user-agent",
                "Cumo/0.1",
                "--url",
                &url,
            ])
            .output();
        match output {
            Ok(output) => {
                if let Some((status_code, content_type, evidence)) =
                    response_headers(&String::from_utf8_lossy(&output.stdout))
                {
                    service.web_pages.push(WebPage {
                        url: url.clone(),
                        scheme: scheme.into(),
                        status_code,
                        content_type,
                        title: String::new(),
                        screenshot: None,
                        screenshot_error: None,
                    });
                    if service.web_pages.len() == 1 {
                        service.name = scheme.to_uppercase();
                        service.basis = format!(
                            "Observed {} response on TCP {}",
                            scheme.to_uppercase(),
                            address.port()
                        );
                        service.evidence = format!("{url}\n{evidence}");
                    }
                }
            }
            Err(error) => {
                service.web_probe_error = Some(format!("Web discovery requires curl: {error}"));
                break;
            }
        }
    }
}

/// Runs selected catalog exposure probes. Only marker hits are stored; bodies are discarded.
pub fn probe_exposures(
    service: &mut Service,
    address: SocketAddr,
    host: &str,
    timeout: Duration,
    selected: Option<&[String]>,
) {
    let (http_checks, tcp_probes) = crate::vulnerability::exposure_probe_plan(selected);
    let mut schemes = Vec::new();
    for page in &service.web_pages {
        if matches!(page.scheme.as_str(), "http" | "https") && !schemes.contains(&page.scheme) {
            schemes.push(page.scheme.clone());
        }
    }
    for check in http_checks {
        if !crate::vulnerability::safe_exposure_path(&check.path) {
            continue;
        }
        for scheme in &schemes {
            let Some((status, body)) = http_get(host, address, scheme, &check.path, timeout) else {
                continue;
            };
            if let Some(observation) = observe_http_exposure(&check, scheme, status, &body) {
                service.exposure_observations.push(observation);
                break;
            }
        }
    }
    for probe in tcp_probes {
        if !tcp_probe_relevant(service, &probe) {
            continue;
        }
        let Some((payload, marker)) = tcp_probe_bytes(&probe) else {
            continue;
        };
        if tcp_contains(address, payload, marker, timeout) {
            service
                .exposure_observations
                .push(crate::model::ExposureObservation {
                    kind: "tcp".into(),
                    probe,
                    markers: vec!["present".into()],
                    ..Default::default()
                });
        }
    }
}

fn http_get(
    host: &str,
    address: SocketAddr,
    scheme: &str,
    path: &str,
    timeout: Duration,
) -> Option<(u16, Vec<u8>)> {
    let url = crate::targets::http_url(scheme, host, address.port(), path);
    let connect = format!("{:.3}", timeout.as_secs_f64().max(0.2));
    let mut command = Command::new("curl");
    resolve_target(&mut command, host, address);
    let mut child = command
        .args([
            "--disable",
            "--silent",
            "--http1.1",
            "--path-as-is",
            "--max-redirs",
            "0",
            "--include",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--insecure",
            "--connect-timeout",
            &connect,
            "--max-time",
            "3",
            "--user-agent",
            "Cumo/0.1",
            "--url",
            &url,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut stdout = child.stdout.take()?;
    let reader = thread::spawn(move || {
        let mut buffer = vec![0u8; 16384];
        let mut read_bytes = 0;
        while read_bytes < buffer.len() {
            match stdout.read(&mut buffer[read_bytes..]) {
                Ok(0) => break,
                Ok(count) => read_bytes += count,
                Err(_) => break,
            }
        }
        buffer.truncate(read_bytes);
        buffer
    });
    let deadline = Instant::now() + Duration::from_secs(4);
    let bytes = loop {
        if reader.is_finished() {
            break reader.join().unwrap_or_default();
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break reader.join().unwrap_or_default();
        }
        thread::sleep(Duration::from_millis(20));
    };
    let _ = child.wait();
    let (status, body) = split_http(&bytes)?;
    Some((status, body.to_vec()))
}

fn split_http(bytes: &[u8]) -> Option<(u16, &[u8])> {
    let separator = bytes.windows(4).position(|window| window == b"\r\n\r\n")?;
    let header = &bytes[..separator];
    let body = &bytes[separator + 4..];
    let status_line = header.split(|byte| *byte == b'\n').next()?;
    let status = String::from_utf8_lossy(status_line)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    (100..=599).contains(&status).then_some((status, body))
}

fn contains_bytes(haystack: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

fn hex_prefix(body: &[u8]) -> String {
    body.iter()
        .take(8)
        .fold(String::new(), |mut encoded, byte| {
            encoded.push_str(&format!("{byte:02x}"));
            encoded
        })
}

/// Keep only the fixed detector markers; sensitive response values never enter the workspace.
fn observe_http_exposure(
    check: &crate::vulnerability::HttpExposureCheck,
    scheme: &str,
    status: u16,
    body: &[u8],
) -> Option<crate::model::ExposureObservation> {
    if !matches!(scheme, "http" | "https") || !crate::vulnerability::safe_exposure_path(&check.path)
    {
        return None;
    }
    let prefix = hex_prefix(body);
    let has_signal = !check.body_contains.is_empty() || !check.body_hex_prefix.is_empty();
    let hit = (check.statuses.is_empty() || check.statuses.contains(&status))
        && check
            .body_contains
            .iter()
            .all(|marker| contains_bytes(body, marker))
        && (check.body_hex_prefix.is_empty()
            || prefix.starts_with(&check.body_hex_prefix.to_ascii_lowercase()));
    (has_signal && hit).then(|| crate::model::ExposureObservation {
        kind: "http".into(),
        scheme: scheme.into(),
        path: check.path.clone(),
        status_code: status,
        markers: check.body_contains.clone(),
        hex_prefix: prefix,
        probe: String::new(),
    })
}

fn tcp_probe_relevant(service: &Service, probe: &str) -> bool {
    let name = service.name.to_ascii_lowercase();
    let fingerprint = service
        .fingerprint
        .service_name
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    match probe {
        "redis_info" => {
            service.port == 6379 || name.contains("redis") || fingerprint.contains("redis")
        }
        "memcached_stats" => {
            service.port == 11211 || name.contains("memcached") || fingerprint.contains("memcached")
        }
        _ => false,
    }
}

fn tcp_probe_bytes(probe: &str) -> Option<(&'static [u8], &'static str)> {
    match probe {
        "redis_info" => Some((b"*1\r\n$4\r\ninfo\r\n", "redis_version")),
        "memcached_stats" => Some((b"stats\r\n", "STAT version")),
        _ => None,
    }
}

fn tcp_contains(address: SocketAddr, payload: &[u8], marker: &str, timeout: Duration) -> bool {
    let mut stream = match std::net::TcpStream::connect_timeout(&address, timeout) {
        Ok(stream) => stream,
        Err(_) => return false,
    };
    let _ = stream.set_read_timeout(Some(Duration::from_millis(800)));
    let _ = stream.set_write_timeout(Some(timeout));
    if stream.write_all(payload).is_err() {
        return false;
    }
    let mut buffer = [0u8; 2048];
    let read_bytes = stream.read(&mut buffer).unwrap_or(0);
    contains_bytes(&buffer[..read_bytes], marker)
}

#[derive(Serialize)]
struct CaptureJob {
    url: String,
    strict_origin: bool,
    output: String,
    credentials: Option<BrowserCredentials>,
}
#[derive(Serialize)]
struct BrowserCredentials {
    username: String,
    password: String,
}
struct CaptureResult {
    fatal: bool,
    title: String,
    error: Option<String>,
}

struct BrowserWorker {
    browser: crate::chromium::Browser,
}

/// Process-wide lock so parallel analysis workers share one Chromium instance.
static CAPTURE_QUEUE: Mutex<Option<Result<BrowserWorker, String>>> = Mutex::new(None);

impl BrowserWorker {
    fn start() -> Result<Self, String> {
        crate::chromium::Browser::launch()
            .map(|browser| Self { browser })
            .map_err(|error| format!("Start screenshot browser: {error}"))
    }

    fn capture(
        &mut self,
        job: &CaptureJob,
        store: &SharedStore,
        task_id: &str,
    ) -> Result<CaptureResult, String> {
        if stopped(store, task_id) {
            return Err("Capture stopped by user".into());
        }
        let (username, password) = job
            .credentials
            .as_ref()
            .map(|credentials| (credentials.username.as_str(), credentials.password.as_str()))
            .unzip();
        self.browser.set_strict_capture_origin(job.strict_origin);
        let (title, error) =
            self.browser
                .capture(&job.url, Path::new(&job.output), username, password)?;
        Ok(CaptureResult {
            fatal: false,
            title,
            error,
        })
    }
}

fn stopped(store: &SharedStore, id: &str) -> bool {
    store
        .lock()
        .unwrap()
        .workspace
        .tasks
        .iter()
        .find(|t| t.id == id)
        .is_none_or(|t| t.status == "stopped")
}

fn wait_while_paused(store: &SharedStore, id: &str) -> bool {
    loop {
        if stopped(store, id) {
            return false;
        }
        let paused = store
            .lock()
            .unwrap()
            .workspace
            .tasks
            .iter()
            .find(|t| t.id == id)
            .is_some_and(|t| t.status == "paused");
        if !paused {
            return true;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn with_browser_worker<T>(
    f: impl FnOnce(&mut Result<BrowserWorker, String>) -> Result<T, String>,
) -> Result<T, String> {
    let mut slot = CAPTURE_QUEUE
        .lock()
        .map_err(|_| "Screenshot queue lock was poisoned; restart Cumo".to_string())?;
    if slot.is_none() {
        *slot = Some(BrowserWorker::start());
    }
    let worker = slot.as_mut().expect("browser worker slot");
    f(worker)
}

struct CaptureApply<'a> {
    store: &'a SharedStore,
    id: &'a str,
    host: &'a str,
    port: u16,
    url: &'a str,
    filename: &'a str,
    output: &'a Path,
}

fn apply_capture_result(
    target: CaptureApply<'_>,
    result: Result<CaptureResult, String>,
    worker: &mut Result<BrowserWorker, String>,
) -> Result<(), String> {
    let (title, error) = match result {
        Ok(result) if !result.fatal => (result.title, result.error),
        Ok(result) => {
            let error = result.error.unwrap_or("Screenshot browser failed".into());
            *worker = Err(error.clone());
            (String::new(), Some(error))
        }
        Err(error) => {
            *worker = Err(error.clone());
            (String::new(), Some(error))
        }
    };
    let error = error.or_else(|| validate_png(target.output).err());
    let mut db = target.store.lock().unwrap();
    let task = db
        .workspace
        .tasks
        .iter_mut()
        .find(|t| t.id == target.id)
        .ok_or("Task disappeared")?;
    if let Some(page) = task
        .assets
        .iter_mut()
        .find(|a| a.host == target.host)
        .and_then(|a| a.services.iter_mut().find(|s| s.port == target.port))
        .and_then(|s| s.web_pages.iter_mut().find(|p| p.url == target.url))
    {
        page.title = title;
        page.screenshot = if error.is_none() {
            Some(target.filename.to_string())
        } else {
            None
        };
        page.screenshot_error = error;
    }
    Ok(())
}

/// Capture web pages for one service as soon as HTTP(S) is detected.
pub fn capture_service_pages(
    store: &SharedStore,
    id: &str,
    host: &str,
    port: u16,
) -> Result<(), String> {
    let (directory, jobs) = {
        let mut db = store.lock().unwrap();
        if db.workspace.assurance.policy.enabled {
            return Ok(());
        }
        let directory = db.screenshot_dir()?;
        let task = db
            .workspace
            .tasks
            .iter_mut()
            .find(|t| t.id == id)
            .ok_or("Task disappeared")?;
        if task.status == "stopped" || !task.deep_analysis {
            return Ok(());
        }
        let asset_index = task
            .assets
            .iter()
            .position(|a| a.host == host)
            .ok_or("Asset disappeared")?;
        let pages: Vec<(String, String)> = task.assets[asset_index]
            .services
            .iter()
            .find(|s| s.port == port)
            .map(|s| {
                s.web_pages
                    .iter()
                    .filter(|p| p.screenshot.is_none())
                    .map(|p| {
                        (
                            p.url.clone(),
                            format!("{id}-{asset_index}-{port}-{}.png", p.scheme),
                        )
                    })
                    .collect()
            })
            .unwrap_or_default();
        if pages.is_empty() {
            return Ok(());
        }
        task.phase = format!("screenshots · {host}:{port}");
        db.event(format!(
            "Task {id}: priority web capture for {host}:{port} · {} page(s)",
            pages.len()
        ));
        db.save()?;
        (directory, pages)
    };
    with_browser_worker(|worker| {
        for (url, filename) in jobs {
            if !wait_while_paused(store, id) {
                return Ok(());
            }
            let output = directory.join(&filename);
            let result = match worker {
                Ok(browser) => browser.capture(
                    &CaptureJob {
                        url: url.clone(),
                        strict_origin: host.contains("://"),
                        output: output.to_string_lossy().into_owned(),
                        credentials: None,
                    },
                    store,
                    id,
                ),
                Err(error) => Err(error.clone()),
            };
            apply_capture_result(
                CaptureApply {
                    store,
                    id,
                    host,
                    port,
                    url: &url,
                    filename: &filename,
                    output: &output,
                },
                result,
                worker,
            )?;
            store.lock().unwrap().save()?;
        }
        Ok(())
    })
}

/// Gap-fill remaining pages and re-capture when HTTP(S) Basic credentials were accepted.
pub fn capture_task(store: &SharedStore, id: &str) -> Result<(), String> {
    let (directory, jobs) = {
        let mut db = store.lock().unwrap();
        let directory = db.screenshot_dir()?;
        let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id) else {
            return Err("Task disappeared".into());
        };
        if task.status == "stopped" {
            return Ok(());
        }
        task.phase = "screenshots".into();
        let jobs = task
            .assets
            .iter()
            .enumerate()
            .flat_map(|(index, a)| {
                a.services.iter().flat_map(move |s| {
                    s.web_pages.iter().filter_map(move |p| {
                        let expected = if p.url.starts_with("https:") {
                            "https-basic"
                        } else {
                            "http-basic"
                        };
                        let has_basic = s.audit.matches.iter().any(|m| m.protocol == expected);
                        // Skip pages already captured unless Basic auth can upgrade them.
                        if p.screenshot.is_some() && !has_basic {
                            return None;
                        }
                        Some((
                            a.host.clone(),
                            s.port,
                            p.url.clone(),
                            format!("{id}-{index}-{}-{}.png", s.port, p.scheme),
                        ))
                    })
                })
            })
            .collect::<Vec<_>>();
        db.event(format!(
            "Task {id}: web capture gap-fill for {} endpoints",
            jobs.len()
        ));
        db.save()?;
        (directory, jobs)
    };
    if jobs.is_empty() {
        return Ok(());
    }
    let total = jobs.len();
    with_browser_worker(|worker| {
        for (index, (host, port, url, filename)) in jobs.into_iter().enumerate() {
            {
                let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
                if let Some(task) = db.workspace.tasks.iter_mut().find(|task| task.id == id) {
                    task.phase = format!("screenshots · {}/{total}", index + 1);
                }
                db.task_progress(id);
            }
            if !wait_while_paused(store, id) {
                return Ok(());
            }
            let output = directory.join(&filename);
            let credentials = {
                let db = store.lock().unwrap();
                let dictionaries = db.workspace.dictionary_overrides.clone();
                db.workspace
                    .tasks
                    .iter()
                    .find(|t| t.id == id)
                    .and_then(|task| {
                        let expected = if url.starts_with("https:") {
                            "https-basic"
                        } else {
                            "http-basic"
                        };
                        let matched = task
                            .assets
                            .iter()
                            .find(|a| a.host == host)?
                            .services
                            .iter()
                            .find(|s| s.port == port)?
                            .audit
                            .matches
                            .iter()
                            .find(|m| m.protocol == expected)?;
                        Some(BrowserCredentials {
                            username: matched.username.clone(),
                            password: crate::auth::matched_password(
                                &task.audit,
                                matched,
                                &dictionaries,
                            )?,
                        })
                    })
            };
            let result = match worker {
                Ok(browser) => browser.capture(
                    &CaptureJob {
                        url: url.clone(),
                        strict_origin: host.contains("://"),
                        output: output.to_string_lossy().into_owned(),
                        credentials,
                    },
                    store,
                    id,
                ),
                Err(error) => Err(error.clone()),
            };
            let capture_status = match &result {
                Ok(r) if r.error.is_none() && !r.fatal => "completed",
                _ => "failed",
            };
            apply_capture_result(
                CaptureApply {
                    store,
                    id,
                    host: &host,
                    port,
                    url: &url,
                    filename: &filename,
                    output: &output,
                },
                result,
                worker,
            )?;
            let mut db = store.lock().unwrap();
            db.event(format!(
                "Task {id}: web capture {}/{total} · port {port} · {capture_status}",
                index + 1
            ));
            db.save()?;
        }
        Ok(())
    })
}

fn validate_png(path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Screenshot was not saved: {e}"))?;
    if bytes.len() > 5 * 1024 * 1024 || !bytes.starts_with(PNG_SIGNATURE) {
        return Err("Screenshot is not a valid PNG within the 5 MiB limit".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn management_metadata_requires_actual_success_markers_without_retaining_values() {
        let fixtures: [(&str, &[u8]); 2] = [
            ("exposure-apache-server-status", b"<html><h1>Apache Server Status for fixture</h1><dl><dt>Server uptime: 12 minutes</dt></dl></html>"),
            ("exposure-spring-actuator-env", br#"{"activeProfiles":[],"propertySources":[{"properties":{"fixture":{"value":"private-fixture-value"}}}]}"#),
        ];
        for (id, body) in fixtures {
            let rule = crate::vulnerability::catalog()
                .iter()
                .find(|rule| rule.id == id)
                .unwrap();
            let crate::vulnerability::Matcher::HttpExposure { alternatives } = &rule.matcher else {
                panic!("expected HTTP presence rule")
            };
            let check = &alternatives[0];
            let observation = observe_http_exposure(check, "https", 200, body).unwrap();
            assert!(observe_http_exposure(check, "https", 403, body).is_none());
            assert!(observe_http_exposure(check, "https", 200, b"Sign in required").is_none());
            assert!(
                observe_http_exposure(
                    check,
                    "https",
                    200,
                    b"Apache Server Status without the other marker"
                )
                .is_none()
            );
            assert!(observe_http_exposure(check, "ftp", 200, body).is_none());
            let serialized = serde_json::to_string(&observation).unwrap();
            assert!(!serialized.contains("private-fixture-value"));
            assert!(!serialized.contains("12 minutes"));
            let service = crate::model::Service {
                port: 8443,
                protocol: "tcp".into(),
                name: "http".into(),
                evidence: String::new(),
                basis: "fixture".into(),
                web_pages: vec![],
                web_probe_error: None,
                fingerprint: Default::default(),
                audit: Default::default(),
                exposure_observations: vec![observation],
            };
            let hits = crate::vulnerability::analyze_mandatory("192.0.2.1", &service);
            let hit = hits.iter().find(|hit| hit.rule_id == id).unwrap();
            assert_eq!(hit.finding_type, "exposure_observation");
            assert!(hit.vulnerability_id.is_none());
        }
    }
    #[test]
    fn url_and_ipv6_web_scope_validation_is_exact() {
        let mut page = WebPage {
            url: "https://[::1]:8443/app?q=1".into(),
            scheme: "https".into(),
            status_code: 200,
            content_type: "text/html".into(),
            title: String::new(),
            screenshot: None,
            screenshot_error: None,
        };
        assert!(valid_page(&page, "https://[::1]:8443/app?q=1", 8443));
        assert!(!valid_page(&page, "https://[::1]:8443/other", 8443));
        assert!(!valid_page(&page, "::1", 8443));
        page.url = "http://[::1]:8080/".into();
        page.scheme = "http".into();
        assert!(valid_page(&page, "::1", 8080));
    }
    #[test]
    fn headers_and_filenames_are_validated() {
        let (status, kind, _) =
            response_headers("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n").unwrap();
        assert_eq!(status, 200);
        assert_eq!(kind, "text/html");
        assert!(response_headers("SSH-2.0-test").is_none());
        for path in ["../secret.png", "a/b.png", "bad%2epng", ".png", "a.svg"] {
            assert!(!safe_filename(path), "{path}");
        }
        assert!(safe_filename("123-1-8080-http.png"));
    }

    #[test]
    fn exposure_probes_record_markers_without_response_bodies() {
        use crate::model::{Service, WebPage};
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::time::Duration;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut socket, _)) = listener.accept() else {
                    return;
                };
                let _ = socket.set_read_timeout(Some(Duration::from_secs(2)));
                let mut request = [0u8; 2048];
                let _ = socket.read(&mut request);
                let text = String::from_utf8_lossy(&request);
                let body: &[u8] = if text.contains(" /.git/config ") {
                    b"[core]\n\trepositoryformatversion = 0\n"
                } else if text.contains("*1") {
                    b"# Server\r\nredis_version:0.0.0\r\n"
                } else {
                    b"not a repository\n"
                };
                if text.starts_with("*1") || text.starts_with("stats") {
                    let _ = socket.write_all(body);
                } else {
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes());
                    let _ = socket.write_all(body);
                }
            }
        });
        let address = std::net::SocketAddr::from(([127, 0, 0, 1], port));
        let mut service = Service {
            port,
            protocol: "TCP".into(),
            name: "HTTP".into(),
            evidence: String::new(),
            basis: "test".into(),
            web_pages: vec![WebPage {
                url: format!("http://127.0.0.1:{port}/"),
                scheme: "http".into(),
                status_code: 200,
                content_type: "text/html".into(),
                title: String::new(),
                screenshot: None,
                screenshot_error: None,
            }],
            web_probe_error: None,
            fingerprint: Default::default(),
            audit: Default::default(),
            exposure_observations: Vec::new(),
        };
        let selected = [
            "exposure-git-metadata".to_string(),
            "exposure-svn-entries".to_string(),
        ];
        probe_exposures(
            &mut service,
            address,
            "127.0.0.1",
            Duration::from_secs(2),
            Some(&selected),
        );
        let hit = service
            .exposure_observations
            .iter()
            .find(|observation| observation.path == "/.git/config")
            .expect("git metadata marker");
        assert_eq!(hit.markers, vec!["[core]".to_string()]);
        assert!(
            service
                .exposure_observations
                .iter()
                .all(|observation| observation.path != "/.svn/entries")
        );
        let stored = format!("{service:?}");
        assert!(!stored.contains("repositoryformatversion"));

        let mut redis = Service {
            port: 6379,
            protocol: "TCP".into(),
            name: "Redis".into(),
            evidence: String::new(),
            basis: "test".into(),
            web_pages: Vec::new(),
            web_probe_error: None,
            fingerprint: Default::default(),
            audit: Default::default(),
            exposure_observations: Vec::new(),
        };
        // The fixture above accepts a second connection and answers the Redis status payload.
        redis.port = port;
        redis.name = "Redis".into();
        probe_exposures(
            &mut redis,
            address,
            "127.0.0.1",
            Duration::from_secs(2),
            Some(&["exposure-redis-unauthenticated".into()]),
        );
        assert!(
            redis
                .exposure_observations
                .iter()
                .any(|observation| observation.probe == "redis_info")
        );
        assert!(!format!("{redis:?}").contains("redis_version:0.0.0"));
    }
}
