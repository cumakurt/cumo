// SPDX-License-Identifier: AGPL-3.0-only
use crate::{
    model::{Service, WebPage},
    scanner::SharedStore,
};
use serde::Serialize;
use std::{
    io::{Read, Write},
    net::{SocketAddr, ToSocketAddrs},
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
    let url_ok = if page.authenticated {
        same_origin_http_url(&page.url, &page.scheme, &target.host, port)
    } else {
        page.url == expected
    };
    matches!(page.scheme.as_str(), "http" | "https")
        && target
            .scheme
            .as_ref()
            .is_none_or(|scheme| *scheme == page.scheme)
        && target.port.is_none_or(|selected| selected == port)
        && url_ok
        && (100..=599).contains(&page.status_code)
        && page.title.len() <= 2000
        && page.content_type.len() <= 512
}

fn same_origin_http_url(url: &str, scheme: &str, host: &str, port: u16) -> bool {
    let prefix = crate::targets::http_url(scheme, host, port, "/");
    let prefix = prefix.trim_end_matches('/');
    url.starts_with(prefix)
        && url
            .get(prefix.len()..)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}
fn curl_config_escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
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

pub fn discover(
    service: &mut Service,
    address: SocketAddr,
    host: &str,
    timeout: Duration,
    proxy: &str,
) {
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
        command.args([
            "--disable",
            "--silent",
            "--show-error",
            "--head",
            "--http1.1",
        ]);
        crate::net_policy::apply_curl_proxy(&mut command, proxy);
        let output = command
            .args([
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
                        authenticated: false,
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

const AUTH_FOLLOWUP_MAX_PAGES: usize = 8;

/// After an accepted HTTP(S) Basic or form audit, GET the landing page and up to
/// seven same-origin `href` targets (depth 1). Cookie values stay only in this call.
#[allow(clippy::too_many_arguments)]
pub fn authenticated_followup(
    host: &str,
    port: u16,
    scheme: &str,
    path: &str,
    username: &str,
    password: &str,
    protocol: &str,
    form_username_field: &str,
    form_password_field: &str,
    timeout: Duration,
) -> (Vec<WebPage>, Vec<String>) {
    let Ok(target) = crate::targets::Target::parse(host) else {
        return (Vec::new(), Vec::new());
    };
    let host = target.host.as_str();
    let path = if path.starts_with('/') { path } else { "/" };
    let landing = crate::targets::http_url(scheme, host, port, path);
    let address = match format!("{host}:{port}").to_socket_addrs() {
        Ok(mut addrs) => addrs.next(),
        Err(_) => None,
    };
    let Some(address) = address else {
        return (Vec::new(), Vec::new());
    };

    let mut cookie_jar: Vec<(String, String)> = Vec::new();
    let mut cookie_names = Vec::new();

    if protocol.ends_with("-form") {
        let _ = establish_form_session(
            scheme,
            host,
            port,
            address,
            path,
            username,
            password,
            form_username_field,
            form_password_field,
            timeout,
            &mut cookie_jar,
            &mut cookie_names,
        );
    }

    let mut pages = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut queue = vec![landing.clone()];

    while let Some(url) = queue.pop() {
        if pages.len() >= AUTH_FOLLOWUP_MAX_PAGES || !seen.insert(url.clone()) {
            continue;
        }
        let Some((status, content_type, title, body, set_cookies)) = fetch_authenticated(
            scheme,
            host,
            port,
            address,
            &url,
            username,
            password,
            protocol,
            &cookie_jar,
            timeout,
        ) else {
            continue;
        };
        for (name, value) in set_cookies {
            if !cookie_names.iter().any(|existing| existing == &name) {
                cookie_names.push(name.clone());
            }
            if let Some(existing) = cookie_jar.iter_mut().find(|(n, _)| n == &name) {
                existing.1 = value;
            } else {
                cookie_jar.push((name, value));
            }
        }
        let title = if title.is_empty() {
            format!("[authenticated] {url}")
        } else if !title.starts_with("[authenticated]") {
            format!("[authenticated] {title}")
        } else {
            title
        };
        pages.push(WebPage {
            url: url.clone(),
            scheme: scheme.into(),
            status_code: status,
            content_type,
            title: title.chars().take(2000).collect(),
            screenshot: None,
            screenshot_error: None,
            authenticated: true,
        });
        if pages.len() >= AUTH_FOLLOWUP_MAX_PAGES {
            break;
        }
        if url == landing {
            for href in same_origin_hrefs(&body, scheme, host, port) {
                if pages.len() + queue.len() >= AUTH_FOLLOWUP_MAX_PAGES {
                    break;
                }
                if !seen.contains(&href) {
                    queue.push(href);
                }
            }
        }
    }

    cookie_jar.clear();
    (pages, cookie_names)
}

#[allow(clippy::too_many_arguments)]
fn establish_form_session(
    scheme: &str,
    host: &str,
    port: u16,
    address: SocketAddr,
    path: &str,
    username: &str,
    password: &str,
    form_username_field: &str,
    form_password_field: &str,
    timeout: Duration,
    cookie_jar: &mut Vec<(String, String)>,
    cookie_names: &mut Vec<String>,
) -> bool {
    let url = crate::targets::http_url(scheme, host, port, path);
    let user_field = if form_username_field.is_empty() {
        "username"
    } else {
        form_username_field
    };
    let pass_field = if form_password_field.is_empty() {
        "password"
    } else {
        form_password_field
    };
    let body = format!(
        "{}={}&{}={}",
        form_encode(user_field),
        form_encode(username),
        form_encode(pass_field),
        form_encode(password)
    );
    let mut command = Command::new("curl");
    resolve_target(&mut command, host, address);
    let output = command
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--http1.1",
            "--noproxy",
            "*",
            "--proto",
            "=http,https",
            "--insecure",
            "--connect-timeout",
            &format!("{:.3}", timeout.as_secs_f64()),
            "--max-time",
            "5",
            "-D",
            "-",
            "-o",
            "/dev/null",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "--data-binary",
            &body,
            "--user-agent",
            "Cumo/0.1",
            "--url",
            &url,
        ])
        .output();
    let Ok(output) = output else {
        return false;
    };
    let headers = String::from_utf8_lossy(&output.stdout);
    merge_set_cookies(&headers, cookie_jar, cookie_names);
    !cookie_jar.is_empty() || output.status.success()
}

#[allow(clippy::too_many_arguments, clippy::type_complexity)]
fn fetch_authenticated(
    scheme: &str,
    host: &str,
    port: u16,
    address: SocketAddr,
    url: &str,
    username: &str,
    password: &str,
    protocol: &str,
    cookie_jar: &[(String, String)],
    timeout: Duration,
) -> Option<(u16, String, String, String, Vec<(String, String)>)> {
    if !same_origin_http_url(url, scheme, host, port) {
        return None;
    }
    let mut config = format!(
        "silent\nshow-error\nhttp1.1\nnoproxy = \"*\"\nproto = \"=http,https\"\ninsecure\nconnect-timeout = \"{:.3}\"\nmax-time = \"5\"\nuser-agent = \"Cumo/0.1\"\nurl = \"{}\"\n",
        timeout.as_secs_f64(),
        curl_config_escape(url)
    );
    if protocol.ends_with("-basic") {
        config.push_str(&format!(
            "user = \"{}:{}\"\n",
            curl_config_escape(username),
            curl_config_escape(password)
        ));
    }
    if !cookie_jar.is_empty() {
        let cookie = cookie_jar
            .iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        config.push_str(&format!(
            "header = \"Cookie: {}\"\n",
            curl_config_escape(&cookie)
        ));
    }
    let mut command = Command::new("curl");
    resolve_target(&mut command, host, address);
    let mut child = command
        .args(["--disable", "--config", "-", "-D", "-", "-o", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    child.stdin.take()?.write_all(config.as_bytes()).ok()?;
    let output = child.wait_with_output().ok()?;
    let text = String::from_utf8_lossy(&output.stdout);
    let (headers, body) = text.split_once("\r\n\r\n").unwrap_or((text.as_ref(), ""));
    let (status, content_type, _) = response_headers(headers)?;
    let mut set_cookies = Vec::new();
    let mut names = Vec::new();
    merge_set_cookies(headers, &mut set_cookies, &mut names);
    let title = html_title(body);
    let body = body.chars().take(65536).collect::<String>();
    Some((status, content_type, title, body, set_cookies))
}

fn merge_set_cookies(headers: &str, jar: &mut Vec<(String, String)>, names: &mut Vec<String>) {
    for line in headers.lines() {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if !name.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let cookie = value.split(';').next().unwrap_or("").trim();
        let Some((cookie_name, cookie_value)) = cookie.split_once('=') else {
            continue;
        };
        let cookie_name = cookie_name.trim();
        if cookie_name.is_empty() || cookie_name.len() > 128 {
            continue;
        }
        if !names.iter().any(|n| n == cookie_name) {
            names.push(cookie_name.to_owned());
        }
        if let Some(existing) = jar.iter_mut().find(|(n, _)| n == cookie_name) {
            existing.1 = cookie_value.to_owned();
        } else {
            jar.push((cookie_name.to_owned(), cookie_value.to_owned()));
        }
    }
}

fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

fn html_title(body: &str) -> String {
    let lower = body.to_ascii_lowercase();
    let Some(start) = lower.find("<title") else {
        return String::new();
    };
    let after = &body[start..];
    let Some(gt) = after.find('>') else {
        return String::new();
    };
    let rest = &after[gt + 1..];
    let lower_rest = rest.to_ascii_lowercase();
    let end = lower_rest.find("</title>").unwrap_or(rest.len().min(200));
    rest[..end].trim().chars().take(200).collect()
}

fn same_origin_hrefs(body: &str, scheme: &str, host: &str, port: u16) -> Vec<String> {
    let mut links = Vec::new();
    let lower = body.to_ascii_lowercase();
    let mut search = 0;
    while let Some(rel) = lower[search..].find("href=") {
        let at = search + rel + 5;
        let bytes = body.as_bytes();
        if at >= bytes.len() {
            break;
        }
        let (quote, start) = match bytes[at] {
            b'"' | b'\'' => (Some(bytes[at] as char), at + 1),
            _ => (None, at),
        };
        let end = if let Some(quote) = quote {
            body[start..]
                .find(quote)
                .map(|n| start + n)
                .unwrap_or(body.len())
        } else {
            body[start..]
                .find(|c: char| c.is_whitespace() || c == '>')
                .map(|n| start + n)
                .unwrap_or(body.len())
        };
        let href = body[start..end].trim();
        search = end.max(at + 1);
        if let Some(url) = normalize_same_origin_href(href, scheme, host, port)
            && !links.contains(&url)
        {
            links.push(url);
        }
        if links.len() >= AUTH_FOLLOWUP_MAX_PAGES {
            break;
        }
    }
    links
}

fn normalize_same_origin_href(href: &str, scheme: &str, host: &str, port: u16) -> Option<String> {
    if href.is_empty()
        || href.starts_with('#')
        || href.starts_with("javascript:")
        || href.starts_with("mailto:")
        || href.starts_with("data:")
    {
        return None;
    }
    let path = if href.starts_with("http://") || href.starts_with("https://") {
        if !same_origin_http_url(href, scheme, host, port) {
            return None;
        }
        return Some(href.split('#').next()?.split('?').next()?.to_owned());
    } else if href.starts_with("//") {
        return None;
    } else if href.starts_with('/') {
        href.split('#').next()?.split('?').next()?.to_owned()
    } else {
        format!("/{}", href.split('#').next()?.split('?').next()?)
    };
    if path.len() > 2048 || path.contains("://") {
        return None;
    }
    Some(crate::targets::http_url(scheme, host, port, &path))
}

/// Runs selected catalog exposure probes. Only marker hits are stored; bodies are discarded.
pub fn probe_exposures(
    service: &mut Service,
    address: SocketAddr,
    host: &str,
    timeout: Duration,
    selected: Option<&[String]>,
    proxy: &str,
) {
    let (http_checks, tcp_probes) = crate::vulnerability::exposure_probe_plan(selected);
    let mut schemes = Vec::new();
    for page in &service.web_pages {
        if matches!(page.scheme.as_str(), "http" | "https") && !schemes.contains(&page.scheme) {
            schemes.push(page.scheme.clone());
        }
    }
    service.fingerprint.detection_checks.clear();
    for check in http_checks {
        if !crate::vulnerability::safe_exposure_path(&check.path) {
            continue;
        }
        if schemes.is_empty() {
            record_probe(service, format!("HTTP {}", check.path), "not_applicable");
        }
        for scheme in &schemes {
            let Some((status, body)) = http_get(host, address, scheme, &check.path, timeout, proxy)
            else {
                record_probe(service, format!("{scheme} {}", check.path), "error");
                continue;
            };
            record_probe(service, format!("{scheme} {}", check.path), "checked");
            if let Some(observation) = observe_http_exposure(&check, scheme, status, &body) {
                record_probe(service, format!("{scheme} {}", check.path), "matched");
                service.exposure_observations.push(observation);
                break;
            }
        }
    }
    for probe in tcp_probes {
        if !tcp_probe_relevant(service, &probe) {
            record_probe(service, format!("TCP {probe}"), "not_applicable");
            continue;
        }
        let Some((payload, marker)) = tcp_probe_bytes(&probe) else {
            continue;
        };
        let result = tcp_contains(address, payload, marker, timeout);
        record_probe(
            service,
            format!("TCP {probe}"),
            match result {
                Some(true) => "matched",
                Some(false) => "checked",
                None => "error",
            },
        );
        if result == Some(true) {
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

fn record_probe(service: &mut Service, detector: String, outcome: &str) {
    let values = &mut service.fingerprint.detection_checks;
    if let Some(previous) = values.iter_mut().find(|v| v.detector == detector) {
        previous.outcome = outcome.into();
        return;
    }
    if values.len() < 128 {
        values.push(crate::detection::ProbeOutcome {
            detector,
            outcome: outcome.into(),
            observed_at: crate::store::now(),
        });
    }
}

fn http_get(
    host: &str,
    address: SocketAddr,
    scheme: &str,
    path: &str,
    timeout: Duration,
    proxy: &str,
) -> Option<(u16, Vec<u8>)> {
    let url = crate::targets::http_url(scheme, host, address.port(), path);
    let connect = format!("{:.3}", timeout.as_secs_f64().max(0.2));
    let mut command = Command::new("curl");
    resolve_target(&mut command, host, address);
    command.args([
        "--disable",
        "--silent",
        "--http1.1",
        "--path-as-is",
        "--max-redirs",
        "0",
        "--include",
    ]);
    crate::net_policy::apply_curl_proxy(&mut command, proxy);
    let mut child = command
        .args([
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
    let needle_bytes = needle.as_bytes();
    if needle_bytes.is_empty() {
        return false;
    }
    if haystack
        .windows(needle_bytes.len())
        .any(|window| window == needle_bytes)
    {
        return true;
    }
    // Tolerate JSON whitespace around ':' for compact markers like "status":"UP".
    contains_json_kv_marker(haystack, needle)
}

fn contains_json_kv_marker(haystack: &[u8], needle: &str) -> bool {
    let Some((key, value)) = needle.split_once(':') else {
        return false;
    };
    if !(key.starts_with('"')
        && key.ends_with('"')
        && value.starts_with('"')
        && value.ends_with('"'))
    {
        return false;
    }
    let key = key.as_bytes();
    let value = value.as_bytes();
    let mut index = 0;
    while index + key.len() <= haystack.len() {
        if &haystack[index..index + key.len()] != key {
            index += 1;
            continue;
        }
        let mut cursor = index + key.len();
        while cursor < haystack.len() && haystack[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor >= haystack.len() || haystack[cursor] != b':' {
            index += 1;
            continue;
        }
        cursor += 1;
        while cursor < haystack.len() && haystack[cursor].is_ascii_whitespace() {
            cursor += 1;
        }
        if cursor + value.len() <= haystack.len()
            && &haystack[cursor..cursor + value.len()] == value
        {
            return true;
        }
        index += 1;
    }
    false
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

fn tcp_contains(
    address: SocketAddr,
    payload: &[u8],
    marker: &str,
    timeout: Duration,
) -> Option<bool> {
    let mut stream = std::net::TcpStream::connect_timeout(&address, timeout).ok()?;
    stream
        .set_read_timeout(Some(Duration::from_millis(800)))
        .ok()?;
    stream.set_write_timeout(Some(timeout)).ok()?;
    stream.write_all(payload).ok()?;
    let mut buffer = [0u8; 2048];
    let count = stream.read(&mut buffer).ok()?;
    if count == 0 {
        return None;
    }
    Some(contains_bytes(&buffer[..count], marker))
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

fn capture_aborted(status: &str) -> bool {
    matches!(status, "stopped" | "failed")
}

fn stopped(store: &SharedStore, id: &str) -> bool {
    store
        .lock()
        .unwrap()
        .workspace
        .tasks
        .iter()
        .find(|t| t.id == id)
        .is_none_or(|t| capture_aborted(&t.status))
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
        if capture_aborted(&task.status) || !task.deep_analysis {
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
        if capture_aborted(&task.status) {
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
    fn spring_actuator_health_tolerates_json_whitespace() {
        let rule = crate::vulnerability::catalog()
            .iter()
            .find(|rule| rule.id == "exposure-spring-actuator-health")
            .unwrap();
        let crate::vulnerability::Matcher::HttpExposure { alternatives } = &rule.matcher else {
            panic!("expected HTTP presence rule")
        };
        let pretty = br#"{
  "status" : "UP",
  "components" : {}
}"#;
        assert!(
            alternatives
                .iter()
                .any(|check| observe_http_exposure(check, "https", 200, pretty).is_some())
        );
        assert!(alternatives.iter().all(|check| {
            observe_http_exposure(check, "https", 200, br#"{"status":"UNKNOWN"}"#).is_none()
        }));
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
            authenticated: false,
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
                authenticated: false,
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
            "",
        );
        let hit = service
            .exposure_observations
            .iter()
            .find(|observation| observation.path == "/.git/config")
            .expect("git metadata marker");
        assert_eq!(
            hit.markers,
            vec!["[core]".to_string(), "repositoryformatversion".to_string()]
        );
        assert!(
            service
                .exposure_observations
                .iter()
                .all(|observation| observation.path != "/.svn/entries")
        );
        let stored = format!("{service:?}");
        assert!(!stored.contains("repositoryformatversion = 0"));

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
            "",
        );
        assert!(
            redis
                .exposure_observations
                .iter()
                .any(|observation| observation.probe == "redis_info")
        );
        assert!(!format!("{redis:?}").contains("redis_version:0.0.0"));
    }

    #[test]
    fn capture_aborts_for_stopped_and_failed_tasks() {
        use std::sync::Arc;

        assert!(capture_aborted("stopped"));
        assert!(capture_aborted("failed"));
        assert!(!capture_aborted("running"));
        assert!(!capture_aborted("paused"));
        assert!(!capture_aborted("queued"));

        let directory =
            std::env::temp_dir().join(format!("cumo-capture-abort-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let mut db = crate::store::Store::open(&directory).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: crate::model::Task =
            serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.status = "failed".into();
        task.deep_analysis = true;
        task.assets = vec![crate::model::Asset {
            host: "192.0.2.1".into(),
            services: vec![crate::model::Service {
                port: 80,
                protocol: "TCP".into(),
                name: "HTTP".into(),
                evidence: String::new(),
                basis: "fixture".into(),
                web_pages: vec![WebPage {
                    url: "http://192.0.2.1/".into(),
                    scheme: "http".into(),
                    status_code: 200,
                    content_type: "text/html".into(),
                    title: String::new(),
                    screenshot: None,
                    screenshot_error: None,
                    authenticated: false,
                }],
                web_probe_error: None,
                fingerprint: Default::default(),
                audit: Default::default(),
                exposure_observations: Vec::new(),
            }],
            notes: String::new(),
            tags: String::new(),
            discovery: Default::default(),
        }];
        let id = task.id.clone();
        db.workspace.tasks.push(task);
        let store = Arc::new(Mutex::new(db));
        assert!(stopped(&store, &id));
        capture_task(&store, &id).unwrap();
        {
            let db = store.lock().unwrap();
            let page = &db.workspace.tasks[0].assets[0].services[0].web_pages[0];
            assert!(page.screenshot.is_none());
            assert!(page.screenshot_error.is_none());
        }
        drop(store);
        let _ = std::fs::remove_dir_all(directory);
    }
}
