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

/// Maximum web endpoints retained for one service: the anonymous HTTP/HTTPS
/// probe plus the authenticated same-origin follow-up pages. Shared by
/// discovery, persistence load and JSON import so a valid export round-trips.
pub const MAX_WEB_PAGES: usize = 2 + AUTH_FOLLOWUP_MAX_PAGES;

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

/// Stable capture identity derived from the task, host, port, scheme and page
/// URL. Asset vector indexes change when concurrent discovery inserts or sorts
/// entries, so they cannot identify a screenshot safely.
pub(crate) fn screenshot_name(
    task_id: &str,
    host: &str,
    port: u16,
    scheme: &str,
    url: &str,
) -> String {
    let mut seed = Vec::with_capacity(host.len() + url.len() + 24);
    seed.extend_from_slice(host.as_bytes());
    seed.push(0);
    seed.extend_from_slice(&port.to_be_bytes());
    seed.push(0);
    seed.extend_from_slice(scheme.as_bytes());
    seed.push(0);
    seed.extend_from_slice(url.as_bytes());
    let digest = crate::digest::sha256(&seed);
    let tag: String = digest[..12]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    format!("{task_id}-{tag}.png")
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

fn discovery_exchange(
    output: &std::process::Output,
    method: &str,
    path: &str,
    status: u16,
) -> Option<crate::model::HttpExchange> {
    let head = std::str::from_utf8(&output.stdout)
        .ok()?
        .rsplit("\r\n\r\n")
        .find(|block| block.starts_with("HTTP/"))?;
    if head.split_whitespace().nth(1)?.parse::<u16>().ok()? != status {
        return None;
    }
    crate::web_scanner::evidence::discovery(method, path, status, head)
}

fn discovery_headers(output: &std::process::Output) -> Result<(u16, String, String), String> {
    if !output.status.success() {
        return Err(format!(
            "HTTP identification failed: curl {}",
            output.status
        ));
    }
    response_headers(&String::from_utf8_lossy(&output.stdout))
        .ok_or_else(|| "HTTP identification returned no valid HTTP response headers".into())
}

/// Build the bounded HTTP identification probe used before a service is
/// classified as a web endpoint. `head` keeps the probe cheap; the GET form is
/// the fallback for servers that reject HEAD (405/501) but serve content.
fn web_probe_command(
    host: &str,
    address: SocketAddr,
    proxy: &str,
    timeout: Duration,
    url: &str,
    head: bool,
) -> Command {
    let mut command = Command::new("curl");
    command.arg("--disable");
    resolve_target(&mut command, host, address);
    if head {
        command.args(["--silent", "--show-error", "--head", "--http1.1"]);
    } else {
        command.args([
            "--silent",
            "--show-error",
            "--http1.1",
            "--dump-header",
            "-",
            "--output",
            "/dev/null",
            "--range",
            "0-0",
        ]);
    }
    crate::net_policy::apply_curl_proxy(&mut command, proxy);
    command.args([
        "--proto",
        "=http,https",
        "--insecure",
        "--connect-timeout",
        &format!("{:.3}", timeout.as_secs_f64()),
        "--max-time",
        "3",
        "--user-agent",
        "Cumo/0.1",
        "--header",
        "Accept: */*",
        "--url",
        url,
    ]);
    command
}

pub fn discover(
    service: &mut Service,
    address: SocketAddr,
    host: &str,
    timeout: Duration,
    proxy: &str,
) {
    service.fingerprint.web_probe_exchanges.clear();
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
        let mut output = match web_probe_command(host, address, proxy, timeout, &url, true).output()
        {
            Ok(output) => output,
            Err(error) => {
                service.web_probe_error = Some(format!("Web discovery requires curl: {error}"));
                break;
            }
        };
        let mut parsed = discovery_headers(&output);
        let mut method = "HEAD";
        // Some servers answer HEAD with 405/501 while serving GET normally.
        // Falling back keeps the recorded page status and screenshot consistent
        // with what a browser actually receives.
        if let Ok((status, _, _)) = &parsed
            && matches!(*status, 405 | 501)
            && let Ok(retry) =
                web_probe_command(host, address, proxy, timeout, &url, false).output()
            && let Ok(next) = discovery_headers(&retry)
        {
            parsed = Ok(next);
            method = "GET";
            output = retry;
        }
        match parsed {
            Ok((status_code, content_type, evidence)) => {
                if let Some(exchange) =
                    discovery_exchange(&output, method, &target.path, status_code)
                {
                    service
                        .fingerprint
                        .web_probe_exchanges
                        .insert(scheme.into(), exchange);
                }
                service.web_probe_error = None;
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
            Err(error) => {
                if service.web_pages.is_empty() {
                    service.web_probe_error = Some(error);
                }
            }
        }
    }
}

const AUTH_FOLLOWUP_MAX_PAGES: usize = 8;
const AUTH_HTTP_BODY_LIMIT: usize = 65536;
const AUTH_HTTP_HEAD_LIMIT: usize = 16384;
const AUTH_HTTP_WIRE_LIMIT: usize = AUTH_HTTP_BODY_LIMIT + AUTH_HTTP_HEAD_LIMIT;

#[derive(Clone)]
struct AuthResponse {
    status: u16,
    location: Option<String>,
    content_type: String,
    body: String,
    cookies: Vec<String>,
}

fn http_token(value: &str) -> bool {
    !value.is_empty()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// A complete bounded response is required before interpreting credential state.
/// Compression is deliberately unsupported; identity and strict chunked framing
/// are accepted without ever treating truncated or undecoded data as success.
fn parse_auth_response(bytes: &[u8]) -> Result<AuthResponse, ()> {
    if bytes.len() > AUTH_HTTP_WIRE_LIMIT {
        return Err(());
    }
    let end = bytes
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .ok_or(())?;
    if end > AUTH_HTTP_HEAD_LIMIT
        || bytes[..end + 4]
            .iter()
            .enumerate()
            .any(|(at, byte)| match byte {
                b'\n' => at == 0 || bytes[at - 1] != b'\r',
                b'\r' => bytes.get(at + 1) != Some(&b'\n'),
                b'\t' => false,
                _ => byte.is_ascii_control(),
            })
    {
        return Err(());
    }
    let head = std::str::from_utf8(&bytes[..end]).map_err(|_| ())?;
    let mut lines = head.split("\r\n");
    let mut first = lines.next().ok_or(())?.split_whitespace();
    if !matches!(first.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(());
    }
    let code = first.next().ok_or(())?;
    if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let status = code.parse::<u16>().map_err(|_| ())?;
    if !(200..=599).contains(&status) {
        return Err(());
    }
    let mut fields = std::collections::BTreeMap::<String, String>::new();
    let mut cookies = Vec::new();
    for (index, line) in lines.enumerate() {
        let (key, value) = line.split_once(':').ok_or(())?;
        if index >= 128
            || key.len() > 100
            || !http_token(key)
            || value.len() > 8192
            || value
                .bytes()
                .any(|byte| byte.is_ascii_control() && byte != b'\t')
        {
            return Err(());
        }
        let key = key.to_ascii_lowercase();
        let value = value.trim().to_owned();
        if key == "set-cookie" {
            if cookies.len() >= 16 || value.len() > 4096 {
                return Err(());
            }
            cookies.push(value);
        } else if [
            "content-length",
            "transfer-encoding",
            "content-encoding",
            "location",
            "content-type",
        ]
        .contains(&key.as_str())
            && fields.insert(key, value).is_some()
        {
            return Err(());
        }
    }
    if fields
        .get("content-encoding")
        .is_some_and(|value| !value.eq_ignore_ascii_case("identity"))
    {
        return Err(());
    }
    if fields.contains_key("content-length") && fields.contains_key("transfer-encoding") {
        return Err(());
    }
    let declared_length = fields
        .get("content-length")
        .map(|length| {
            if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(());
            }
            length.parse::<usize>().map_err(|_| ())
        })
        .transpose()?;
    let raw = &bytes[end + 4..];
    let body = if matches!(status, 204 | 304) {
        if !raw.is_empty()
            || fields.contains_key("transfer-encoding")
            || (status == 204 && declared_length.is_some_and(|length| length != 0))
        {
            return Err(());
        }
        Vec::new()
    } else if let Some(encoding) = fields.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(());
        }
        let mut input = raw;
        let mut out = Vec::new();
        loop {
            let line = input
                .windows(2)
                .position(|part| part == b"\r\n")
                .ok_or(())?;
            if line > 1024 {
                return Err(());
            }
            let size = std::str::from_utf8(&input[..line])
                .map_err(|_| ())?
                .split(';')
                .next()
                .ok_or(())?;
            if size.is_empty()
                || size.len() > 16
                || !size.bytes().all(|byte| byte.is_ascii_hexdigit())
            {
                return Err(());
            }
            let size = usize::from_str_radix(size, 16).map_err(|_| ())?;
            input = &input[line + 2..];
            if size == 0 {
                let mut count = 0;
                let mut total = 0;
                loop {
                    let line = input
                        .windows(2)
                        .position(|part| part == b"\r\n")
                        .ok_or(())?;
                    if line == 0 {
                        input = &input[2..];
                        break;
                    }
                    count += 1;
                    total += line + 2;
                    if count > 32 || total > 8192 {
                        return Err(());
                    }
                    let trailer = std::str::from_utf8(&input[..line]).map_err(|_| ())?;
                    let (key, value) = trailer.split_once(':').ok_or(())?;
                    if !http_token(key)
                        || value.chars().any(char::is_control)
                        || [
                            "content-length",
                            "transfer-encoding",
                            "content-encoding",
                            "location",
                            "set-cookie",
                        ]
                        .iter()
                        .any(|field| key.eq_ignore_ascii_case(field))
                    {
                        return Err(());
                    }
                    input = &input[line + 2..];
                }
                if !input.is_empty() {
                    return Err(());
                }
                break;
            }
            if size > AUTH_HTTP_BODY_LIMIT.saturating_sub(out.len())
                || input.len() < size.saturating_add(2)
                || input.get(size..size + 2) != Some(b"\r\n")
            {
                return Err(());
            }
            out.extend_from_slice(&input[..size]);
            input = &input[size + 2..];
        }
        out
    } else if let Some(length) = declared_length {
        if length > AUTH_HTTP_BODY_LIMIT || raw.len() != length {
            return Err(());
        }
        raw.to_vec()
    } else {
        if raw.len() > AUTH_HTTP_BODY_LIMIT {
            return Err(());
        }
        raw.to_vec()
    };
    let body = String::from_utf8(body).map_err(|_| ())?;
    let content_type = fields.remove("content-type").unwrap_or_default();
    if content_type.len() > 512 {
        return Err(());
    }
    Ok(AuthResponse {
        status,
        location: fields.remove("location"),
        content_type,
        body,
        cookies,
    })
}

#[derive(Default)]
struct HtmlForm {
    username: bool,
    password: bool,
}

/// Read actual static input attributes, excluding comments and raw-text markup.
/// Unsupported/nested/unclosed forms are inconclusive rather than an absence.
fn login_form(body: &str, username: &str, password: &str) -> Result<bool, ()> {
    if body.len() > AUTH_HTTP_BODY_LIMIT {
        return Err(());
    }
    let lower = body.to_ascii_lowercase();
    let mut at = 0;
    let mut current = None::<HtmlForm>;
    let mut found = false;
    let mut tags = 0;
    while let Some(offset) = lower[at..].find('<') {
        at += offset;
        tags += 1;
        if tags > 2048 {
            return Err(());
        }
        if lower[at..].starts_with("<!--") {
            at += lower[at + 4..].find("-->").ok_or(())? + 7;
            continue;
        }
        let end = at + 1 + crate::native_html::end_tag(&body[at + 1..]).ok_or(())?;
        let raw = body[at + 1..end].trim();
        at = end + 1;
        if raw.to_ascii_lowercase().starts_with("!doctype html") && !raw.contains(['[', ']', '<']) {
            continue;
        }
        let closing = raw.starts_with('/');
        let raw = raw.strip_prefix('/').unwrap_or(raw);
        let count = raw
            .bytes()
            .take_while(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
            .count();
        if count == 0 {
            return Err(());
        }
        let name = raw[..count].to_ascii_lowercase();
        let rest = &raw[count..];
        if !rest.is_empty() && !rest.as_bytes()[0].is_ascii_whitespace() && rest != "/" {
            return Err(());
        }
        if closing {
            if !rest.trim().is_empty() {
                return Err(());
            }
            if name == "form" {
                let form = current.take().ok_or(())?;
                found |= form.username && form.password;
            }
            continue;
        }
        let attrs = crate::native_html::attributes(rest).ok_or(())?;
        if matches!(
            name.as_str(),
            "script"
                | "style"
                | "textarea"
                | "title"
                | "xmp"
                | "iframe"
                | "noscript"
                | "noembed"
                | "noframes"
                | "template"
                | "svg"
                | "math"
        ) {
            let marker = format!("</{name}");
            let start = lower[at..].find(&marker).ok_or(())? + at;
            let after = start + marker.len();
            if !lower
                .as_bytes()
                .get(after)
                .is_some_and(|byte| byte.is_ascii_whitespace() || *byte == b'>')
            {
                return Err(());
            }
            at = after + crate::native_html::end_tag(&body[after..]).ok_or(())? + 1;
            continue;
        }
        if name == "form" {
            if current.is_some() || rest.trim_end().ends_with('/') {
                return Err(());
            }
            current = Some(HtmlForm::default());
        } else if name == "input" && !attrs.contains_key("disabled") {
            if attrs.contains_key("form")
                || attrs.contains_key("formaction")
                || attrs.contains_key("formmethod")
            {
                return Err(());
            }
            if let Some(form) = &mut current {
                form.username |= attrs.get("name").is_some_and(|name| name == username);
                form.password |= attrs.get("name").is_some_and(|name| name == password);
            }
        }
    }
    if current.is_some() {
        return Err(());
    }
    Ok(found)
}

#[cfg(test)]
pub(crate) fn has_named_input(body: &str, field: &str) -> bool {
    login_form(
        &format!("<form>{body}<input name=\"cumo-other-field\"></form>"),
        field,
        "cumo-other-field",
    ) == Ok(true)
}

#[derive(Clone)]
struct SessionCookie {
    name: String,
    value: String,
    path: String,
    secure: bool,
    expires: Option<u64>,
}
#[derive(Clone, Default)]
struct CookieJar(Vec<SessionCookie>);
impl CookieJar {
    fn merge(
        &mut self,
        response: &AuthResponse,
        endpoint: crate::native_wire::Endpoint<'_>,
        path: &str,
    ) {
        let now = crate::store::now();
        for raw in &response.cookies {
            let mut parts = raw.split(';');
            let Some((name, value)) = parts.next().and_then(|pair| pair.trim().split_once('='))
            else {
                continue;
            };
            if name.len() > 128
                || !http_token(name)
                || value.len() > 4096
                || !value
                    .bytes()
                    .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b',' && byte != b';')
            {
                continue;
            }
            let base = path.split('?').next().unwrap_or("/");
            let mut cookie = SessionCookie {
                name: name.into(),
                value: value.into(),
                path: base
                    .rsplit_once('/')
                    .map(|(parent, _)| if parent.is_empty() { "/" } else { parent })
                    .unwrap_or("/")
                    .into(),
                secure: false,
                expires: None,
            };
            let mut valid = true;
            let mut max_age = None;
            for attribute in parts {
                let (key, value) = attribute
                    .trim()
                    .split_once('=')
                    .unwrap_or((attribute.trim(), ""));
                if key.eq_ignore_ascii_case("domain") {
                    let domain = value.trim_start_matches('.').to_ascii_lowercase();
                    let host = endpoint.host.to_ascii_lowercase();
                    valid &= crate::targets::valid_host(&domain).is_ok()
                        && (host == domain || host.ends_with(&format!(".{domain}")));
                } else if key.eq_ignore_ascii_case("path") {
                    if !value.starts_with('/')
                        || value.len() > 2048
                        || !value.bytes().all(|byte| byte.is_ascii_graphic())
                    {
                        valid = false;
                    } else {
                        cookie.path = value.into();
                    }
                } else if key.eq_ignore_ascii_case("secure") {
                    cookie.secure = true;
                } else if key.eq_ignore_ascii_case("max-age") {
                    max_age = value.parse::<i64>().ok();
                    if max_age.is_none() {
                        valid = false;
                    }
                } else if key.eq_ignore_ascii_case("expires") {
                    cookie.expires =
                        crate::time_format::http_date(value, now).map(|stamp| stamp.max(0) as u64);
                    if cookie.expires.is_none() {
                        valid = false;
                    }
                }
            }
            if let Some(age) = max_age {
                cookie.expires = Some(if age <= 0 {
                    0
                } else {
                    now.saturating_add(age as u64)
                });
            }
            if !valid {
                continue;
            }
            self.0
                .retain(|old| !(old.name == cookie.name && old.path == cookie.path));
            if !cookie.value.is_empty()
                && cookie.expires.is_none_or(|stamp| stamp > now)
                && self.0.len() < 16
            {
                self.0.push(cookie);
            }
        }
    }
    fn header(&self, path: &str, tls: bool) -> String {
        let path = path.split('?').next().unwrap_or(path);
        let now = crate::store::now();
        self.0
            .iter()
            .filter(|cookie| {
                (!cookie.secure || tls)
                    && cookie.expires.is_none_or(|stamp| stamp > now)
                    && (path == cookie.path
                        || (path.starts_with(&cookie.path)
                            && (cookie.path.ends_with('/')
                                || path.as_bytes().get(cookie.path.len()) == Some(&b'/'))))
            })
            .map(|cookie| format!("{}={}", cookie.name, cookie.value))
            .collect::<Vec<_>>()
            .join("; ")
    }
    fn names(&self) -> Vec<String> {
        self.0
            .iter()
            .map(|cookie| cookie.name.clone())
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect()
    }
}

fn run_auth_curl(
    mut command: Command,
    config: String,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, ()> {
    if !active() || Instant::now() >= deadline {
        return Err(());
    }
    let mut child = command
        .args(["--config", "-", "--raw", "-D", "-", "-o", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())?;
    let written = child
        .stdin
        .take()
        .is_some_and(|mut stdin| stdin.write_all(config.as_bytes()).is_ok());
    if !written {
        let _ = child.kill();
        let _ = child.wait();
        return Err(());
    }
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill();
        let _ = child.wait();
        return Err(());
    };
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let result = stdout
            .take((AUTH_HTTP_WIRE_LIMIT + 1) as u64)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
            .map_err(|_| ());
        let _ = sender.send(result);
    });
    let mut bytes = None;
    let mut status = None;
    let result = loop {
        if !active() || Instant::now() >= deadline {
            break Err(());
        }
        if bytes.is_none() {
            match receiver.try_recv() {
                Ok(Ok(received)) if received.len() <= AUTH_HTTP_WIRE_LIMIT => {
                    bytes = Some(received)
                }
                Ok(_) | Err(std::sync::mpsc::TryRecvError::Disconnected) => break Err(()),
                Err(std::sync::mpsc::TryRecvError::Empty) => (),
            }
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(value) => status = value,
                Err(_) => break Err(()),
            }
        }
        if let Some(status) = status
            && bytes.is_some()
        {
            break if status.success() {
                Ok(bytes.take().unwrap_or_default())
            } else {
                Err(())
            };
        }
        thread::sleep(Duration::from_millis(5));
    };
    let _ = child.kill();
    let _ = child.wait();
    let _ = reader.join();
    result
}

#[allow(clippy::too_many_arguments)]
fn auth_request(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    basic: Option<(&str, &str)>,
    cookies: &CookieJar,
    form: Option<&str>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<AuthResponse, ()> {
    if !endpoint.is_unicast()
        || crate::targets::valid_host(endpoint.host).is_err()
        || endpoint.address.port() == 0
        || !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 2048
        || !path.bytes().all(|byte| byte.is_ascii_graphic())
        || path.contains(['#', '\\'])
    {
        return Err(());
    }
    let scheme = if endpoint.tls { "https" } else { "http" };
    let url = crate::targets::http_url(scheme, endpoint.host, endpoint.address.port(), path);
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or(())?;
    let mut config = format!(
        "silent\nshow-error\nhttp1.1\nnoproxy = \"*\"\nproto = \"=http,https\"\nconnect-timeout = \"{:.3}\"\nmax-time = \"{:.3}\"\nmax-filesize = \"65536\"\nuser-agent = \"Cumo/0.1\"\nheader = \"Accept-Encoding: identity\"\nurl = \"{}\"\n",
        remaining.as_secs_f64(),
        remaining.as_secs_f64(),
        curl_config_escape(&url)
    );
    // Passwords, cookies and form bodies are supplied through stdin, never argv.
    if let Some((username, password)) = basic {
        if username.contains(['\r', '\n', '\0', ':']) || password.contains(['\r', '\n', '\0']) {
            return Err(());
        }
        let basic = crate::digest::base64_encode(format!("{username}:{password}").as_bytes());
        config.push_str(&format!("header = \"Authorization: Basic {basic}\"\n"));
    }
    let cookie = cookies.header(path, endpoint.tls);
    if cookie.len() > 8192 {
        return Err(());
    }
    if !cookie.is_empty() {
        config.push_str(&format!(
            "header = \"Cookie: {}\"\n",
            curl_config_escape(&cookie)
        ));
    }
    if let Some(body) = form {
        if body.len() > 8192 {
            return Err(());
        }
        config.push_str(&format!("request = \"POST\"\nheader = \"Content-Type: application/x-www-form-urlencoded\"\ndata-binary = \"{}\"\n",curl_config_escape(body)));
    }
    let mut command = Command::new("curl");
    command.arg("--disable"); // This must be the first argument to suppress curlrc.
    resolve_target(&mut command, endpoint.host, endpoint.address);
    if !endpoint.interface.is_empty() {
        crate::net_policy::validate_interface_name(endpoint.interface).map_err(|_| ())?;
        command.args(["--interface", endpoint.interface]);
    }
    parse_auth_response(&run_auth_curl(command, config, deadline, active)?)
}

fn selected_redirect_path(
    endpoint: crate::native_wire::Endpoint<'_>,
    location: &str,
) -> Option<String> {
    let scheme = if endpoint.tls { "https" } else { "http" };
    let value = if location.starts_with('/') && !location.starts_with("//") {
        crate::targets::http_url(scheme, endpoint.host, endpoint.address.port(), location)
    } else {
        location.to_owned()
    };
    let target = crate::targets::Target::parse(&value).ok()?;
    (target.scheme.as_deref() == Some(scheme)
        && target.host.eq_ignore_ascii_case(endpoint.host)
        && target.port == Some(endpoint.address.port()))
    .then_some(target.path)
}

#[derive(Debug)]
pub(crate) enum FormAuthError {
    Rejected,
    Unverified,
}
pub(crate) struct VerifiedFormSession {
    cookies: CookieJar,
    path: String,
    response: AuthResponse,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_form_authentication(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    username: &str,
    password: &str,
    username_field: &str,
    password_field: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<VerifiedFormSession, FormAuthError> {
    if ![username_field, password_field].iter().all(|field| {
        !field.is_empty()
            && field.len() <= 64
            && field
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
    }) || username_field == password_field
        || username.len() > 256
        || password.len() > 1024
        || username.contains(['\r', '\n', '\0'])
        || password.contains(['\r', '\n', '\0'])
    {
        return Err(FormAuthError::Unverified);
    }
    let deadline = Instant::now() + timeout.clamp(Duration::from_millis(1), Duration::from_secs(5));
    let empty = CookieJar::default();
    let before = auth_request(endpoint, path, None, &empty, None, deadline, active)
        .map_err(|_| FormAuthError::Unverified)?;
    if before.status != 200 || login_form(&before.body, username_field, password_field) != Ok(true)
    {
        return Err(FormAuthError::Unverified);
    }
    let mut cookies = CookieJar::default();
    cookies.merge(&before, endpoint, path);
    let body = format!(
        "{}={}&{}={}",
        form_encode(username_field),
        form_encode(username),
        form_encode(password_field),
        form_encode(password)
    );
    let posted = auth_request(
        endpoint,
        path,
        None,
        &cookies,
        Some(&body),
        deadline,
        active,
    )
    .map_err(|_| FormAuthError::Unverified)?;
    if matches!(posted.status, 401 | 403)
        || login_form(&posted.body, username_field, password_field) == Ok(true)
    {
        return Err(FormAuthError::Rejected);
    }
    if !matches!(posted.status, 200..=299 | 301 | 302 | 303 | 307 | 308) {
        return Err(FormAuthError::Unverified);
    }
    cookies.merge(&posted, endpoint, path);
    let mut candidates = Vec::new();
    if matches!(posted.status, 301 | 302 | 303 | 307 | 308) {
        let next = posted
            .location
            .as_deref()
            .and_then(|location| selected_redirect_path(endpoint, location))
            .ok_or(FormAuthError::Unverified)?;
        if next.split('?').next() == path.split('?').next() {
            return Err(FormAuthError::Rejected);
        }
        candidates.push(next);
    } else {
        for url in same_origin_hrefs(
            &posted.body,
            if endpoint.tls { "https" } else { "http" },
            endpoint.host,
            endpoint.address.port(),
        ) {
            if let Some(next) = selected_redirect_path(endpoint, &url)
                && next.split('?').next() != path.split('?').next()
            {
                candidates.push(next);
            }
        }
    }
    // A cookie, a changed login page or a public redirect is insufficient. Verify
    // a distinct advertised route which independently denies anonymous access.
    for candidate in candidates.into_iter().take(7) {
        if cookies.header(&candidate, endpoint.tls).is_empty() {
            continue;
        }
        let anonymous = auth_request(endpoint, &candidate, None, &empty, None, deadline, active)
            .map_err(|_| FormAuthError::Unverified)?;
        let gated = matches!(anonymous.status, 401 | 403)
            || (matches!(anonymous.status, 301 | 302 | 303 | 307 | 308)
                && anonymous
                    .location
                    .as_deref()
                    .and_then(|location| selected_redirect_path(endpoint, location))
                    .is_some_and(|next| next.split('?').next() == path.split('?').next()));
        if !gated {
            continue;
        }
        let verified = auth_request(endpoint, &candidate, None, &cookies, None, deadline, active)
            .map_err(|_| FormAuthError::Unverified)?;
        if (200..=299).contains(&verified.status)
            && !verified.body.is_empty()
            && verified.body != anonymous.body
            && login_form(&verified.body, username_field, password_field) == Ok(false)
        {
            cookies.merge(&verified, endpoint, &candidate);
            return Ok(VerifiedFormSession {
                cookies,
                path: candidate,
                response: verified,
            });
        }
    }
    Err(FormAuthError::Unverified)
}

/// Resolving compatibility wrapper. Scan workers use the pinned cancellable API.
#[allow(clippy::too_many_arguments, dead_code)]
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
    if !matches!(scheme, "http" | "https") {
        return (Vec::new(), Vec::new());
    }
    let Ok(target) = crate::targets::Target::parse(host) else {
        return (Vec::new(), Vec::new());
    };
    let Ok(mut addresses) = (target.host.as_str(), port).to_socket_addrs() else {
        return (Vec::new(), Vec::new());
    };
    let Some(address) = addresses.next() else {
        return (Vec::new(), Vec::new());
    };
    authenticated_followup_cancellable(
        crate::native_wire::Endpoint {
            address,
            host: &target.host,
            interface: "",
            tls: scheme == "https",
        },
        path,
        username,
        password,
        protocol,
        form_username_field,
        form_password_field,
        timeout,
        &mut || true,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn authenticated_followup_cancellable(
    endpoint: crate::native_wire::Endpoint<'_>,
    path: &str,
    username: &str,
    password: &str,
    protocol: &str,
    form_username_field: &str,
    form_password_field: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> (Vec<WebPage>, Vec<String>) {
    if !matches!(
        protocol,
        "http-basic" | "https-basic" | "http-form" | "https-form"
    ) || protocol.starts_with("https") != endpoint.tls
        || !active()
    {
        return (Vec::new(), Vec::new());
    }
    let deadline = Instant::now() + timeout.clamp(Duration::from_millis(1), Duration::from_secs(5));
    let scheme = if endpoint.tls { "https" } else { "http" };
    let mut pages = Vec::new();
    let mut cookies = CookieJar::default();
    let mut queue = Vec::new();
    let mut first_response = None;
    if protocol.ends_with("-form") {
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
        let Ok(session) = verify_form_authentication(
            endpoint, path, username, password, user_field, pass_field, timeout, active,
        ) else {
            return (Vec::new(), Vec::new());
        };
        cookies = session.cookies;
        queue.push(session.path);
        first_response = Some(session.response);
    } else {
        let empty = CookieJar::default();
        // The current landing route must still challenge anonymous Basic access.
        let Ok(baseline) = auth_request(endpoint, path, None, &empty, None, deadline, active)
        else {
            return (Vec::new(), Vec::new());
        };
        if baseline.status != 401 {
            return (Vec::new(), Vec::new());
        }
        queue.push(path.into());
    }
    let mut seen = std::collections::BTreeSet::new();
    while let Some(path) = queue.pop() {
        if !active() || Instant::now() >= deadline || pages.len() >= AUTH_FOLLOWUP_MAX_PAGES {
            break;
        }
        if !seen.insert(path.clone()) {
            continue;
        }
        let response = if let Some(response) = first_response.take() {
            Ok(response)
        } else {
            auth_request(
                endpoint,
                &path,
                protocol.ends_with("-basic").then_some((username, password)),
                &cookies,
                None,
                deadline,
                active,
            )
        };
        let Ok(response) = response else {
            continue;
        };
        if !(200..=299).contains(&response.status)
            || login_form(
                &response.body,
                if form_username_field.is_empty() {
                    "username"
                } else {
                    form_username_field
                },
                if form_password_field.is_empty() {
                    "password"
                } else {
                    form_password_field
                },
            ) != Ok(false)
        {
            continue;
        }
        cookies.merge(&response, endpoint, &path);
        let url = crate::targets::http_url(scheme, endpoint.host, endpoint.address.port(), &path);
        let title = html_title(&response.body);
        pages.push(WebPage {
            url: url.clone(),
            scheme: scheme.into(),
            status_code: response.status,
            content_type: response.content_type,
            title: format!(
                "[authenticated] {}",
                if title.is_empty() { &url } else { &title }
            )
            .chars()
            .take(2000)
            .collect(),
            screenshot: None,
            screenshot_error: None,
            authenticated: true,
        });
        if pages.len() == 1 {
            for url in same_origin_hrefs(
                &response.body,
                scheme,
                endpoint.host,
                endpoint.address.port(),
            ) {
                if pages.len() + queue.len() >= AUTH_FOLLOWUP_MAX_PAGES {
                    break;
                }
                if let Some(next) = selected_redirect_path(endpoint, &url)
                    && !seen.contains(&next)
                {
                    queue.push(next);
                }
            }
        }
    }
    (pages, cookies.names())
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
            let Some((status, headers, body)) =
                http_get(host, address, scheme, &check.path, timeout, proxy)
            else {
                record_probe(service, format!("{scheme} {}", check.path), "error");
                continue;
            };
            record_probe(service, format!("{scheme} {}", check.path), "checked");
            if let Some(mut observation) = observe_http_exposure(&check, scheme, status, &body) {
                record_probe(service, format!("{scheme} {}", check.path), "matched");
                let mut exchange = crate::web_scanner::evidence::build_from_parts(
                    "GET",
                    &check.path,
                    status,
                    &headers,
                    &body,
                );
                // Exposure responses can carry source/config content; keep the
                // status, allow-listed headers and digest, never a body prefix.
                exchange.response_body_prefix = None;
                observation.http_exchange = Some(exchange);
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

type LiveHttpResponse = (u16, Vec<(String, String)>, Vec<u8>);

type LiveHttpParts<'a> = (u16, Vec<(String, String)>, &'a [u8]);

fn http_get(
    host: &str,
    address: SocketAddr,
    scheme: &str,
    path: &str,
    timeout: Duration,
    proxy: &str,
) -> Option<LiveHttpResponse> {
    let url = crate::targets::http_url(scheme, host, address.port(), path);
    let connect = format!("{:.3}", timeout.as_secs_f64().max(0.2));
    let mut command = Command::new("curl");
    command.arg("--disable");
    resolve_target(&mut command, host, address);
    command.args([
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
    let (status, headers, body) = split_http(&bytes)?;
    Some((status, headers, body.to_vec()))
}

fn split_http(bytes: &[u8]) -> Option<LiveHttpParts<'_>> {
    let separator = bytes.windows(4).position(|window| window == b"\r\n\r\n")?;
    let header = &bytes[..separator];
    let body = &bytes[separator + 4..];
    let status_line = header.split(|byte| *byte == b'\n').next()?;
    let status = String::from_utf8_lossy(status_line)
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()?;
    if !(100..=599).contains(&status) {
        return None;
    }
    let headers = header
        .split(|byte| *byte == b'\n')
        .skip(1)
        .filter_map(|line| {
            let line = line.strip_suffix(b"\r").unwrap_or(line);
            let at = line.iter().position(|byte| *byte == b':')?;
            let (name, value) = line.split_at(at);
            let name = String::from_utf8_lossy(name).trim().to_ascii_lowercase();
            let value = String::from_utf8_lossy(&value[1..]).trim().to_owned();
            (!name.is_empty()
                && name.len() <= 64
                && value.len() <= 2048
                && !value.chars().any(char::is_control))
            .then_some((name, value))
        })
        .collect::<Vec<_>>();
    Some((status, headers, body))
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
pub(crate) fn observe_http_exposure(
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
        http_exchange: None,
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

/// Persist capture progress through the coalesced writer. The clone and periodic
/// throttle are owned by `prepare_progress`; the file write happens after the
/// workspace lock is released. Crash loss is bounded by the progress cadence and
/// the task finalizer always performs a durable save.
fn save_capture_progress(store: &SharedStore) -> Result<(), String> {
    let snapshot = {
        let mut db = store
            .lock()
            .map_err(|_| "Workspace lock was poisoned; restart Cumo")?;
        db.prepare_progress()?
    };
    if let Some(snapshot) = snapshot {
        snapshot.commit()?;
    }
    Ok(())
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
                            screenshot_name(id, host, port, &p.scheme, &p.url),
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
    for (url, filename) in jobs {
        if !wait_while_paused(store, id) {
            return Ok(());
        }
        let output = directory.join(&filename);
        // Take the process-wide browser slot per capture, never across the batch,
        // so a paused task cannot block captures in other workspaces.
        with_browser_worker(|worker| {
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
            save_capture_progress(store)
        })?;
    }
    Ok(())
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
            .flat_map(|a| {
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
                            screenshot_name(id, &a.host, s.port, &p.scheme, &p.url),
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
        // Per-capture slot ownership keeps paused or stopped tasks from holding
        // the shared browser while other workspaces have pending captures.
        let capture_status = with_browser_worker(|worker| {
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
            Ok(capture_status)
        })?;
        {
            let mut db = store.lock().unwrap();
            db.event(format!(
                "Task {id}: web capture {}/{total} · port {port} · {capture_status}",
                index + 1
            ));
        }
        save_capture_progress(store)?;
    }
    Ok(())
}

fn validate_png(path: &Path) -> Result<(), String> {
    let bytes = std::fs::read(path).map_err(|e| format!("Screenshot was not saved: {e}"))?;
    if bytes.len() > 5 * 1024 * 1024 || !bytes.starts_with(PNG_SIGNATURE) {
        return Err("Screenshot is not a valid PNG within the 5 MiB limit".into());
    }
    // A signature-only file is not a usable capture. Require a decodable IHDR
    // with non-zero dimensions so an empty or truncated renderer response is
    // recorded as a capture failure instead of a saved screenshot.
    let header = bytes
        .get(12..24)
        .filter(|header| header[..4] == *b"IHDR")
        .ok_or("Screenshot is missing its PNG header")?;
    let width = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
    let height = u32::from_be_bytes([header[8], header[9], header[10], header[11]]);
    if width == 0 || height == 0 {
        return Err("Screenshot has no visible pixel area".into());
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod auth_test_fixture {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        net::{SocketAddr, TcpListener},
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, Ordering},
        },
        thread::{self, JoinHandle},
        time::Duration,
    };
    #[derive(Clone, Copy)]
    pub(crate) enum Mode {
        Verified,
        Chunked,
        AnonymousCookie,
        JsonFailure,
        PublicRedirect,
        Truncated,
        Compressed,
        DuplicateLength,
        Oversize,
    }
    pub(crate) struct Fixture {
        pub address: SocketAddr,
        stop: Arc<AtomicBool>,
        requests: Arc<Mutex<Vec<String>>>,
        worker: Option<JoinHandle<()>>,
    }
    pub(crate) fn response(status: u16, extra: &str, body: &str) -> String {
        format!(
            "HTTP/1.1 {status} Fixture\r\nContent-Type: text/html\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    }
    impl Fixture {
        pub(crate) fn new(mode: Mode, ipv6: bool) -> Self {
            let listener = TcpListener::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
            listener.set_nonblocking(true).unwrap();
            let address = listener.local_addr().unwrap();
            let stop = Arc::new(AtomicBool::new(false));
            let requests = Arc::new(Mutex::new(Vec::new()));
            let end = stop.clone();
            let saved = requests.clone();
            let worker = thread::spawn(move || {
                while !end.load(Ordering::Relaxed) {
                    let (mut socket, _) = match listener.accept() {
                        Ok(value) => value,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(2));
                            continue;
                        }
                        Err(error) => panic!("HTTP auth fixture accept failed: {error}"),
                    };
                    socket
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    socket
                        .set_write_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    let mut reader = BufReader::new(socket.try_clone().unwrap());
                    let mut head = String::new();
                    let mut malformed = false;
                    loop {
                        match reader.read_line(&mut head) {
                            Ok(0) | Err(_) => {
                                malformed = true;
                                break;
                            }
                            Ok(2) => break,
                            Ok(_) => {
                                if head.len() > 16384 {
                                    malformed = true;
                                    break;
                                }
                            }
                        }
                    }
                    if malformed {
                        continue;
                    }
                    let length = head
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(key, _)| key.eq_ignore_ascii_case("content-length"))
                        .and_then(|(_, value)| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if length > 8192 {
                        continue;
                    }
                    let mut body = vec![0; length];
                    if reader.read_exact(&mut body).is_err() {
                        continue;
                    }
                    let body = String::from_utf8(body).unwrap();
                    saved.lock().unwrap().push(format!("{head}{body}"));
                    let first = head.lines().next().unwrap_or("");
                    let cookie = head.lines().filter_map(|line| line.split_once(':')).any(
                        |(name, value)| {
                            name.eq_ignore_ascii_case("cookie") && value.contains("sid=verified")
                        },
                    );
                    let form = "<html><form method='post'><input NAME = 'username'><input type='password' name = password></form></html>";
                    let reply = if first.starts_with("GET /login ") {
                        response(200, "", form)
                    } else if first.starts_with("POST /login ") {
                        match mode {
                            Mode::AnonymousCookie=>response(200,"Set-Cookie: csrf=anonymous; Path=/\r\n",form),
                            Mode::JsonFailure=>response(200,"Set-Cookie: csrf=anonymous; Path=/\r\n",r#"{"error":"invalid credentials"}"#),
                            Mode::PublicRedirect=>response(302,"Location: /public\r\nSet-Cookie: sid=anonymous; Path=/\r\n",""),
                            Mode::Truncated=>"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\nshort".into(),
                            Mode::Compressed=>response(200,"Content-Encoding: gzip\r\n","encoded-data"),
                            Mode::DuplicateLength=>"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                            Mode::Oversize=>response(200,"",&"x".repeat(65537)),
                            _ if body.contains("username=tester")&&body.contains("password=provided")=>response(302,"Location: /dashboard\r\nSet-Cookie: sid=verified; Path=/\r\n",""),
                            _=>response(200,"",form),
                        }
                    } else if first.starts_with("GET /dashboard ") && cookie {
                        let body =
                            "<html><title>Private dashboard</title>Verified private view</html>";
                        if matches!(mode, Mode::Chunked) {
                            format!(
                                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{body}\r\n0\r\n\r\n",
                                body.len()
                            )
                        } else {
                            response(200, "", body)
                        }
                    } else if first.starts_with("GET /dashboard ") {
                        response(
                            401,
                            "WWW-Authenticate: Basic realm=\"fixture\"\r\n",
                            "Authentication required",
                        )
                    } else if first.starts_with("GET /public ") {
                        response(200, "", "Public landing page")
                    } else {
                        response(404, "", "Not found")
                    };
                    let _ = socket.write_all(reply.as_bytes());
                }
            });
            Self {
                address,
                stop,
                requests,
                worker: Some(worker),
            }
        }
        pub(crate) fn requests(&self) -> Vec<String> {
            self.requests.lock().unwrap().clone()
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(worker) = self.worker.take() {
                worker.join().unwrap();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saved_screenshots_require_a_visible_png_area() {
        let directory =
            std::env::temp_dir().join(format!("cumo-png-validation-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).unwrap();
        let valid = directory.join("valid.png");
        let mut bytes = PNG_SIGNATURE.to_vec();
        bytes.extend(13u32.to_be_bytes());
        bytes.extend(b"IHDR");
        bytes.extend(1280u32.to_be_bytes());
        bytes.extend(800u32.to_be_bytes());
        bytes.extend([8, 2, 0, 0, 0]);
        bytes.extend([0, 0, 0, 0]);
        std::fs::write(&valid, &bytes).unwrap();
        assert!(validate_png(&valid).is_ok());
        let empty = directory.join("empty.png");
        let mut bytes = PNG_SIGNATURE.to_vec();
        bytes.extend(13u32.to_be_bytes());
        bytes.extend(b"IHDR");
        bytes.extend(0u32.to_be_bytes());
        bytes.extend(0u32.to_be_bytes());
        bytes.extend([8, 2, 0, 0, 0]);
        bytes.extend([0, 0, 0, 0]);
        std::fs::write(&empty, &bytes).unwrap();
        assert!(validate_png(&empty).unwrap_err().contains("visible"));
        let missing = directory.join("signature-only.png");
        std::fs::write(&missing, PNG_SIGNATURE).unwrap();
        assert!(validate_png(&missing).unwrap_err().contains("header"));
        let _ = std::fs::remove_dir_all(&directory);
    }
    #[test]
    fn head_rejecting_server_falls_back_to_get_for_page_status() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buffer = [0u8; 1024];
                let read = stream.read(&mut buffer).unwrap_or(0);
                let request = String::from_utf8_lossy(&buffer[..read]);
                if request.starts_with("HEAD ") {
                    let _ = stream.write_all(
                        b"HTTP/1.1 501 Not Implemented\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    );
                } else {
                    let _ = stream.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nSet-Cookie: session=fixture-private\r\nContent-Length: 7\r\nConnection: close\r\n\r\nfixture",
                    );
                }
            }
        });
        let mut service = crate::model::Service {
            port: address.port(),
            protocol: "TCP".into(),
            name: "unknown".into(),
            evidence: String::new(),
            basis: String::new(),
            web_pages: Vec::new(),
            desktop_captures: Vec::new(),
            web_probe_error: None,
            fingerprint: Default::default(),
            audit: Default::default(),
            exposure_observations: Vec::new(),
        };
        discover(
            &mut service,
            address,
            "127.0.0.1",
            std::time::Duration::from_secs(2),
            "",
        );
        server.join().unwrap();
        assert_eq!(service.web_pages.len(), 1);
        assert_eq!(service.web_pages[0].status_code, 200);
        assert_eq!(service.web_pages[0].content_type, "text/html");
        let exchange = &service.fingerprint.web_probe_exchanges["http"];
        assert_eq!((exchange.method.as_str(), exchange.status), ("GET", 200));
        assert!(
            exchange
                .request_headers
                .iter()
                .any(|(name, value)| name == "Range" && value == "bytes=0-0")
        );
        assert!(
            !serde_json::to_string(exchange)
                .unwrap()
                .contains("fixture-private")
        );
        assert!(exchange.response_body_prefix.is_none());
        let findings = crate::vulnerability::analyze("127.0.0.1", &service);
        assert!(
            findings
                .iter()
                .any(|finding| finding.http_exchange.as_ref() == Some(exchange))
        );
    }
    #[test]
    fn discovery_rejects_failed_curl_even_with_partial_http_headers() {
        use std::os::unix::process::ExitStatusExt;
        let mut output = std::process::Output {
            status: std::process::ExitStatus::from_raw(77 << 8),
            stdout: b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n".to_vec(),
            stderr: b"fixture-private-error-detail".to_vec(),
        };
        let error = discovery_headers(&output).unwrap_err();
        assert!(error.contains("77"));
        assert!(!error.contains("fixture-private"));
        output.status = std::process::ExitStatus::from_raw(0);
        assert_eq!(discovery_headers(&output).unwrap().0, 200);
        output.stdout.clear();
        assert!(
            discovery_headers(&output)
                .unwrap_err()
                .contains("no valid HTTP")
        );
    }
    #[test]
    fn screenshot_names_are_stable_and_distinct_per_host_and_page() {
        let first = screenshot_name("t1", "a.example", 443, "https", "https://a.example/");
        assert_eq!(
            first,
            screenshot_name("t1", "a.example", 443, "https", "https://a.example/")
        );
        assert_ne!(
            first,
            screenshot_name("t1", "b.example", 443, "https", "https://b.example/")
        );
        assert_ne!(
            first,
            screenshot_name(
                "t1",
                "a.example",
                443,
                "https",
                "https://a.example/dashboard"
            )
        );
        assert!(safe_filename(&first), "{first}");
    }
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
                desktop_captures: Vec::new(),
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
            desktop_captures: Vec::new(),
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
            desktop_captures: Vec::new(),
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
                desktop_captures: Vec::new(),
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

    #[test]
    fn form_followup_requires_independently_verified_access_and_skips_rejections() {
        use super::auth_test_fixture::{Fixture, Mode};
        for mode in [Mode::Verified, Mode::Chunked] {
            let fixture = Fixture::new(mode, false);
            let (pages, names) = authenticated_followup(
                "127.0.0.1",
                fixture.address.port(),
                "http",
                "/login",
                "tester",
                "provided",
                "http-form",
                "username",
                "password",
                Duration::from_secs(2),
            );
            assert_eq!(pages.len(), 1);
            assert_eq!(names, ["sid"]);
            assert!(pages[0].authenticated);
            assert_eq!(pages[0].status_code, 200);
            assert!(pages[0].url.ends_with("/dashboard"));
            assert_eq!(pages[0].title, "[authenticated] Private dashboard");
            let requests = fixture.requests();
            assert_eq!(requests.len(), 4);
            assert!(!requests[2].to_ascii_lowercase().contains("\r\ncookie:"));
            assert!(requests[3].contains("sid=verified"));
        }
        for mode in [
            Mode::AnonymousCookie,
            Mode::JsonFailure,
            Mode::PublicRedirect,
            Mode::Truncated,
            Mode::Compressed,
            Mode::DuplicateLength,
            Mode::Oversize,
        ] {
            let fixture = Fixture::new(mode, false);
            let (pages, names) = authenticated_followup(
                "127.0.0.1",
                fixture.address.port(),
                "http",
                "/login",
                "tester",
                "provided",
                "http-form",
                "username",
                "password",
                Duration::from_secs(2),
            );
            assert!(pages.is_empty());
            assert!(names.is_empty());
        }
    }

    #[test]
    fn form_followup_ipv6_and_pinned_hostname_preserve_endpoint_scope() {
        use super::auth_test_fixture::{Fixture, Mode};
        let fixture = Fixture::new(Mode::Verified, true);
        let (pages, _) = authenticated_followup(
            "::1",
            fixture.address.port(),
            "http",
            "/login",
            "tester",
            "provided",
            "http-form",
            "username",
            "password",
            Duration::from_secs(2),
        );
        assert_eq!(pages.len(), 1);
        assert!(pages[0].url.starts_with("http://[::1]:"));
        let fixture = Fixture::new(Mode::Verified, false);
        let endpoint = crate::native_wire::Endpoint {
            address: fixture.address,
            host: "pinned-origin.invalid",
            interface: "",
            tls: false,
        };
        let (pages, _) = authenticated_followup_cancellable(
            endpoint,
            "/login",
            "tester",
            "provided",
            "http-form",
            "username",
            "password",
            Duration::from_secs(2),
            &mut || true,
        );
        assert_eq!(pages.len(), 1);
        assert!(pages[0].url.contains("pinned-origin.invalid"));
        assert!(
            fixture
                .requests()
                .iter()
                .all(|request| request.contains("Host: pinned-origin.invalid:"))
        );
    }

    #[test]
    fn form_followup_cancellation_stops_before_the_next_request() {
        use super::auth_test_fixture::{Fixture, Mode};
        let fixture = Fixture::new(Mode::Verified, false);
        let endpoint = crate::native_wire::Endpoint {
            address: fixture.address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        };
        let start = Instant::now();
        let result = authenticated_followup_cancellable(
            endpoint,
            "/login",
            "tester",
            "provided",
            "http-form",
            "username",
            "password",
            Duration::from_secs(5),
            &mut || fixture.requests().is_empty(),
        );
        assert!(result.0.is_empty());
        assert!(start.elapsed() < Duration::from_secs(2));
        assert!(fixture.requests().len() <= 1);
    }

    #[test]
    fn auth_http_framing_rejects_truncation_duplicate_lengths_and_unsupported_encoding() {
        for bytes in [
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 0\r\n\r\n".as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\ndata"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n".as_slice(),
            b"HTTP/1.1 302 Found\r\nLocation: /dashboard\nInjected: x\r\nContent-Length: 0\r\n\r\n"
                .as_slice(),
        ] {
            assert!(parse_auth_response(bytes).is_err());
        }
        let body = "<html>dashboard</html>";
        let valid = auth_test_fixture::response(200, "", body);
        assert_eq!(body.len(), 22);
        assert_eq!(parse_auth_response(valid.as_bytes()).unwrap().body, body);
        let chunked=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n";
        assert_eq!(parse_auth_response(chunked).unwrap().body, "abcde");
        let oversized = auth_test_fixture::response(200, "", &"x".repeat(AUTH_HTTP_BODY_LIMIT + 1));
        assert!(parse_auth_response(oversized.as_bytes()).is_err());
    }

    #[test]
    fn login_forms_require_real_input_attributes_outside_comments_and_raw_text() {
        assert_eq!(
            login_form(
                "<FORM><INPUT NAME = 'UserName'><input name = Password></FORM>",
                "UserName",
                "Password"
            ),
            Ok(true)
        );
        for body in [
            "<!--<form><input name=username><input name=password></form>-->",
            "<script>var x='<form><input name=username><input name=password></form>';</script>",
            "<form><div data-name=username></div><div data-name=password></div></form>",
            "<form><input name=username_disabled><input name=password_reset></form>",
        ] {
            assert_eq!(login_form(body, "username", "password"), Ok(false));
        }
        assert!(
            login_form(
                "<form><input name=username><input name=password>",
                "username",
                "password"
            )
            .is_err()
        );
    }

    #[test]
    fn session_cookie_scope_honors_path_secure_domain_and_deletion() {
        let endpoint = crate::native_wire::Endpoint {
            address: "127.0.0.1:80".parse().unwrap(),
            host: "selected.example.test",
            interface: "",
            tls: false,
        };
        let response = AuthResponse {
            status: 200,
            location: None,
            content_type: String::new(),
            body: String::new(),
            cookies: vec![
                "sid=private; Path=/admin; Secure".into(),
                "bad=private; Domain=other.example".into(),
            ],
        };
        let mut cookies = CookieJar::default();
        cookies.merge(&response, endpoint, "/admin/login");
        assert!(cookies.header("/admin/page", false).is_empty());
        assert!(cookies.header("/administrator", true).is_empty());
        assert_eq!(cookies.header("/admin/page", true), "sid=private");
        let response = AuthResponse {
            cookies: vec!["sid=; Path=/admin; Max-Age=0".into()],
            ..response
        };
        cookies.merge(&response, endpoint, "/admin/login");
        assert!(cookies.header("/admin/page", true).is_empty());
    }
}

#[cfg(test)]
#[path = "web/curlrc_tests.rs"]
mod curlrc_tests;
