// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]
//! Shared helpers for operator-supplied external service queries.
use crate::protocol_checks::ResultRow;
use std::net::IpAddr;

pub const REDACTED: &str = "[redacted]";
pub const MAX_BODY: usize = 65536;

pub struct QueryConfig<'a> {
    pub enabled: bool,
    pub endpoint: &'a str,
    pub api_key: &'a str,
    pub aux: &'a str,
}

pub fn redact_key(key: &str) -> String {
    if key.is_empty() {
        "not supplied".into()
    } else {
        REDACTED.into()
    }
}

pub fn unassessed(id: &str, title: &str, reason: &str) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "{reason} No implicit third-party query, default public API or returned-target follow-up was attempted"
        ),
        recommendation:
            "Supply an explicit operator-controlled provider endpoint and API key where required via Advanced external service settings"
                .into(),
        ..Default::default()
    }
}

pub fn observed(
    id: &str,
    title: &str,
    evidence: &str,
    details: Vec<(&str, Vec<String>)>,
) -> ResultRow {
    let mut row = ResultRow {
        id: id.into(),
        title: title.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: evidence.chars().take(1024).collect(),
        recommendation: "Treat provider output as an unverified advertisement; confirm independently before action"
            .into(),
        ..Default::default()
    };
    for (key, values) in details {
        row.details.insert(key.into(), values);
    }
    row
}

pub fn risk(id: &str, title: &str, evidence: &str, details: Vec<(&str, Vec<String>)>) -> ResultRow {
    let mut row = observed(id, title, evidence, details);
    row.status = "risk_indicator".into();
    row.severity = "medium".into();
    row
}

pub fn gate(config: &QueryConfig<'_>, id: &str, title: &str) -> Option<ResultRow> {
    if !config.enabled {
        return None;
    }
    if config.endpoint.trim().is_empty() {
        return Some(unassessed(
            id,
            title,
            "External service queries are opted in but external_service_endpoint is empty",
        ));
    }
    None
}

pub fn substitute(
    template: &str,
    ip: IpAddr,
    host: &str,
    aux: &str,
) -> Result<String, &'static str> {
    if template.len() > 2048 || template.contains(['\r', '\n', '\0']) {
        return Err("External endpoint template exceeds limits or contains controls");
    }
    let out = template
        .replace("{ip}", &ip.to_string())
        .replace("{host}", host)
        .replace("{aux}", aux);
    if !out.starts_with("http://") && !out.starts_with("https://") {
        return Err("External endpoint must expand to an absolute http(s) URL");
    }
    Ok(out)
}

fn parse_http_url(url: &str) -> Result<(bool, String, u16, String), &'static str> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("External URL must include a scheme")?;
    let tls = match scheme {
        "https" => true,
        "http" => false,
        _ => return Err("External URL scheme must be http or https"),
    };
    let (authority, path_tail) = rest.split_once('/').unwrap_or((rest, ""));
    let path_q = if path_tail.is_empty() {
        "/".into()
    } else {
        format!("/{path_tail}")
    };
    let (host, port) = if let Some((host, port)) = authority.rsplit_once(':') {
        if host.contains(':') {
            return Err("Bracketed IPv6 external URLs are not supported in this helper");
        }
        (
            host.to_string(),
            port.parse().map_err(|_| "External URL port is invalid")?,
        )
    } else {
        (authority.to_string(), if tls { 443 } else { 80 })
    };
    if host.is_empty() || host.contains(['\r', '\n', ' ']) {
        return Err("External URL host is invalid");
    }
    Ok((tls, host, port, path_q))
}

pub fn fetch_bounded(
    url: &str,
    api_key: &str,
    timeout: std::time::Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, String> {
    if !active() {
        return Err("cancelled".into());
    }
    let (tls, host, port, path_q) = parse_http_url(url).map_err(|reason| reason.to_string())?;
    let address = std::net::SocketAddr::new(
        dns_lookup(&host)?.ok_or_else(|| "External URL host did not resolve".to_string())?,
        port,
    );
    let mut request = format!(
        "GET {path_q} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Cumo/0.1\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
    );
    if !api_key.is_empty() {
        if api_key.len() > 512 || api_key.bytes().any(|b| b.is_ascii_control()) {
            return Err("External API key exceeds limits or contains controls".into());
        }
        request.push_str(&format!("Authorization: Bearer {api_key}\r\n"));
    }
    request.push_str("\r\n");
    let endpoint = crate::native_wire::Endpoint {
        address,
        host: &host,
        interface: "",
        tls,
    };
    let deadline = crate::native_wire::deadline(timeout);
    let mut session = crate::native_wire::Session::connect(endpoint, deadline, active)
        .map_err(|_| "External provider connection failed".to_string())?;
    session
        .send(request.as_bytes())
        .map_err(|_| "External provider write failed".to_string())?;
    let head = crate::native_http::read_stream_head(&mut session)
        .map_err(|_| "External provider read failed".to_string())?;
    let Some(meta) = crate::native_http::strict_stream_head(&head) else {
        return Err("External response head failed strict validation".into());
    };
    if meta.status >= 400 {
        return Err(format!("External provider returned HTTP {}", meta.status));
    }
    if let Some(len) = meta
        .headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
    {
        if len > MAX_BODY {
            return Err("External response body exceeds cap".into());
        }
        session
            .exact(len)
            .map_err(|_| "External provider body read failed".to_string())
    } else {
        session
            .until_eof(MAX_BODY)
            .map_err(|_| "External provider body read failed".to_string())
    }
}

fn dns_lookup(host: &str) -> Result<Option<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(Some(ip));
    }
    use std::net::ToSocketAddrs;
    Ok(format!("{host}:443")
        .to_socket_addrs()
        .map_err(|error| error.to_string())?
        .next()
        .map(|addr| addr.ip()))
}
