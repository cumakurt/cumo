// SPDX-License-Identifier: AGPL-3.0-only
//! Scoped HTTP diagnostic metadata; returned identifiers and locations stay inert.
use crate::protocol_checks::ResultRow;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr},
};
fn row(id: &str, title: &str, details: BTreeMap<String, Vec<String>>, evidence: &str) -> ResultRow {
    ResultRow { id: id.into(), title: title.into(), status: "observed".into(), severity: "info".into(), details, evidence: evidence.into(), recommendation: "Review intended metadata disclosure and effective endpoint access separately; advertisements do not establish product identity or a vulnerability".into() }
}
fn missing(id: &str, title: &str) -> ResultRow {
    crate::native_wire::failed(id, title, crate::native_wire::Error::InvalidResponse)
}
fn cookie_address(value: &str) -> Option<(IpAddr, u16)> {
    let fields: Vec<_> = value.split('.').collect();
    if fields.len() != 3
        || fields[2] != "0000"
        || fields[0].len() > 10
        || fields[1].len() > 5
        || !fields[..2]
            .iter()
            .all(|field| !field.is_empty() && field.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let address = fields[0].parse::<u32>().ok()?;
    let port = fields[1].parse::<u16>().ok()?.swap_bytes();
    (port != 0).then_some((IpAddr::V4(Ipv4Addr::from(address.to_le_bytes())), port))
}
pub fn cookies(cookies: &[String]) -> Option<ResultRow> {
    let mut values = BTreeSet::new();
    let mut matching = 0;
    let mut unsupported = 0;
    for cookie in cookies.iter().take(16) {
        let first = cookie.split(';').next()?.trim();
        let Some((name, value)) = first.split_once('=') else {
            continue;
        };
        if !name.starts_with("BIGipServer") {
            continue;
        }
        matching += 1;
        match cookie_address(value) {
            Some((address, port)) => {
                values.insert(format!("Advertised backend: {address}; port={port}"));
            }
            None => unsupported += 1,
        }
    }
    if matching == 0 {
        return None;
    }
    let observed = !values.is_empty();
    let mut result = row(
        "native-http-bigip-cookie",
        "Load-balancer cookie address advertisements",
        BTreeMap::from([
            (
                "Decoded advertisements".into(),
                values.into_iter().collect(),
            ),
            ("Matching cookie count".into(), vec![matching.to_string()]),
            (
                "Unsupported cookie encodings".into(),
                vec![unsupported.to_string()],
            ),
        ]),
        "Decoded only exact legacy IPv4 decimal address/port/0000 persistence encodings from BIGipServer-prefixed Set-Cookie fields. IPv6, route-domain and protected encodings remain unsupported. Cookie names, pool names, values, attributes and other cookies were discarded. Returned endpoints were not resolved, queued or connected. The cookie prefix does not verify a vendor or effective backend reachability",
    );
    if !observed {
        result.status = "not_assessed".into();
    }
    Some(result)
}
pub fn selected(path: &str) -> bool {
    matches!(
        path.split('?').next(),
        Some("/favicon.ico" | "/server-status")
    )
}
pub fn unavailable(path: &str) -> Option<ResultRow> {
    match path.split('?').next()? {
        "/favicon.ico" => Some(missing(
            "native-http-favicon",
            "Favicon content fingerprints",
        )),
        "/server-status" => Some(missing(
            "native-http-apache-status",
            "HTTP server status metadata",
        )),
        _ => None,
    }
}
fn favicon(body: &[u8], content_type: Option<&str>) -> Option<BTreeMap<String, Vec<String>>> {
    if body.len() < 16 || body.len() > 32768 {
        return None;
    }
    let mime = content_type?.split(';').next()?.trim().to_ascii_lowercase();
    let container = if body.starts_with(b"\0\0\x01\0")
        && matches!(
            mime.as_str(),
            "image/x-icon" | "image/vnd.microsoft.icon" | "application/octet-stream"
        ) {
        let count = u16::from_le_bytes(body[4..6].try_into().ok()?) as usize;
        if !(1..=16).contains(&count) || body.len() < 6 + 16 * count {
            return None;
        }
        for directory in body[6..6 + 16 * count].chunks_exact(16) {
            let size = u32::from_le_bytes(directory[8..12].try_into().ok()?) as usize;
            let offset = u32::from_le_bytes(directory[12..16].try_into().ok()?) as usize;
            if size == 0 || offset < 6 + 16 * count || offset.checked_add(size)? > body.len() {
                return None;
            }
        }
        "ICO directory"
    } else if body.starts_with(b"\x89PNG\r\n\x1a\n") && mime == "image/png" {
        "PNG signature"
    } else if (body.starts_with(b"GIF87a") || body.starts_with(b"GIF89a")) && mime == "image/gif" {
        "GIF signature"
    } else {
        return None;
    };
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Some(BTreeMap::from([
        ("Container advertisement".into(), vec![container.into()]),
        (
            "Complete response bytes".into(),
            vec![body.len().to_string()],
        ),
        (
            "MD5 content identifier".into(),
            vec![hex(&crate::digest::md5(body))],
        ),
        (
            "SHA-256 content identifier".into(),
            vec![hex(&crate::digest::sha256(body))],
        ),
    ]))
}
fn apache(body: &[u8]) -> Option<BTreeMap<String, Vec<String>>> {
    if body.len() > 32768 {
        return None;
    }
    let text = std::str::from_utf8(body).ok()?;
    let mut fields = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (index, line) in text.lines().enumerate() {
        if index >= 256 || line.len() > 512 || line.chars().any(char::is_control) {
            return None;
        }
        if line.is_empty() {
            continue;
        }
        let (key, value) = line.split_once(':')?;
        let value = value.trim();
        if !seen.insert(key) {
            return None;
        }
        match key {
            "Total Accesses"
            | "Total kBytes"
            | "Uptime"
            | "ServerUptimeSeconds"
            | "BusyWorkers"
            | "IdleWorkers"
            | "BusyServers"
            | "IdleServers"
            | "ConnsTotal"
            | "ConnsAsyncWriting"
            | "ConnsAsyncKeepAlive"
            | "ConnsAsyncClosing" => {
                let number = value.parse::<u64>().ok()?;
                fields.insert(key.to_owned(), vec![number.to_string()]);
            }
            "ServerVersion" | "ServerMPM" if !value.is_empty() && value.len() <= 256 => {
                fields.insert(key.into(), vec![value.into()]);
            }
            "Scoreboard" => {
                if value.len() > 256 || !value.bytes().all(|b| b"_SRWKDCLGI.".contains(&b)) {
                    return None;
                }
                fields.insert("Scoreboard slots".into(), vec![value.len().to_string()]);
            }
            _ => (),
        }
    }
    if !fields.contains_key("Total Accesses")
        || !fields
            .keys()
            .any(|k| matches!(k.as_str(), "Uptime" | "ServerUptimeSeconds"))
    {
        return None;
    }
    // Consolidate metrics to keep the shared evidence schema bounded to 16 keys.
    let metrics = fields
        .into_iter()
        .map(|(key, values)| format!("{key} = {}", values.join(", ")))
        .collect();
    Some(BTreeMap::from([(
        "Selected status advertisements".into(),
        metrics,
    )]))
}
pub fn assess(
    path: &str,
    status: u16,
    body: &[u8],
    content_type: Option<&str>,
) -> Option<ResultRow> {
    let mut result = unavailable(path)?;
    result
        .details
        .insert("HTTP status".into(), vec![status.to_string()]);
    if status != 200 {
        result.evidence = format!(
            "Selected metadata GET returned HTTP {status}; no resource contents, product identity or absent configuration was inferred. Redirects and returned links were not followed"
        );
        return Some(result);
    }
    let favicon_path = path.split('?').next() == Some("/favicon.ico");
    let details = if favicon_path {
        favicon(body, content_type)
    } else {
        apache(body)
    };
    if let Some(details) = details {
        result.details.extend(details);
        result.status = "observed".into();
        result.evidence=if favicon_path {
            "Complete bounded selected favicon bytes with matching image MIME and a recognized container signature (and bounded ICO directory when present). MD5 and SHA-256 identify content only; the image was not rendered, decoded or matched to a product database. No HTML icon links, redirects or returned endpoints were followed"
        } else {
            "Complete bounded auto-format server-status response with required typed access/uptime metrics. Only allowlisted numeric and selected version/MPM advertisements were retained; client/request/URL data and unknown fields were discarded. Service clocks and versions are unverified, and no administrative action or returned link was executed"
        }.into();
    }
    Some(result)
}
fn normalized(address: IpAddr) -> IpAddr {
    match address {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(address),
        _ => address,
    }
}
fn private(address: IpAddr) -> bool {
    match normalized(address) {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_unique_local() || ip.is_loopback() || ip.is_unicast_link_local(),
    }
}
pub fn hostless(status: u16, fields: &[(String, String)], peer: IpAddr) -> ResultRow {
    let locations: Vec<_> = fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
        .collect();
    let mut result = row(
        "native-http-internal-address",
        "Hostless HTTP redirect address metadata",
        BTreeMap::from([("HTTP status".into(), vec![status.to_string()])]),
        "One HTTP/1.0 GET without Host, cookies or credentials on the selected endpoint. Only a single redirect Location with a supported private/loopback/link-local IP literal different from the connected peer is retained, with IPv4-mapped normalization. Query strings, credentials and raw locations are discarded. No DNS resolution, redirect following, target creation, OS/product or vulnerability inference was performed",
    );
    if locations.len() > 1 {
        result.status = "not_assessed".into();
        result.details.insert(
            "Assessment".into(),
            vec!["Repeated Location is ambiguous".into()],
        );
    } else if matches!(status, 301 | 302 | 303 | 307 | 308) && locations.len() == 1 {
        let location = &locations[0].1;
        if !location.starts_with("http://") && !location.starts_with("https://") {
            return result;
        }
        if let Ok(target) = crate::targets::Target::parse(location)
            && let Ok(address) = target.host.parse::<IpAddr>()
            && private(address)
            && normalized(address) != normalized(peer)
        {
            result.details.insert(
                "Private address advertisement".into(),
                vec![normalized(address).to_string()],
            );
        }
    }
    result
}
pub fn trace(status: u16, body: &[u8], mime: Option<&str>, path: &str, marker: &str) -> ResultRow {
    let mut result = row(
        "native-http-trace",
        "HTTP TRACE reflection assessment",
        BTreeMap::from([("HTTP status".into(), vec![status.to_string()])]),
        "One credential-free TRACE on the pinned selected path with a fresh diagnostic header. Reflection requires HTTP 200, message/http MIME, the exact request line and exactly one matching diagnostic header in a complete bounded response. Marker and reflected body are discarded. No cookies, authorization, browser execution or cross-site exploit was attempted; this does not establish credential exposure",
    );
    let reflected = (|| {
        if status != 200
            || !mime?
                .split(';')
                .next()?
                .trim()
                .eq_ignore_ascii_case("message/http")
            || marker.len() != 32
        {
            return None;
        }
        let text = std::str::from_utf8(body).ok()?;
        let (headers, tail) = text.split_once("\r\n\r\n")?;
        if !tail.is_empty() {
            return None;
        }
        let mut lines = headers.split("\r\n");
        if lines.next()? != format!("TRACE {path} HTTP/1.1") {
            return None;
        }
        let mut matches = 0;
        let mut count = 0;
        for line in lines {
            count += 1;
            if count > 64 || line.len() > 1024 || line.chars().any(char::is_control) {
                return None;
            }
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("X-Cumo-Trace") {
                if value.trim() != marker {
                    return None;
                }
                matches += 1;
            }
        }
        (matches == 1).then_some(())
    })()
    .is_some();
    result.details.insert("Diagnostic reflection".into(),vec![if reflected {"Validated exact diagnostic request/header reflection"} else {"A matching complete diagnostic reflection was not observed; other methods and paths were not assessed"}.into()]);
    if reflected {
        result.status = "risk_indicator".into();
        result.severity = "low".into();
    }
    result
}
#[cfg(test)]
#[path = "native_http_extra_tests.rs"]
mod tests;
