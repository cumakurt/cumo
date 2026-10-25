// SPDX-License-Identifier: AGPL-3.0-only
//! IP-HTTPS-compatible HTTP-layer advertisements; never send IPv6 or tunnel traffic.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
const LENGTH: &str = "18446744073709551615";
pub fn selected(path: &str) -> bool {
    matches!(path.split('?').next(), Some("/IPHTTPS" | "/IPTLS"))
}
fn outcome(bytes: &[u8]) -> Result<(u16, bool), Error> {
    let head = crate::native_http::strict_stream_head(bytes).ok_or(Error::InvalidResponse)?;
    let accepted = head.status == 200
        && head
            .headers
            .get("server")
            .is_some_and(|value| value == "Microsoft-HTTPAPI/2.0")
        && ![
            "server",
            "content-length",
            "content-type",
            "content-encoding",
            "transfer-encoding",
            "connection",
        ]
        .iter()
        .any(|name| head.ambiguous.contains(*name))
        && !head.headers.contains_key("transfer-encoding")
        && !head.headers.contains_key("location")
        && !head.headers.contains_key("www-authenticate")
        && !head.headers.contains_key("proxy-authenticate")
        && head
            .headers
            .get("content-length")
            .is_none_or(|value| value == LENGTH)
        && head.headers.get("content-type").is_none_or(|value| {
            value
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/octet-stream")
        })
        && head
            .headers
            .get("content-encoding")
            .is_none_or(|value| value.eq_ignore_ascii_case("identity"))
        && head.headers.get("connection").is_none_or(|value| {
            !value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        });
    Ok((head.status, accepted))
}
fn label(path: &str) -> String {
    format!(
        "POST {}{}",
        path.split('?').next().unwrap_or(path),
        if path.contains('?') {
            " (query omitted)"
        } else {
            ""
        }
    )
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow { id: "native-iphttps-discover".into(), title: "IP-HTTPS-compatible HTTP-layer advertisements".into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "Pinned TLS-only POST reads at most 16 KiB of complete HTTP/1.1 headers and closes before an entity body. Stream length is literal; no entity buffer or payload is made. An explicit selected IPHTTPS/IPTLS URI keeps its exact path/query; a bare host uses fixed /IPHTTPS with /IPTLS fallback only on 404/410. A compatible-layer observation needs 200, the exact unambiguous HTTPAPI marker, persistent unencoded stream framing and no redirect/authentication headers; generic 200 or finite/empty responses are insufficient. Cookies, header contents and query values are discarded. Compatible HTTP-layer framing cannot prove actual IP-HTTPS, DirectAccess, domain membership, installed OS, effective authorization, certificate trust, tunnel availability or vulnerability. No IPv6 packet, neighbor/router discovery, CONNECT/proxy, credential, redirect, returned target, certificate-name/reverse-DNS expansion or plaintext fallback occurs. A diagnostic may briefly consume a server connection slot".into(),
        recommendation: "Review intended remote-access exposure and independently verify protocol configuration, certificate trust and authenticated tunnel policy".into() }
}
pub fn run(
    endpoint: Endpoint<'_>,
    selected_path: Option<&str>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::valid_host(endpoint.host).map_err(|_| Error::InvalidResponse)?;
    if let Some(path) = selected_path
        && (!selected(path)
            || path.len() > 2048
            || path.contains(['#', '\\'])
            || !path.bytes().all(|byte| byte.is_ascii_graphic()))
    {
        return Err(Error::InvalidResponse);
    }
    let deadline = crate::native_wire::deadline(timeout);
    let mut path = selected_path.unwrap_or("/IPHTTPS");
    let mut details = BTreeMap::new();
    let mut attempts = Vec::new();
    let mut observed = false;
    for _ in 0..2 {
        let result = (|| {
            let until = deadline.min(
                Instant::now() + timeout.clamp(Duration::from_millis(100), Duration::from_secs(1)),
            );
            let mut session = Session::connect(endpoint, until, &mut *active)?;
            session.send(format!("POST {path} HTTP/1.1\r\nHost: {}:{}\r\nUser-Agent: Cumo/0.1\r\nContent-Type: application/octet-stream\r\nContent-Length: {LENGTH}\r\n\r\n", crate::targets::authority(&host), endpoint.address.port()).as_bytes())?;
            outcome(&crate::native_http::read_stream_head(&mut session)?)
        })();
        let request = label(path);
        match result {
            Ok((status, accepted)) => {
                attempts.push(format!(
                    "{request}: HTTP {status}; {}",
                    if accepted {
                        "compatible HTTP-layer profile only"
                    } else {
                        "not assessed: unsupported layer response"
                    }
                ));
                if accepted {
                    observed = true;
                    break;
                }
                if selected_path.is_none() && path == "/IPHTTPS" && matches!(status, 404 | 410) {
                    path = "/IPTLS";
                    continue;
                }
                break;
            }
            Err(error) => {
                attempts.push(format!("{request}: not assessed: {}; no retry or fallback after transport/framing failure", error.reason()));
                break;
            }
        }
    }
    details.insert("HTTP-layer request outcomes".into(), attempts);
    details.insert("Protocol/tunnel assessment".into(), vec!["Not assessed: HTTP-layer framing is compatible only; IP-HTTPS/DirectAccess identity, actual IPv6 transport and authenticated access remain unverified".into()]);
    Ok(row(details, observed))
}
#[cfg(test)]
#[path = "native_iphttps_tests.rs"]
mod tests;
