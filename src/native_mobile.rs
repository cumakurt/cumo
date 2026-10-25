// SPDX-License-Identifier: AGPL-3.0-only
//! One same-resource mobile-agent HEAD comparison; never follows redirect advertisements.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
pub const AGENT: &str = "Mozilla/5.0 (Linux; Android 13; Mobile) AppleWebKit/537.36 Chrome/120.0 Mobile Safari/537.36 Cumo/0.1";
pub struct Snapshot {
    status: u16,
    location: Option<String>,
    relation: &'static str,
}
pub fn snapshot(
    status: u16,
    fields: &[(String, String)],
    ambiguous: &BTreeSet<String>,
    host: &str,
    port: u16,
    scheme: &str,
) -> Option<Snapshot> {
    if !(200..=599).contains(&status) || ambiguous.contains("location") {
        return None;
    }
    let values = fields
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("location"))
        .collect::<Vec<_>>();
    if values.len() > 1 {
        return None;
    }
    let location = values.first().map(|(_, v)| v.trim().to_owned());
    if matches!(status, 301 | 302 | 303 | 307 | 308) && location.is_none() {
        return None;
    }
    let relation = if let Some(location) = location.as_deref() {
        if location.is_empty()
            || location.len() > 2048
            || location.chars().any(char::is_control)
            || location.contains('\\')
        {
            return None;
        }
        if location.starts_with('/') && !location.starts_with("//") {
            "Root-relative redirect advertisement"
        } else if location.starts_with("http://") || location.starts_with("https://") {
            let target = crate::targets::Target::parse(location).ok()?;
            if target.host.eq_ignore_ascii_case(host)
                && target.scheme.as_deref() == Some(scheme)
                && target
                    .port
                    .unwrap_or(if scheme == "https" { 443 } else { 80 })
                    == port
            {
                "Same-origin redirect advertisement"
            } else {
                "Different-origin redirect advertisement; destination discarded"
            }
        } else {
            return None;
        }
    } else {
        "No redirect-location advertisement"
    };
    Some(Snapshot {
        status,
        location,
        relation,
    })
}
pub fn unavailable() -> ResultRow {
    ResultRow{id:"native-http-mobile-context".into(),title:"Selected mobile-agent redirect context".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported paired mobile-agent HEAD metadata; mobile-version availability and request enforcement remain unassessed".into(),..Default::default()}
}
pub fn compare(baseline: Option<&Snapshot>, variant: Option<Snapshot>) -> ResultRow {
    let mut row = unavailable();
    if let (Some(baseline), Some(variant)) = (baseline, variant) {
        row.status = "observed".into();
        row.details = BTreeMap::from([
            (
                "Selected status relation".into(),
                vec![format!(
                    "Inventory agent {}; fixed mobile agent {}; changed {}",
                    baseline.status,
                    variant.status,
                    baseline.status != variant.status
                )],
            ),
            (
                "Location relation".into(),
                vec![format!(
                    "Baseline: {}; mobile: {}; literal advertisement changed {}",
                    baseline.relation,
                    variant.relation,
                    baseline.location != variant.location
                )],
            ),
        ]);
        row.evidence="A current complete initial HEAD explicitly advertising Vary: User-Agent gates one fixed mobile-agent HEAD of the exact same selected URI and pinned peer. Baseline and variant retain the same Origin context, with no credential/cookie. Only status and redirect-advertisement relations are persisted; raw Location values, hosts, paths and query values are discarded. A difference may reflect intermediaries or transient state and never proves a mobile site, rendering compatibility, causal user-agent policy, bypass or a vulnerability. No redirect, returned endpoint, page body, script, browser session, target expansion or third-party query is requested".into();
    }
    row
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cross_origin_mobile_relation_discards_destination_and_does_not_claim_a_mobile_site() {
        let base = snapshot(200, &[], &BTreeSet::new(), "selected.invalid", 443, "https").unwrap();
        let mobile = snapshot(
            302,
            &[(
                "location".into(),
                "https://mobile.invalid/private?token=SECRET".into(),
            )],
            &BTreeSet::new(),
            "selected.invalid",
            443,
            "https",
        )
        .unwrap();
        let row = compare(Some(&base), Some(mobile));
        assert_eq!(row.status, "observed");
        assert!(row.details["Location relation"][0].contains("Different-origin"));
        let json = serde_json::to_string(&row).unwrap();
        for secret in ["mobile.invalid", "/private", "SECRET"] {
            assert!(!json.contains(secret));
        }
        assert!(crate::protocol_checks::validate(&[row]));
    }
    #[test]
    fn missing_ambiguous_and_unsupported_redirects_are_unassessed() {
        for value in [
            "javascript:alert(1)",
            "//foreign.invalid/private",
            "/bad\\path",
            "",
        ] {
            assert!(
                snapshot(
                    302,
                    &[("location".into(), value.into())],
                    &BTreeSet::new(),
                    "selected.invalid",
                    443,
                    "https"
                )
                .is_none()
            );
        }
        assert!(snapshot(302, &[], &BTreeSet::new(), "selected.invalid", 443, "https").is_none());
        assert_eq!(compare(None, None).status, "not_assessed");
    }
}

#[cfg(test)]
mod transport_tests {
    use super::*;
    #[test]
    fn current_vary_gates_one_same_uri_mobile_head_and_external_location_is_not_followed() {
        use std::{
            io::{Read, Write},
            time::Duration,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for index in 0..4 {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = Vec::new();
                while !input.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    assert_eq!(socket.read(&mut byte).unwrap(), 1);
                    input.push(byte[0]);
                    assert!(input.len() < 4096);
                }
                let input = String::from_utf8(input).unwrap();
                assert!(input.starts_with(if index == 1 {
                    "OPTIONS /selected?secret=PRIVATE HTTP/1.1"
                } else {
                    "HEAD /selected?secret=PRIVATE HTTP/1.1"
                }));
                assert!(!input.contains("Authorization:") && !input.contains("Cookie:"));
                if index == 3 {
                    assert!(input.contains(AGENT));
                    assert!(input.contains("Origin: https://cumo.invalid\r\n"));
                }
                let (status, headers) = if index == 0 {
                    (200, "Vary: User-Agent\r\n")
                } else if index == 3 {
                    (
                        302,
                        "Location: https://mobile.invalid/private?token=SECRET\r\n",
                    )
                } else {
                    (200, "")
                };
                socket.write_all(format!("HTTP/1.1 {status} Fixture\r\n{headers}Content-Length: 1000\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_http::run(
            address,
            "http://selected.invalid/selected?secret=PRIVATE",
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        server.join().unwrap();
        let row = rows
            .iter()
            .find(|r| r.id == "native-http-mobile-context")
            .unwrap();
        assert_eq!(row.status, "observed");
        let encoded = serde_json::to_string(row).unwrap();
        for secret in ["mobile.invalid", "PRIVATE", "SECRET", "/private"] {
            assert!(!encoded.contains(secret));
        }
        assert!(crate::protocol_checks::validate(&rows));
    }
}
