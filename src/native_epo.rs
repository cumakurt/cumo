// SPDX-License-Identifier: AGPL-3.0-only
//! Selected legacy agent XML advertisements without persistent agent identifiers.
use crate::{native_xml, protocol_checks::ResultRow};
use std::collections::BTreeMap;
pub const AGENT: &str = "Mozilla/4.0 (compatible; MSIE 8.0; Cumo Inventory)";
pub fn advertised(server: &str) -> bool {
    server
        .split_ascii_whitespace()
        .collect::<Vec<_>>()
        .windows(2)
        .any(|words| {
            words[0].eq_ignore_ascii_case("ePolicy")
                && words[1].eq_ignore_ascii_case("Orchestrator")
        })
        || server.eq_ignore_ascii_case("ePO Agent")
}
pub fn unavailable() -> ResultRow {
    ResultRow{id:"native-epo-agent-info".into(),title:"Selected endpoint-management agent advertisements".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported selected agent XML metadata; installed identity, configuration, current protection and patch state remain unassessed".into(),..Default::default()}
}
pub fn assess(status: u16, mime: Option<&str>, bytes: &[u8]) -> ResultRow {
    let mut row = unavailable();
    let parsed = (|| {
        if status != 200
            || !mime.is_some_and(|m| {
                matches!(
                    m.split(';')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .to_ascii_lowercase()
                        .as_str(),
                    "text/xml" | "application/xml"
                )
            })
        {
            return None;
        }
        let root = native_xml::parse(bytes)?;
        if root.name != "naLog" || !root.uri.is_empty() {
            return None;
        }
        let version = root.child("", "version")?.scalar()?;
        let components = version.split('.').collect::<Vec<_>>();
        if version.len() > 48
            || !(2..=5).contains(&components.len())
            || components.iter().any(|part| {
                part.is_empty() || part.len() > 8 || !part.bytes().all(|b| b.is_ascii_digit())
            })
        {
            return None;
        }
        Some(version.to_string())
    })();
    if let Some(version) = parsed {
        row.status = "observed".into();
        row.details = BTreeMap::from([("Agent release advertisement".into(), vec![version])]);
        row.evidence="One applicable selected-root metadata GET uses a fixed legacy-compatible user-agent, without credentials or redirects. Complete bounded namespace-correct naLog XML and a unique numeric version field are required. Agent GUIDs, computer/management-server names, logs, tokens, URLs and unrelated fields are discarded. The response is an unverified agent advertisement, not proof of installed software, effective endpoint protection, configuration, patched state, trust or a vulnerability. No management action, policy update, command, returned endpoint or stored credential is used".into();
    }
    row
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_selected_agent_release_discards_guids_names_and_secrets() {
        let row=assess(200,Some("text/xml"),b"<?xml version='1.0'?><naLog><version>4.5.0.1852</version><AgentGUID>PRIVATE_GUID</AgentGUID><ComputerName>PRIVATE_HOST</ComputerName><token>SECRET</token></naLog>");
        assert_eq!(row.status, "observed");
        assert_eq!(row.details["Agent release advertisement"], ["4.5.0.1852"]);
        let encoded = serde_json::to_string(&row).unwrap();
        for secret in ["PRIVATE_GUID", "PRIVATE_HOST", "SECRET"] {
            assert!(!encoded.contains(secret));
        }
        assert!(crate::protocol_checks::validate(&[row]));
    }
    #[test]
    fn foreign_duplicate_truncated_and_non_numeric_agent_fields_do_not_identify_release() {
        for body in [
            "<naLog><version>1.2</version><version>3.4</version></naLog>",
            "<naLog xmlns='foreign'><version>1.2</version></naLog>",
            "<naLog><version>1.2</version>",
            "<!DOCTYPE naLog SYSTEM 'http://invalid'><naLog><version>1.2</version></naLog>",
            "<naLog><version>PRIVATE</version></naLog>",
        ] {
            assert_eq!(
                assess(200, Some("text/xml"), body.as_bytes()).status,
                "not_assessed"
            );
        }
        assert_eq!(
            assess(
                401,
                Some("text/xml"),
                b"<naLog><version>1.2</version></naLog>"
            )
            .status,
            "not_assessed"
        );
    }
    #[test]
    fn applicable_http_uses_one_fixed_metadata_get_without_credentials_or_returned_target_requests()
    {
        use std::{
            io::{BufRead, BufReader, Write},
            time::Duration,
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for method in ["HEAD", "OPTIONS", "GET"] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                assert_eq!(first.trim_end(), format!("{method} / HTTP/1.1"));
                let mut legacy = false;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    assert!(!line.to_ascii_lowercase().starts_with("authorization:"));
                    legacy |= line.trim_end() == format!("User-Agent: {AGENT}");
                    if line == "\r\n" {
                        break;
                    }
                }
                assert_eq!(legacy, method == "GET");
                let body = if method == "GET" {
                    "<naLog><version>4.5.0.1852</version><AgentGUID>PRIVATE_GUID</AgentGUID></naLog>"
                } else {
                    ""
                };
                socket.write_all(format!("HTTP/1.1 200 OK\r\nServer: ePolicy Orchestrator Agent\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).unwrap();
            }
        });
        let rows = crate::native_http::run(
            address,
            "http://selected.invalid/",
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        server.join().unwrap();
        assert_eq!(
            rows.iter()
                .find(|r| r.id == "native-epo-agent-info")
                .unwrap()
                .status,
            "observed"
        );
        assert!(crate::protocol_checks::validate(&rows));
    }
}
