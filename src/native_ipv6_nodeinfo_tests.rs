// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::time::Duration;

fn reply(qtype: u16, names: &[&str]) -> Vec<u8> {
    let mut bytes = vec![140, 0, 0, 0];
    bytes.extend(qtype.to_be_bytes());
    bytes.extend([0, 0]); // flags
    bytes.extend([1, 2, 3, 4, 5, 6, 7, 8]); // nonce
    for (i, name) in names.iter().enumerate() {
        if i > 0 {
            bytes.push(0);
        }
        bytes.extend(name.as_bytes());
    }
    if !names.is_empty() {
        bytes.push(0);
    }
    bytes
}

#[test]
fn fixture_ni_reply_parses_names_and_rejects_junk() {
    let info = parse_ni_reply(&reply(2, &["host1", "host2"])).unwrap();
    assert_eq!(info.qtype, 2);
    assert_eq!(info.names, ["host1", "host2"]);
    assert!(parse_ni_reply(&[139, 0, 0, 0]).is_err());
    assert!(parse_ni_reply(&reply(99, &[])).is_err());
    let mut bad = reply(2, &["ok"]);
    bad[16] = 0xff;
    assert!(parse_ni_reply(&bad).is_err());
    let row = observed(info);
    assert_eq!(row.status, "observed");
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn ipv4_and_ipv6_live_paths_are_honest() {
    let v4 = Endpoint {
        address: "127.0.0.1:0".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    assert!(
        probe_on(v4, Duration::from_millis(10), &mut || true)[0]
            .evidence
            .contains("IPv6")
    );
    let v6 = Endpoint {
        address: "[::1]:0".parse().unwrap(),
        host: "::1",
        interface: "",
        tls: false,
    };
    assert!(
        probe_on(v6, Duration::from_millis(10), &mut || true)[0]
            .evidence
            .contains("privileges")
    );
}

#[test]
fn cancel_returns_no_rows() {
    let endpoint = Endpoint {
        address: "[::1]:0".parse().unwrap(),
        host: "::1",
        interface: "",
        tls: false,
    };
    assert!(probe_on(endpoint, Duration::from_millis(10), &mut || false).is_empty());
}
