// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn hostname_scope_is_explicit_unique_bounded_and_excludes_header_path_or_ip_injection() {
    assert!(validate(&[]).is_ok());
    assert!(validate(&["app.example.test".into(), "other.example.test".into()]).is_ok());
    for name in [
        "",
        "https://app.example.test",
        "app.example.test:443",
        "user@app.example.test",
        "a/other",
        "a\r\nInjected: yes",
        "127.0.0.1",
        "[::1]",
        "app.example.test.",
        " app.example.test",
    ] {
        assert!(validate(&[name.into()]).is_err(), "{name}");
    }
    assert!(validate(&["APP.example.test".into(), "app.example.test".into()]).is_err());
    assert!(validate(&vec!["app.example.test".into(); 9]).is_err());
    let options = crate::advanced::Options {
        extended_checks: false,
        ..Default::default()
    };
    assert!(options.http_virtual_hosts.is_empty());
    let mut options = crate::advanced::Options {
        http_virtual_hosts: vec!["app.example.test".into()],
        ..options
    };
    assert!(crate::advanced::validate(&options).is_err());
    options.extended_checks = true;
    assert!(crate::advanced::validate(&options).is_ok());
    options.tcp = false;
    assert!(crate::advanced::validate(&options).is_err());
}
#[test]
fn private_wire_peer_receives_fixed_root_get_with_only_explicit_hostnames_and_no_followup() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for (name, body) in [
            ("selected.example.test", "PRIVATE_BASE"),
            ("first.example.test", "PRIVATE_BASE"),
            ("second.example.test", "PRIVATE_DIFFERENT"),
        ] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = Vec::new();
            while !header.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                header.push(byte[0]);
                assert!(header.len() < 4096);
            }
            let text = String::from_utf8(header).unwrap();
            assert!(text.starts_with("GET / HTTP/1.1\r\n"));
            assert!(text.contains(&format!("\r\nHost: {name}:{}\r\n", address.port())));
            assert!(!text.contains("Authorization:"));
            assert!(!text.contains("Cookie:"));
            write!(socket,"HTTP/1.1 200 Fixture\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nLocation: http://not-selected.example/private\r\nSet-Cookie: PRIVATE_COOKIE=SECRET\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let rows = run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        &["first.example.test".into(), "SECOND.example.test".into()],
        "",
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    let values = &rows[0].details["Explicit hostname comparisons"];
    assert!(values[0].contains("same selected"));
    assert!(values[1].contains("different complete body bytes"));
    let persisted = serde_json::to_string(&rows).unwrap();
    assert!(!persisted.contains("PRIVATE"));
    assert!(!persisted.contains("not-selected.example"));
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn failed_baseline_and_cancelled_profiles_do_not_claim_distinct_virtual_hosts() {
    let rows = run(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        &["first.example.test".into()],
        "",
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(
        !rows[0]
            .details
            .contains_key("Explicit hostname comparisons")
    );
    let response = SelectedResource {
        status: 200,
        mime: Some("text/plain".into()),
        location: None,
        body: b"same".to_vec(),
    };
    let other = SelectedResource {
        status: 403,
        mime: None,
        location: None,
        body: vec![],
    };
    assert!(comparison(&response, &other).contains("status"));
}

#[test]
fn explicit_exclusions_stop_before_any_transport_or_liveness_callback() {
    for exclusions in ["127.0.0.0/8", "selected.example.test", "FIRST.example.test"] {
        let rows = run(
            Endpoint {
                address: "127.0.0.1:9".parse().unwrap(),
                host: "selected.example.test",
                interface: "",
                tls: false,
            },
            &["first.example.test".into()],
            exclusions,
            Duration::from_secs(1),
            &mut || panic!("excluded scope must not touch transport"),
        );
        assert_eq!(rows[0].status, "not_assessed");
        assert!(rows[0].details["Scope assessment"][0].contains("excluded"));
    }
}
