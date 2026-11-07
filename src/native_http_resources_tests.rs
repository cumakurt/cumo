// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn archive() -> Vec<u8> {
    let name = b"PRIVATE_ARCHIVE.txt";
    let mut bytes = vec![0; 30];
    bytes[..4].copy_from_slice(b"PK\x03\x04");
    bytes[4..6].copy_from_slice(&20u16.to_le_bytes());
    bytes[26..28].copy_from_slice(&(name.len() as u16).to_le_bytes());
    bytes.extend(name);
    let start = bytes.len();
    let mut central = vec![0; 46];
    central[..4].copy_from_slice(b"PK\x01\x02");
    central[4..6].copy_from_slice(&20u16.to_le_bytes());
    central[6..8].copy_from_slice(&20u16.to_le_bytes());
    central[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
    central.extend(name);
    let size = central.len();
    bytes.extend(central);
    let mut end = vec![0; 22];
    end[..4].copy_from_slice(b"PK\x05\x06");
    end[8..10].copy_from_slice(&1u16.to_le_bytes());
    end[10..12].copy_from_slice(&1u16.to_le_bytes());
    end[12..16].copy_from_slice(&(size as u32).to_le_bytes());
    end[16..20].copy_from_slice(&(start as u32).to_le_bytes());
    bytes.extend(end);
    bytes
}
#[test]
fn selected_paths_have_bounded_scope_and_no_guessing_queries_or_traversal() {
    assert!(validate_paths(&[]).is_ok());
    assert!(
        validate_paths(&[
            "/~reader".into(),
            "/settings.ini.bak".into(),
            "/archive.zip".into()
        ])
        .is_ok()
    );
    for path in [
        "http://other.example/x",
        "//other.example/x",
        "/x?q=1",
        "/x#frag",
        "/../x",
        "/%2e%2e/x",
        "/x\\y",
        "/x%0aY",
        "",
    ] {
        assert!(validate_paths(&[path.into()]).is_err(), "{path}");
    }
    assert!(validate_paths(&vec!["/x".into(); 9]).is_err());
    assert!(validate_paths(&["/same".into(), "/same".into()]).is_err());
    assert!(userdir("/~reader"));
    assert!(userdir("/~reader/"));
    assert!(!userdir("/~reader/other"));
    assert!(!userdir("/~"));
}
#[test]
fn configuration_shapes_never_retain_names_values_passwords_or_tokens() {
    let summary = config(b"[app]\npassword=PRIVATE_PASSWORD\ntoken=PRIVATE_TOKEN\n").unwrap();
    assert!(summary.contains("2 credential-related"));
    assert!(!summary.contains("PRIVATE"));
    assert!(!summary.contains("app"));
    let summary = config(br#"{"password":"PRIVATE_PASSWORD","name":"PRIVATE_NAME"}"#).unwrap();
    assert!(summary.contains("JSON"));
    assert!(!summary.contains("PRIVATE"));
    assert!(config(br#"{"password":1,"password":2}"#).is_none());
    assert!(config(b"not a configuration").is_none());
    assert!(config(&"#comment\n".repeat(300).into_bytes()).is_none());
    assert!(config(&vec![b'x'; 16385]).is_none());
}
#[test]
fn zip_directory_metadata_is_complete_bounded_and_discards_names_without_decompression() {
    let good = archive();
    let summary = zip(&good).unwrap();
    assert!(summary.contains("1 entries"));
    assert!(!summary.contains("PRIVATE"));
    for end in 0..good.len() {
        assert!(zip(&good[..end]).is_none(), "cut {end}");
    }
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(zip(&trailing).is_none());
    let mut wrong = good.clone();
    let end = wrong.len() - 22;
    wrong[end + 4] = 1;
    assert!(zip(&wrong).is_none());
    let mut wrong = good.clone();
    wrong[26] = 0;
    assert!(zip(&wrong).is_none());
    assert!(zip(b"PK\x03\x04 fake archive").is_none());
}
#[test]
fn explicit_resource_requests_are_pinned_and_get_only_selected_metadata_or_policy_comparisons() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for (method, path, status, mime, body) in [
            ("HEAD", "/~reader", 403, "text/html", vec![]),
            ("GET", "/~reader", 403, "text/html", vec![]),
            ("HEAD", "/settings.ini.bak", 200, "text/plain", vec![]),
            (
                "GET",
                "/settings.ini.bak",
                200,
                "text/plain",
                b"[app]\npassword=PRIVATE_PASSWORD\ntoken=PRIVATE_TOKEN\n".to_vec(),
            ),
            ("HEAD", "/archive.zip", 200, "application/zip", vec![]),
            ("GET", "/archive.zip", 200, "application/zip", archive()),
        ] {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 8192);
            }
            let text = String::from_utf8(head).unwrap();
            assert!(text.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
            assert!(!text.contains("Authorization:"));
            write!(peer,"HTTP/1.1 {status} Fixture\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            peer.write_all(&body).unwrap();
        }
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &[
            "/~reader".into(),
            "/settings.ini.bak".into(),
            "/archive.zip".into(),
        ],
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[1].status, "observed");
    assert_eq!(rows[2].status, "risk_indicator");
    assert_eq!(rows[3].status, "risk_indicator");
    assert_eq!(rows[4].id, "native-http-selected-method-policy");
    assert_eq!(rows[4].status, "observed");
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn scope_is_disabled_by_default_and_cancelled_paths_produce_no_network_request() {
    let mut options = crate::advanced::Options {
        extended_checks: false,
        ..Default::default()
    };
    assert!(options.http_metadata_paths.is_empty());
    options.http_metadata_paths = vec!["/settings.ini.bak".into()];
    assert!(crate::advanced::validate(&options).is_err());
    options.extended_checks = true;
    assert!(crate::advanced::validate(&options).is_ok());
    options.tcp = false;
    assert!(crate::advanced::validate(&options).is_err());
    let rows = run(
        Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        &options.http_metadata_paths,
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn method_response_difference_retains_only_status_counts_without_calling_it_authorization_bypass() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "GET"] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 4096);
            }
            let request = String::from_utf8(head).unwrap();
            assert!(request.starts_with(&format!("{method} /operator-selected HTTP/1.1\r\n")));
            assert!(!request.contains("Authorization:"));
            assert!(!request.contains("Cookie:"));
            let body = if method == "HEAD" {
                ""
            } else {
                "PRIVATE_CONTENT"
            };
            write!(socket,"HTTP/1.1 {} Fixture\r\nContent-Length: {}\r\nSet-Cookie: PRIVATE_COOKIE=SECRET\r\nWWW-Authenticate: Basic realm=PRIVATE_REALM\r\nConnection: close\r\n\r\n{body}",if method=="HEAD"{401}else{200},body.len()).unwrap();
        }
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &["/operator-selected".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    let method = rows
        .iter()
        .find(|r| r.id == "native-http-selected-method-policy")
        .unwrap();
    assert_eq!(method.status, "observed");
    assert_eq!(method.severity, "info");
    assert!(
        method.details["Same-path response comparisons"][0]
            .contains("method-dependent response candidate")
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn explicit_passwd_shape_counts_discard_every_sensitive_field_and_reject_incomplete_or_ambiguous_records()
 {
    let body=b"root:x:0:0:PRIVATE_PERSON:/PRIVATE_HOME:/bin/sh\nreader:x:1000:1000:PRIVATE_READER:/PRIVATE_READER_HOME:/bin/sh\n";
    let summary = passwd(body).unwrap();
    assert!(summary.contains("2 complete"));
    assert!(!summary.contains("PRIVATE"));
    assert!(!summary.contains("root"));
    assert!(passwd_path("/etc/passwd"));
    assert!(!passwd_path("/etc/shadow"));
    for bad in [
        b"root:x:0:0:one:/root:/bin/sh\n".as_slice(),
        b"root:x:0:0:one:/root:/bin/sh\nroot:x:0:0:two:/root:/bin/sh\n".as_slice(),
        b"root:x:0:0:one:/root:/bin/sh\nreader:x:abc:1:two:/home:/bin/sh\n".as_slice(),
        b"root:unknown:0:0:one:/root:/bin/sh\nreader:x:1:1:two:/home:/bin/sh\n".as_slice(),
    ] {
        assert!(passwd(bad).is_none());
    }
}
