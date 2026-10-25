// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn headers(status: u16, fields: &[(Option<u16>, &str, &str)]) -> Vec<u8> {
    let mut bytes = vec![4];
    bytes.extend(status.to_be_bytes());
    string(&mut bytes, "Fixture status").unwrap();
    bytes.extend((fields.len() as u16).to_be_bytes());
    for (code, name, value) in fields {
        if let Some(code) = code {
            bytes.extend(code.to_be_bytes());
        } else {
            string(&mut bytes, name).unwrap();
        }
        string(&mut bytes, value).unwrap();
    }
    bytes
}
fn packet(body: &[u8]) -> Vec<u8> {
    let mut bytes = b"AB".to_vec();
    bytes.extend((body.len() as u16).to_be_bytes());
    bytes.extend(body);
    bytes
}
#[test]
fn ajp_headers_require_complete_counts_and_strict_strings_and_compressed_names() {
    let bytes = headers(
        200,
        &[
            (Some(0xa001), "", "text/plain"),
            (Some(0xa007), "", "private-cookie"),
            (None, "Server", "Fixture"),
        ],
    );
    let result = header_frame(&bytes).unwrap();
    assert_eq!(result.status, 200);
    assert_eq!(
        result.fields[0],
        ("content-type".into(), "text/plain".into())
    );
    for end in 0..bytes.len() {
        assert!(header_frame(&bytes[..end]).is_err());
    }
    assert!(header_frame(&headers(200, &[(Some(0xa00c), "", "unknown")])).is_err());
    assert!(header_frame(&headers(200, &[(None, "Bad Header", "value")])).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(header_frame(&trailing).is_err());
    let mut bad = bytes;
    *bad.last_mut().unwrap() = 1;
    assert!(header_frame(&bad).is_err());
    assert!(header_frame(&headers(100, &[])).is_err());
    let mut cursor = Cursor {
        bytes: &[255, 255],
        at: 0,
    };
    assert!(cursor.string().unwrap().is_none());
    cursor.done().unwrap();
}
#[test]
fn ajp_method_advertisements_never_prove_write_access_and_denials_remain_unassessed() {
    let result = methods(
        header_frame(&headers(
            200,
            &[
                (None, "Allow", "GET, HEAD"),
                (None, "allow", "PUT, DELETE, TRACE"),
            ],
        ))
        .unwrap(),
    );
    assert_eq!(result.status, "observed");
    assert_eq!(result.severity, "info");
    assert!(result.details["Advertised methods"].contains(&"PUT".into()));
    assert!(crate::protocol_checks::validate(&[result]));
    for (status, value) in [
        (403, "GET"),
        (200, ""),
        (200, "GET,"),
        (200, "GET, BAD METHOD"),
    ] {
        let result = methods(header_frame(&headers(status, &[(None, "Allow", value)])).unwrap());
        assert_eq!(result.status, "not_assessed");
        assert!(!result.details.contains_key("Advertised methods"));
    }
    assert_eq!(
        methods(header_frame(&headers(200, &[])).unwrap()).status,
        "not_assessed"
    );
}
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "fixture.invalid",
        interface: "",
        tls: false,
    }
}
#[test]
fn pinned_ajp_sends_only_root_head_options_without_attributes_and_redacts_known_secrets() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in [3, 1] {
            let (mut socket, peer) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut head = [0; 4];
            socket.read_exact(&mut head).unwrap();
            assert_eq!(&head[..2], &[0x12, 0x34]);
            let mut bytes = vec![0; usize::from(u16::from_be_bytes([head[2], head[3]]))];
            socket.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes[..2], [2, method]);
            let mut cursor = Cursor {
                bytes: &bytes,
                at: 2,
            };
            assert_eq!(cursor.string().unwrap().as_deref(), Some("HTTP/1.1"));
            assert_eq!(cursor.string().unwrap().as_deref(), Some("/"));
            assert_eq!(cursor.string().unwrap().unwrap(), peer.ip().to_string());
            assert_eq!(cursor.string().unwrap().as_deref(), Some(""));
            assert_eq!(cursor.string().unwrap().as_deref(), Some("fixture.invalid"));
            assert_eq!(cursor.number().unwrap(), address.port());
            assert_eq!(cursor.bytes[cursor.at], 0);
            cursor.at += 1;
            assert_eq!(cursor.number().unwrap(), 3);
            for code in [0xa00b, 0xa00e, 0xa008] {
                assert_eq!(cursor.number().unwrap(), code);
                let value = cursor.string().unwrap().unwrap();
                if code == 0xa008 {
                    assert_eq!(value, "0");
                }
            }
            assert_eq!(cursor.bytes[cursor.at..], [255]);
            socket
                .write_all(&packet(&headers(
                    200,
                    &[
                        (None, "Allow", "GET, HEAD, PUT"),
                        (None, "Server", "Fixture"),
                        (Some(0xa007), "", "private-cookie"),
                        (Some(0xa006), "", "http://external.invalid/?private-token"),
                    ],
                )))
                .unwrap();
            let mut body = vec![3];
            body.extend(11u16.to_be_bytes());
            body.extend(b"body-secret");
            body.push(0);
            socket.write_all(&packet(&body)).unwrap();
            socket.write_all(&packet(&[5, 1])).unwrap();
            assert_eq!(socket.read(&mut [0; 8]).unwrap(), 0);
        }
    });
    let rows = crate::native_inventory::run(
        endpoint(address),
        "AJP13",
        Duration::from_millis(500),
        || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("AJP/1.3")
    );
    assert_eq!(rows[0].id, "native-ajp-headers");
    assert_eq!(rows[1].id, "native-ajp-methods");
    assert!(rows.iter().all(|row| row.status == "observed"));
    let encoded = serde_json::to_string(&rows).unwrap();
    for secret in ["private-cookie", "private-token", "body-secret"] {
        assert!(!encoded.contains(secret));
    }
    assert!(encoded.contains("[redacted]"));
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn partial_and_out_of_order_ajp_responses_never_become_positive_headers_or_methods() {
    for reply in [
        packet(&headers(200, &[(None, "Allow", "PUT")])),
        packet(&[5, 1]),
        packet(&[3, 0, 0, 0]),
        packet(&[6, 0, 1]),
        packet(&[5, 2]),
        vec![65, 66, 255, 255],
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for _ in 0..2 {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut head = [0; 4];
                socket.read_exact(&mut head).unwrap();
                let mut bytes = vec![0; usize::from(u16::from_be_bytes([head[2], head[3]]))];
                socket.read_exact(&mut bytes).unwrap();
                let _ = socket.write_all(&reply);
            }
        });
        let rows = run(endpoint(address), Duration::from_millis(500), &mut || true);
        server.join().unwrap();
        assert!(rows.iter().all(|row| row.status == "not_assessed"));
        assert!(crate::protocol_checks::validate(&rows));
    }
}
#[test]
fn ajp_cancellation_and_unsupported_target_syntax_do_not_send_requests() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let rows = run(endpoint(address), Duration::from_millis(10), &mut || false);
    assert!(rows.iter().all(|row| row.status == "not_assessed"));
    assert!(listener.accept().is_err());
    assert!(
        request(
            Endpoint {
                host: "http://fixture.invalid/private",
                ..endpoint(address)
            },
            "127.0.0.1:12345".parse().unwrap(),
            1
        )
        .is_err()
    );
    assert!(request(endpoint(address), "127.0.0.1:12345".parse().unwrap(), 4).is_err());
}

#[test]
fn challenged_ajp_head_adds_schemes_without_an_extra_request_or_secret_retention() {
    let rows = crate::native_transport_fixture::run("AJP", |mut socket| {
        let head = crate::native_transport_fixture::bytes(&mut socket, 4);
        let body = crate::native_transport_fixture::bytes(
            &mut socket,
            usize::from(u16::from_be_bytes([head[2], head[3]])),
        );
        assert_eq!(body[..2], [2, 3]);
        socket
            .write_all(&packet(&headers(
                401,
                &[(Some(0xa00b), "", "Basic realm=\"PRIVATE_REALM\"")],
            )))
            .unwrap();
        socket.write_all(&packet(&[5, 0])).unwrap();
        crate::native_transport_fixture::finish(socket);
        // OPTIONS occurs on the existing separate connection; this single-accept
        // fixture closes its listener, so that ordinary second row is unassessed.
    });
    let row = rows.iter().find(|r| r.id == "native-ajp-auth").unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Origin challenge schemes"], ["Basic"]);
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("PRIVATE_REALM")
    );
    assert!(!rows.iter().any(|r| r.id == "native-ajp-request"));
}
#[test]
fn supported_root_media_gates_one_bounded_get_without_attributes_or_followup_content_requests() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in [3, 1, 2] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let head = crate::native_transport_fixture::bytes(&mut socket, 4);
            let body = crate::native_transport_fixture::bytes(
                &mut socket,
                usize::from(u16::from_be_bytes([head[2], head[3]])),
            );
            assert_eq!(&body[..2], &[2, method]);
            assert_eq!(body.last(), Some(&255));
            let fields = if method == 1 {
                vec![(None, "Allow", "HEAD, OPTIONS, GET")]
            } else {
                vec![(Some(0xa001), "", "application/json")]
            };
            socket.write_all(&packet(&headers(200, &fields))).unwrap();
            if method == 2 {
                let content = br#"{"private":"SECRET"}"#;
                let mut body = vec![3];
                body.extend((content.len() as u16).to_be_bytes());
                body.extend(content);
                body.push(0);
                socket.write_all(&packet(&body)).unwrap();
            }
            socket.write_all(&packet(&[5, 0])).unwrap();
            crate::native_transport_fixture::finish(socket);
        }
    });
    let rows =
        crate::native_inventory::run(endpoint(address), "AJP", Duration::from_secs(1), || true);
    server.join().unwrap();
    let row = rows.iter().find(|r| r.id == "native-ajp-request").unwrap();
    assert_eq!(row.status, "observed");
    assert!(row.details["Representation measurement"][0].contains("JSON object"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("SECRET"));
    assert!(crate::protocol_checks::validate(&rows));
}
