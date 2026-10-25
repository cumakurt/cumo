// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn coap_resource_options_preserve_segments_queries_and_percent_decoding() {
    let request = packet_for(
        [7; 8],
        42,
        Block {
            number: 0,
            more: false,
            size_code: 6,
        },
        "/a//b/?q=one%20two&flag",
    )
    .unwrap();
    assert_eq!(
        &request[12..],
        b"\xb1a\0\x01b\0\x49q=one two\x04flag\x21\x28\x61\x06"
    );
    let root = packet_for(
        [7; 8],
        42,
        Block {
            number: 0,
            more: false,
            size_code: 6,
        },
        "/",
    )
    .unwrap();
    assert_eq!(&root[12..], &[0xd1, 4, 40, 0x61, 6]);
    let long = format!("/{}", "x".repeat(255));
    let wire = packet_for(
        [7; 8],
        42,
        Block {
            number: 0,
            more: false,
            size_code: 6,
        },
        &long,
    )
    .unwrap();
    assert_eq!(&wire[12..14], &[0xbd, 242]);
    for invalid in [
        "coap://192.0.2.99/resource",
        "/bad%00",
        "/bad%ff",
        "/bad%xy",
        "/bad path",
        "/bad#fragment",
    ] {
        assert!(validate_resource(invalid).is_err());
    }
    assert!(validate_resource(&format!("/{}", "x".repeat(256))).is_err());
    let options = crate::advanced::Options {
        extended_checks: true,
        coap_resource: "/inventory?public=1".into(),
        ..Default::default()
    };
    assert!(crate::advanced::validate(&options).is_ok());
    assert!(
        crate::advanced::validate(&crate::advanced::Options {
            extended_checks: false,
            ..options
        })
        .is_err()
    );
}
#[test]
#[cfg(target_os = "linux")]
#[ignore = "requires openssl and loopback DTLS sockets"]
fn coaps_resource_discovery_uses_a_real_pinned_dtls_handshake() {
    use std::{
        io::Write,
        process::{Command, Stdio},
        time::Instant,
    };
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-dtls-fixture"));
    std::fs::create_dir_all(&directory).unwrap();
    let certificate = directory.join("certificate.pem");
    let key = directory.join("key.pem");
    let generated = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .output()
        .unwrap();
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let reserved = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = reserved.local_addr().unwrap();
    drop(reserved);
    let mut server = Command::new("openssl")
        .args([
            "s_server",
            "-dtls1_2",
            "-quiet",
            "-accept",
            &address.to_string(),
            "-cert",
        ])
        .arg(&certificate)
        .arg("-key")
        .arg(&key)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let started = Instant::now();
    let marker = format!(":{:04X}", address.port());
    let mut ready = false;
    while started.elapsed() < Duration::from_secs(2) {
        if std::fs::read_to_string("/proc/net/udp")
            .unwrap()
            .lines()
            .any(|line| {
                line.split_whitespace()
                    .nth(1)
                    .is_some_and(|local| local.ends_with(&marker))
            })
        {
            ready = true;
            break;
        }
        if server.try_wait().unwrap().is_some() {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let mut input = server.stdin.take().unwrap();
    let mut output = server.stdout.take().unwrap();
    let responder = std::thread::spawn(move || -> Result<(), String> {
        let mut request = [0; 33];
        output
            .read_exact(&mut request)
            .map_err(|error| error.to_string())?;
        if request[..2] != [0x48, 1] {
            return Err("Unexpected DTLS application request".into());
        }
        let reply = response(&request, b"</secure>;ct=0", 0, false, 0xaa);
        input.write_all(&reply).map_err(|error| error.to_string())?;
        Ok(())
    });
    let records = if ready {
        resources_on(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: true,
            },
            Duration::from_millis(650),
            &mut || true,
        )
    } else {
        vec![]
    };
    let _ = server.kill();
    let _ = server.wait();
    let response_result = responder.join().unwrap();
    let mut diagnostics = String::new();
    server
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut diagnostics)
        .unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    assert!(ready, "DTLS fixture did not start: {diagnostics}");
    assert!(
        response_result.is_ok(),
        "{response_result:?}; {diagnostics}"
    );
    assert!(
        records
            .iter()
            .any(|record| record.kind == "CoAP resource" && record.name == "/secure"),
        "{}; {diagnostics}",
        serde_json::to_string(&records).unwrap()
    );
}
fn response(request: &[u8], payload: &[u8], number: u8, more: bool, etag: u8) -> Vec<u8> {
    let mut bytes = vec![0x68, 69, request[2], request[3]];
    bytes.extend(&request[4..12]);
    bytes.extend([
        0x41,
        etag,
        0x81,
        40,
        0xb1,
        (number << 4) | if more { 8 | 2 } else { 2 },
    ]);
    if !payload.is_empty() {
        bytes.push(255);
        bytes.extend(payload);
    }
    bytes
}
#[test]
fn coap_replies_require_response_codes_correlation_and_valid_critical_options() {
    let request = query(5683, [7; 8]).unwrap();
    assert!(parse(&request, &request).is_none());
    let reply = response(&request, b"</a>;ct=0", 0, false, 0xaa);
    let observation = classify(5683, &request, &reply).unwrap();
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.kind == "CoAP resource" && r.name == "/a")
    );
    let mut bad = reply.clone();
    bad[4] ^= 1;
    assert!(parse(&request, &bad).is_none());
    let mut bad = reply.clone();
    bad[2] ^= 1;
    assert!(parse(&request, &bad).is_none());
    let mut bad = reply;
    bad.insert(18, 0x20);
    assert!(parse(&request, &bad).is_none());
    let ack = [0x60, 0, request[2], request[3]];
    let observation = classify(5683, &request, &ack).unwrap();
    assert!(needs_continuation(&observation));
    assert!(query(5684, [7; 8]).is_none());
}
#[test]
fn coap_block_collection_acknowledges_separate_responses_and_rejects_etag_changes() {
    for changed in [false, true] {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let body=b"</sensors/temp>;title=\"The temperature value from the long-lived node\";rt=\"temperature\";obs,<coap://192.0.2.99/clock>;ct=0";
        assert!(body.len() > 64 && body.len() <= 128);
        let server = std::thread::spawn(move || {
            for index in 0..2 {
                let mut request = [0; 1024];
                let (size, peer) = socket.recv_from(&mut request).unwrap();
                let request = &request[..size];
                assert_eq!(request[1], 1);
                assert!(request.windows(11).any(|bytes| bytes == b".well-known"));
                assert!(request.windows(4).any(|bytes| bytes == b"core"));
                assert_eq!(*request.last().unwrap(), if index == 0 { 6 } else { 0x12 });
                let payload = if index == 0 { &body[..64] } else { &body[64..] };
                let mut reply = response(
                    request,
                    payload,
                    index,
                    index == 0,
                    if changed && index == 1 { 0xbb } else { 0xaa },
                );
                if index == 0 {
                    socket
                        .send_to(&[0x60, 0, request[2], request[3]], peer)
                        .unwrap();
                    reply[0] = 0x48;
                    reply[2..4].copy_from_slice(&1234_u16.to_be_bytes());
                    socket.send_to(&reply, peer).unwrap();
                    let mut ack = [0; 32];
                    let (size, source) = socket.recv_from(&mut ack).unwrap();
                    assert_eq!(source, peer);
                    assert_eq!(&ack[..size], &[0x60, 0, 4, 210]);
                } else {
                    socket.send_to(&reply, peer).unwrap();
                }
            }
        });
        let records = resources_on(
            Endpoint {
                address,
                host: "fixture.invalid",
                interface: "",
                tls: false,
            },
            Duration::from_millis(500),
            &mut || true,
        );
        server.join().unwrap();
        if changed {
            assert!(!records.iter().any(|r| r.kind == "CoAP resource"));
            assert!(records[0].value.contains("not assessed"));
        } else {
            assert!(records.iter().any(|r| r.name == "/sensors/temp"));
            assert!(records.iter().any(|r| r.name == "coap://192.0.2.99/clock"));
            assert!(
                records
                    .last()
                    .unwrap()
                    .value
                    .contains("ETag consistency checked")
            );
        }
        let report = crate::advanced::Report {
            udp: vec![UdpObservation {
                port: 5683,
                status: "responded".into(),
                protocol: "CoAP".into(),
                evidence: "fixture".into(),
                records,
            }],
            ..Default::default()
        };
        assert!(crate::advanced::validate_report(&report).is_ok());
    }
}
#[test]
fn incomplete_initial_blocks_never_become_complete_resource_lists() {
    let request = query(5683, [7; 8]).unwrap();
    let payload = [b'x'; 64];
    let reply = response(&request, &payload, 0, true, 1);
    let observation = classify(5683, &request, &reply).unwrap();
    assert!(needs_continuation(&observation));
    assert!(
        observation
            .records
            .iter()
            .all(|r| r.kind != "CoAP resource")
    );
    for end in 0..reply.len() {
        if let Some(observation) = classify(5683, &request, &reply[..end]) {
            assert!(
                observation
                    .records
                    .iter()
                    .all(|r| r.kind != "CoAP resource")
            );
        }
    }
    let records = resources_on(
        Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert!(records[0].value.contains("cancelled"));
}
