// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn response(opcode: u16, fields: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for field in fields {
        body.extend((field.len() as u16).to_be_bytes());
        body.extend(*field);
    }
    let mut bytes = vec![0, 1];
    bytes.extend(opcode.to_be_bytes());
    bytes.extend((body.len() as u16).to_be_bytes());
    bytes.extend(body);
    bytes
}
#[test]
fn directed_query_accepts_willing_and_unwilling_without_allocating_any_session() {
    for opcode in [5, 6] {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 2048];
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..size], &[0, 1, 0, 2, 0, 1, 0]);
            let mut fields = vec![
                b"display-fixture".as_slice(),
                b"PRIVATE-status cookie=PRIVATE user=PRIVATE".as_slice(),
            ];
            if opcode == 5 {
                fields.insert(0, b"");
            }
            socket
                .send_to(&response(8, &[b"PRIVATE-session-cookie"]), peer)
                .unwrap();
            socket.send_to(&response(opcode, &fields), peer).unwrap();
            let (size, second_peer) = socket.recv_from(&mut bytes).unwrap();
            assert_ne!(second_peer, peer);
            let expected = [0, 1, 0, 2, 0, 23, 1, 0, 20]
                .into_iter()
                .chain(b"XDM-AUTHENTICATION-1".iter().copied())
                .collect::<Vec<_>>();
            assert_eq!(&bytes[..size], expected);
            if opcode == 5 {
                fields[0] = b"XDM-AUTHENTICATION-1";
            }
            socket
                .send_to(&response(opcode, &fields), second_peer)
                .unwrap();
            socket
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            assert!(socket.recv_from(&mut bytes).is_err());
        });
        let observation = probe_on(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(observation.status, "responded");
        assert!(
            observation
                .records
                .iter()
                .any(|r| r.name == "hostname_advertisement" && r.value == "display-fixture")
        );
        assert!(
            !serde_json::to_string(&observation)
                .unwrap()
                .contains("PRIVATE")
        );
        assert!(
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            })
            .is_ok()
        );
    }
}
#[test]
fn complete_expected_arrays_reject_short_wrong_length_and_unoffered_authentication() {
    let valid = response(5, &[b"", b"host", b"status"]);
    for length in 0..valid.len() {
        assert!(parse(&valid[..length]).is_err());
    }
    for offset in [0, 2, 4, 6, 8] {
        let mut bytes = valid.clone();
        bytes[offset] ^= 1;
        assert!(parse(&bytes).is_err());
    }
    assert!(parse(&response(5, &[b"XDM-AUTHENTICATION-1", b"host", b"status"])).is_err());
    let advertised = parse_for(
        &response(5, &[b"XDM-AUTHENTICATION-1", b"host", b"status"]),
        Some(AUTHENTICATION),
    )
    .unwrap();
    assert!(
        advertised
            .iter()
            .any(|record| record.name == "selected_authentication_name"
                && record.value == "XDM-AUTHENTICATION-1")
    );
    assert!(
        parse_for(
            &response(5, &[b"UNADVERTISED", b"host", b"status"]),
            Some(AUTHENTICATION)
        )
        .is_err()
    );
    assert!(parse(&response(6, &[b"host", b"status", b"extra"])).is_err());
    let records = parse(&response(6, &[&[255, 0], b"status"])).unwrap();
    assert!(records.iter().any(|r| r.name == "hostname_assessment"));
    assert!(!records.iter().any(|r| r.name == "hostname_advertisement"));
}
#[test]
fn non_unicast_tls_and_cancelled_profiles_never_open_a_discovery_transport() {
    for address in [
        "239.1.2.3:177",
        "255.255.255.255:177",
        "[ff02::1]:177",
        "[::]:177",
    ] {
        assert_eq!(
            probe_on(
                Endpoint {
                    address: address.parse().unwrap(),
                    host: "unused",
                    interface: "",
                    tls: false
                },
                Duration::from_secs(1),
                &mut || panic!("must reject before socket setup")
            )
            .status,
            "unknown"
        );
    }
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert_eq!(
        probe_on(endpoint, Duration::from_secs(1), &mut || false).status,
        "unknown"
    );
    assert_eq!(
        probe_on(
            Endpoint {
                tls: true,
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || true
        )
        .status,
        "unknown"
    );
    assert!(socket.recv_from(&mut [0; 32]).is_err());
}
