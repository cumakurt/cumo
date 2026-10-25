// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const BASE: &[u8] = b"EYE1\x04mta\x0622003\x08Fixture\x03DM\x06Arena\x041.6\x020\x021\x0332\x01";
fn string(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![(bytes.len() + 1) as u8];
    out.extend(bytes);
    out
}
fn fixture() -> Vec<u8> {
    let mut body = BASE[..BASE.len() - 1].to_vec();
    body.extend(string(b"PRIVATE_key"));
    body.extend(string(b"PRIVATE_value\x00\xff"));
    body.push(1);
    body.push(63);
    for field in [
        b"PRIVATE_PLAYER".as_slice(),
        b"PRIVATE_TEAM",
        b"PRIVATE_SKIN",
        b"99",
        b"12",
        b"20",
    ] {
        body.extend(string(field));
    }
    body
}
#[test]
fn inclusive_length_prefixes_and_typed_base_fields_prevent_shifted_or_ambiguous_identity() {
    let records = decode(&fixture()).unwrap();
    let value = |name: &str| {
        records
            .iter()
            .find(|r| r.name == name)
            .unwrap()
            .value
            .as_str()
    };
    assert_eq!(value("game"), "mta");
    assert_eq!(value("game_port_advertisement"), "22003");
    assert_eq!(value("discarded_setting_count"), "1");
    assert_eq!(value("parsed_roster_record_count"), "1");
    assert!(!serde_json::to_string(&records).unwrap().contains("PRIVATE"));
    for length in 0..BASE.len() {
        assert!(decode(&BASE[..length]).is_err());
    }
    let mut wrong = BASE.to_vec();
    wrong[4] = 3;
    assert!(decode(&wrong).is_err());
    let mut zero = BASE.to_vec();
    zero[4] = 0;
    assert!(decode(&zero).is_err());
    let mut duplicate = BASE[..BASE.len() - 1].to_vec();
    for _ in 0..2 {
        duplicate.extend(string(b"key"));
        duplicate.extend(string(b"PRIVATE"));
    }
    duplicate.push(1);
    assert!(decode(&duplicate).is_err());
    for (old, new) in [
        (b"22003".as_slice(), b"00000".as_slice()),
        (b"\x020\x021\x0332", b"\x02x\x021\x0332"),
        (b"\x020\x021\x0332", b"\x020\x025\x0301"),
    ] {
        let at = BASE
            .windows(old.len())
            .position(|part| part == old)
            .unwrap();
        let mut body = BASE[..at].to_vec();
        body.extend(new);
        body.extend(&BASE[at + old.len()..]);
        assert!(decode(&body).is_err());
    }
    let mut unsupported = vec![0; 8193];
    unsupported[..4].copy_from_slice(b"EYE1");
    assert!(matches!(decode(&unsupported), Err(Error::ByteLimit)));
}
#[test]
fn unsupported_roster_preserves_complete_server_metadata_without_inventing_an_empty_current_roster()
{
    for tail in [vec![64], vec![1, 8, b'P', b'R'], vec![0; 1025]] {
        let mut body = BASE.to_vec();
        body.extend(tail);
        let records = decode(&body).unwrap();
        assert!(
            records
                .iter()
                .any(|r| r.name == "server_name" && r.value == "Fixture")
        );
        assert!(
            records
                .iter()
                .any(|r| r.name == "roster_assessment" && r.value.starts_with("Not assessed:"))
        );
        assert!(
            !records
                .iter()
                .any(|r| r.name == "parsed_roster_record_count")
        );
    }
    let records = decode(BASE).unwrap();
    assert!(
        records
            .iter()
            .any(|r| r.name == "roster_coverage" && r.value.contains("1 players advertised"))
    );
}
#[test]
fn one_directed_query_uses_the_selected_peer_and_never_contacts_the_advertised_game_port() {
    for ipv6 in [false, true] {
        let socket =
            std::net::UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let endpoint = Endpoint {
            address: socket.local_addr().unwrap(),
            host: "selected.invalid",
            interface: "",
            tls: false,
        };
        let worker = std::thread::spawn(move || {
            let mut buffer = [0; 64];
            let (size, peer) = socket.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..size], b"s");
            let wrong =
                std::net::UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).unwrap();
            wrong.send_to(b"EYE1wrong", peer).unwrap();
            socket.send_to(&fixture(), peer).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_millis(60)))
                .unwrap();
            assert!(socket.recv_from(&mut buffer).is_err());
        });
        let row = probe_on(endpoint, Duration::from_secs(1), &mut || true);
        worker.join().unwrap();
        assert_eq!(row.status, "responded");
        assert_eq!(row.protocol, "ASE");
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
        assert!(row.records.len() < 64);
    }
    let options = crate::advanced::Options {
        extended_checks: true,
        ..Default::default()
    };
    let row = crate::native_udp::probe_on(
        Endpoint {
            address: "127.0.0.1:22126".parse().unwrap(),
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        &options,
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(row.status, "unknown");
}
#[test]
fn non_unicast_tls_and_cancelled_queries_stop_before_any_plaintext_request() {
    for address in [
        "239.1.2.3:22126",
        "255.255.255.255:22126",
        "0.0.0.0:22126",
        "[ff02::1]:22126",
    ] {
        let observation = probe_on(
            Endpoint {
                address: address.parse().unwrap(),
                host: "unused",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || panic!("unicast guard must precede transport"),
        );
        assert_eq!(observation.status, "unknown");
    }
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    for tls in [false, true] {
        let row = probe_on(
            Endpoint {
                address: socket.local_addr().unwrap(),
                host: "selected.invalid",
                interface: "",
                tls,
            },
            Duration::from_secs(1),
            &mut || false,
        );
        assert_eq!(row.status, "unknown");
    }
    assert!(socket.recv_from(&mut [0; 8]).is_err());
}
