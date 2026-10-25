// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn response(challenge: &str) -> Vec<u8> {
    let mut bytes = vec![255; 4];
    bytes.extend(format!("statusResponse\n\\challenge\\{challenge}\\sv_hostname\\^1Fixture\\mapname\\fixture-map\\protocol\\68\\sv_maxclients\\16\\g_needpass\\1\\g_password\\discard-password\\rconPassword\\discard-rcon\n10 20 \"discard-player\"\n-1 -1 \"other-player\"\n").as_bytes());
    bytes
}
#[test]
fn quake_status_requires_echoed_challenge_and_only_retains_allowlisted_advertisements() {
    let bytes = response("0123456789abcdef");
    let records = parse(&bytes, "0123456789abcdef").unwrap();
    assert!(
        records
            .iter()
            .any(|record| record.name == "protocol" && record.value == "68")
    );
    assert!(
        records
            .iter()
            .any(|record| record.name == "received_player_rows" && record.value.starts_with("2;"))
    );
    let encoded = serde_json::to_string(&records).unwrap();
    for secret in [
        "discard-password",
        "discard-rcon",
        "discard-player",
        "other-player",
    ] {
        assert!(!encoded.contains(secret));
    }
    assert!(parse(&bytes, "different-challenge").is_err());
    for end in 0..bytes.len() {
        if !bytes[..end].ends_with(b"\n") {
            assert!(parse(&bytes[..end], "0123456789abcdef").is_err());
        }
    }
    let mut nul = bytes.clone();
    nul.push(0);
    assert!(parse(&nul, "0123456789abcdef").is_ok());
    nul.push(0);
    assert!(parse(&nul, "0123456789abcdef").is_err());
}
#[test]
fn malformed_pairs_duplicate_keys_numeric_limits_and_incomplete_player_rows_are_rejected() {
    for body in [
        "\\challenge\\c\\protocol\\68\\protocol\\69\n",
        "\\challenge\\c\\protocol\\-1\n",
        "\\challenge\\c\\sv_maxclients\\257\n",
        "\\challenge\\c\\g_needpass\\2\n",
        "\\challenge\\c\\orphan\n",
        "\\challenge\\c\n10 20 no-quotes\n",
        "\\challenge\\c\n10 20 \"partial\"",
        "\\challenge\\c\n10 nope \"name\"\n",
    ] {
        let mut bytes = b"\xff\xff\xff\xffstatusResponse\n".to_vec();
        bytes.extend(body.as_bytes());
        assert!(parse(&bytes, "c").is_err(), "accepted {body}");
    }
    assert_eq!(display(&[0xe9]).unwrap(), "é");
    assert!(display(&[0x80]).is_err());
    assert!(parse(&vec![0; 8193], "c").is_err());
}
#[test]
fn quake_udp_probe_is_pinned_correlated_and_sends_only_one_status_request() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 256];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        let request = bytes[..size]
            .strip_prefix(b"\xff\xff\xff\xffgetstatus ")
            .unwrap()
            .strip_suffix(b"\n")
            .unwrap();
        let challenge = std::str::from_utf8(request).unwrap();
        assert_eq!(challenge.len(), 32);
        assert!(challenge.bytes().all(|byte| byte.is_ascii_hexdigit()));
        socket.send_to(&response("wrong-challenge"), peer).unwrap();
        socket.send_to(&response(challenge), peer).unwrap();
        socket.set_nonblocking(true).unwrap();
        assert!(socket.recv_from(&mut bytes).is_err());
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(500),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation],
            ..Default::default()
        })
        .is_ok()
    );
}
#[test]
fn cancelled_quake_inventory_sends_no_packet() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let observation = probe_on(
        Endpoint {
            address: socket.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(20),
        &mut || false,
    );
    assert_eq!(observation.status, "unknown");
    assert!(socket.recv_from(&mut [0; 64]).is_err());
}
