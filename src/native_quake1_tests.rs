// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn server_reply(players: u8) -> Vec<u8> {
    let mut value = b"\x83192.0.2.1:26000\0Example server\0dm1\0".to_vec();
    value.extend([players, 16, 3]);
    packet(&value)
}
fn player_reply(index: u8) -> Vec<u8> {
    let mut value = vec![0x84, index];
    value.extend_from_slice(b"PRIVATE_NAME\0");
    value.extend_from_slice(&[0x36, 0, 0, 0]);
    value.extend((-2i32).to_le_bytes());
    value.extend(120i32.to_le_bytes());
    value.extend_from_slice(b"PRIVATE_ADDRESS\0");
    packet(&value)
}
#[test]
fn quake_control_queries_share_one_peer_and_discard_player_identities() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 1024];
        let (length, peer) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..length], b"\x80\0\0\x0c\x02QUAKE\0\x03");
        socket.send_to(&server_reply(2), peer).unwrap();
        for index in 0..2 {
            let (length, source) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(source, peer);
            assert_eq!(&bytes[..length], &[0x80, 0, 0, 6, 3, index]);
            socket.send_to(&player_reply(index), peer).unwrap();
        }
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
    assert_eq!(observation.protocol, "Quake1");
    assert_eq!(
        observation
            .records
            .iter()
            .filter(|record| record.name == "player_statistics_advertisement")
            .count(),
        2
    );
    assert!(
        !serde_json::to_string(&observation)
            .unwrap()
            .contains("PRIVATE")
    );
}
#[test]
fn quake_control_rejects_wrong_length_opcode_ordinal_and_missing_fields() {
    let good = server_reply(1);
    for length in 0..good.len() {
        assert!(server(&good[..length]).is_err());
    }
    assert!(server(&server_reply(17)).is_err());
    let mut extra = good.clone();
    extra.push(0);
    assert!(server(&extra).is_err());
    let player_bytes = player_reply(0);
    assert!(player(&player_bytes, 1).is_err());
    assert!(player(&player_bytes, 0).unwrap().contains("frags=-2"));
    for length in 0..player_bytes.len() {
        assert!(player(&player_bytes[..length], 0).is_err());
    }
    let mut bad = player_bytes;
    bad[4] = 0x83;
    assert!(player(&bad, 0).is_err());
    assert!(display(&[0x80]).is_err());
    assert_eq!(display(&[0xe9]).unwrap(), "é");
}
#[test]
fn quake_control_preserves_server_info_after_a_wrong_player_ordinal_and_honors_cancellation() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 128];
        let (_, peer) = socket.recv_from(&mut bytes).unwrap();
        socket.send_to(&server_reply(1), peer).unwrap();
        let (_, peer) = socket.recv_from(&mut bytes).unwrap();
        socket.send_to(&player_reply(3), peer).unwrap();
    });
    let endpoint = Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    };
    let observation = probe_on(endpoint, Duration::from_secs(1), &mut || true);
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "player_assessment")
    );
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "player_coverage"
                && record.value.starts_with("0 validated"))
    );
    let cancelled = probe_on(endpoint, Duration::from_secs(1), &mut || false);
    assert_eq!(cancelled.status, "unknown");
    assert_eq!(cancelled.records[0].value, "Diagnostic cancelled");
}
