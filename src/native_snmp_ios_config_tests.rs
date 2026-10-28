// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{net::UdpSocket, time::Duration};

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.push(body.len() as u8);
    out.extend(body);
    out
}
fn integer_bytes(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
    let mut value = bytes[start..].to_vec();
    if value[0] & 128 != 0 {
        value.insert(0, 0);
    }
    tlv(2, &value)
}
fn snmp_response(community: &str, id: u32, with_int: Option<u64>) -> Vec<u8> {
    let mut binding = tlv(6, &[43, 6, 1, 4, 1, 9, 9, 96, 1, 1, 1, 1, 10, 0xce, 0x0f]);
    if let Some(value) = with_int {
        binding.extend(integer_bytes(value as u32));
    } else {
        binding.extend([5, 0]);
    }
    let mut pdu = integer_bytes(id);
    pdu.extend(integer_bytes(0));
    pdu.extend(integer_bytes(0));
    pdu.extend(tlv(48, &tlv(48, &binding)));
    let mut message = integer_bytes(1);
    message.extend(tlv(4, community.as_bytes()));
    message.extend(tlv(162, &pdu));
    tlv(48, &message)
}
fn decode_id(packet: &[u8]) -> u32 {
    let mut at = 0;
    at += 2; // seq
    at += 3; // version
    let clen = packet[at + 1] as usize;
    at += 2 + clen;
    at += 2; // pdu
    let ilen = packet[at + 1] as usize;
    let mut id = 0u32;
    for b in &packet[at + 2..at + 2 + ilen] {
        id = (id << 8) | u32::from(*b);
    }
    id
}

#[test]
fn summarize_config_keeps_hash_and_redacts_body() {
    let body = b"!\nversion 12.3\nenable secret 5 $1$fixture$hash\n";
    let details = summarize_config(body);
    assert_eq!(details["config_bytes"], vec![body.len().to_string()]);
    assert_eq!(details["config_body"], vec![REDACTED]);
    assert_eq!(details["config_sha256"][0].len(), 64);
    let encoded = serde_json::to_string(&details).unwrap();
    assert!(!encoded.contains("enable secret"));
    assert!(!encoded.contains("$1$fixture$hash"));
}

#[test]
fn set_indication_with_injected_body_redacts_config() {
    let community = "private";
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut buffer = [0; 2048];
        for _ in 0..16 {
            let Ok((size, source)) = socket.recv_from(&mut buffer) else {
                break;
            };
            let id = decode_id(&buffer[..size]);
            let is_get = buffer[..size].windows(1).any(|_| true) && buffer[0] == 48;
            let _ = is_get;
            // Always acknowledge; include successful copy state on GET-shaped replies.
            let reply = if buffer[..size].contains(&160) {
                snmp_response(community, id, Some(3))
            } else {
                snmp_response(community, id, None)
            };
            socket.send_to(&reply, source).unwrap();
        }
    });
    let config = b"hostname Router\nusername admin privilege 15 password cisco\n";
    let rows = run_with_config_body(
        address,
        community,
        Duration::from_millis(800),
        &mut || true,
        Some(config),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].details["config_body"], vec![REDACTED]);
    assert_eq!(
        rows[0].details["config_bytes"],
        vec![config.len().to_string()]
    );
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("password cisco"));
    assert!(!encoded.contains("hostname Router"));
    assert!(!encoded.contains(community));
}

#[test]
fn partial_tftp_timeout_is_not_a_config_body() {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener
        .set_read_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut packet = vec![0, 3, 0, 1];
    packet.extend(std::iter::repeat_n(b'A', 512));
    sender
        .send_to(&packet, listener.local_addr().unwrap())
        .unwrap();
    let body = super::receive_tftp_body(
        &listener,
        Instant::now() + Duration::from_millis(150),
        &mut || true,
    );
    assert!(body.is_none());
}

#[test]
fn short_final_tftp_block_is_a_complete_body() {
    let listener = UdpSocket::bind("127.0.0.1:0").unwrap();
    listener
        .set_read_timeout(Some(Duration::from_millis(40)))
        .unwrap();
    let sender = UdpSocket::bind("127.0.0.1:0").unwrap();
    let mut packet = vec![0, 3, 0, 1];
    packet.extend(b"hostname fixture");
    sender
        .send_to(&packet, listener.local_addr().unwrap())
        .unwrap();
    let body = super::receive_tftp_body(
        &listener,
        Instant::now() + Duration::from_millis(200),
        &mut || true,
    )
    .unwrap();
    assert_eq!(body, b"hostname fixture");
}

#[test]
fn rejected_set_stays_not_assessed() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    // No replies.
    let rows = run(address, "public", Duration::from_millis(200), &mut || true);
    assert_eq!(rows[0].status, "not_assessed");
}
