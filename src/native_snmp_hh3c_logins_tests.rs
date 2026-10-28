// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::UdpSocket,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.push(body.len() as u8);
    out.extend(body);
    out
}
fn integer(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
    let mut value = bytes[start..].to_vec();
    if value[0] & 128 != 0 {
        value.insert(0, 0);
    }
    tlv(2, &value)
}
fn encode_oid(values: &[u32]) -> Vec<u8> {
    let mut body = vec![43];
    for value in &values[2..] {
        let mut v = *value;
        let mut bytes = vec![(v & 127) as u8];
        while v > 127 {
            v >>= 7;
            bytes.push((v & 127) as u8 | 128);
        }
        bytes.reverse();
        body.extend(bytes);
    }
    tlv(6, &body)
}
fn snmp_response(community: &str, id: u32, oid: &[u32], value: &[u8], value_tag: u8) -> Vec<u8> {
    let mut binding = encode_oid(oid);
    binding.extend(tlv(value_tag, value));
    let mut pdu = integer(id);
    pdu.extend(integer(0));
    pdu.extend(integer(0));
    pdu.extend(tlv(48, &tlv(48, &binding)));
    let mut message = integer(1);
    message.extend(tlv(4, community.as_bytes()));
    message.extend(tlv(162, &pdu));
    tlv(48, &message)
}
fn decode_request_id(packet: &[u8]) -> u32 {
    // SEQ version community PDU(reqId ...)
    let mut at = 0;
    assert_eq!(packet[at], 48);
    at += 2; // assume short length
    assert_eq!(packet[at], 2); // version
    at += 3;
    assert_eq!(packet[at], 4); // community
    let clen = packet[at + 1] as usize;
    at += 2 + clen;
    assert!(matches!(packet[at], 160 | 161)); // Get/GetNext
    at += 2;
    assert_eq!(packet[at], 2);
    let ilen = packet[at + 1] as usize;
    let mut id = 0u32;
    for b in &packet[at + 2..at + 2 + ilen] {
        id = (id << 8) | u32::from(*b);
    }
    id
}
fn decode_request_oid(packet: &[u8]) -> Oid {
    let community_end = {
        let mut at = 0;
        assert_eq!(packet[at], 48);
        at += 2;
        at += 3; // version
        let clen = packet[at + 1] as usize;
        at + 2 + clen
    };
    let mut at = community_end;
    at += 2; // PDU tag+len
    // skip reqId, errorStatus, errorIndex
    for _ in 0..3 {
        assert_eq!(packet[at], 2);
        let ilen = packet[at + 1] as usize;
        at += 2 + ilen;
    }
    assert_eq!(packet[at], 48); // varbind list
    at += 2;
    assert_eq!(packet[at], 48); // varbind
    at += 2;
    assert_eq!(packet[at], 6);
    let olen = packet[at + 1] as usize;
    oid(&packet[at + 2..at + 2 + olen]).unwrap()
}

fn fixture_server(community: &'static str) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let name1: Vec<u32> = HH3C_USER_NAME.iter().copied().chain([1]).collect();
        let pass1: Vec<u32> = HH3C_USER_PASSWORD.iter().copied().chain([1]).collect();
        let level1: Vec<u32> = HH3C_USER_LEVEL.iter().copied().chain([1]).collect();
        let end: Vec<u32> = HH3C_USER_NAME.iter().copied().chain([2]).collect();
        let steps = Arc::new(AtomicUsize::new(0));
        for _ in 0..8 {
            let mut buffer = [0; 2048];
            let Ok((size, source)) = socket.recv_from(&mut buffer) else {
                break;
            };
            let id = decode_request_id(&buffer[..size]);
            let requested = decode_request_oid(&buffer[..size]);
            let step = steps.fetch_add(1, Ordering::SeqCst);
            let reply = if requested == HH3C_USER_NAME
                || requested.starts_with(HH3C_USER_NAME) && step == 0
            {
                snmp_response(community, id, &name1, b"admin", 4)
            } else if requested == pass1 {
                snmp_response(community, id, &pass1, b"admin-password-clear", 4)
            } else if requested == level1 {
                snmp_response(community, id, &level1, &[3], 2)
            } else if requested == name1 {
                // end of view after first user
                snmp_response(community, id, &end, &[], 128)
            } else {
                snmp_response(community, id, &requested, &[], 128)
            };
            let _ = step;
            socket.send_to(&reply, source).unwrap();
        }
    });
    (address, handle)
}

#[test]
fn redact_login_never_keeps_password() {
    let line = redact_login("admin", Some(3));
    assert!(line.contains("username=admin"));
    assert!(line.contains(REDACTED));
    assert!(!line.contains("secret"));
    assert!(line.contains("level=3"));
}

#[test]
fn walk_redacts_password_from_fixture() {
    let community = "private";
    let (address, server) = fixture_server(community);
    let rows = run(address, community, Duration::from_millis(800), &mut || true);
    let _ = server.join();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "risk_indicator");
    let ads = &rows[0].details["Login advertisements"];
    assert!(!ads.is_empty());
    assert!(ads[0].contains("username=admin"));
    assert!(ads[0].contains(REDACTED));
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("admin-password-clear"));
    assert!(!encoded.contains(community));
}

#[test]
fn empty_walk_is_not_assessed() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut buffer = [0; 2048];
        while let Ok((size, source)) = socket.recv_from(&mut buffer) {
            let id = decode_request_id(&buffer[..size]);
            let end = [1, 3, 6, 1, 4, 1, 25506, 2, 12, 1, 1, 1, 9, 0];
            let reply = snmp_response("public", id, &end, &[], 128);
            socket.send_to(&reply, source).unwrap();
        }
    });
    let rows = run(address, "public", Duration::from_millis(400), &mut || true);
    assert_eq!(rows[0].status, "not_assessed");
}
