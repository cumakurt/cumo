// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::mpsc,
    thread::JoinHandle,
    time::Duration,
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: true,
    }
}

fn server_hello_record(session_id: &[u8]) -> Vec<u8> {
    assert!(session_id.len() <= 32);
    let mut body = Vec::new();
    body.extend(TLS12_VERSION.to_be_bytes());
    body.extend([0u8; 32]); // server random
    body.push(session_id.len() as u8);
    body.extend(session_id);
    body.extend(0x002Fu16.to_be_bytes()); // TLS_RSA_WITH_AES_128_CBC_SHA
    body.push(0); // null compression
    let mut message = vec![HANDSHAKE_SERVER_HELLO];
    message.extend((body.len() as u32).to_be_bytes()[1..].to_vec());
    message.extend(body);
    let mut record = vec![RECORD_HANDSHAKE];
    record.extend(TLS12_VERSION.to_be_bytes());
    record.extend((message.len() as u16).to_be_bytes());
    record.extend(message);
    record
}

fn assert_resume_client_hello(stream: &mut impl Read, ticket: &[u8]) -> [u8; 16] {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[0], RECORD_HANDSHAKE);
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    let mut message = vec![0u8; length];
    stream.read_exact(&mut message).unwrap();
    assert_eq!(message[0], HANDSHAKE_CLIENT_HELLO);
    let body_len = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    let body = &message[4..4 + body_len];
    assert_eq!(body[34], 16);
    let mut sid = [0u8; 16];
    sid.copy_from_slice(&body[35..51]);
    // version(2)+random(32)+sid_len(1)+sid(16)+cipher_len(2)+ciphers+comp_len(1)+comp(1)+ext_len(2)
    let extensions_at = 2 + 32 + 1 + 16 + 2 + CIPHER_SUITES.len() * 2 + 1 + 1 + 2;
    let extensions = &body[extensions_at..];
    let mut at = 0;
    let mut found = false;
    while at + 4 <= extensions.len() {
        let kind = u16::from_be_bytes([extensions[at], extensions[at + 1]]);
        let len = u16::from_be_bytes([extensions[at + 2], extensions[at + 3]]) as usize;
        at += 4;
        assert!(at + len <= extensions.len());
        let value = &extensions[at..at + len];
        at += len;
        if kind == EXTENSION_SESSION_TICKET {
            assert_eq!(value, ticket);
            found = true;
        }
    }
    assert!(found, "SessionTicket extension missing");
    sid
}

fn fixture_echo(session_id_mode: &str, ticket: Vec<u8>) -> (SocketAddr, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let mode = session_id_mode.to_owned();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let probe = assert_resume_client_hello(&mut stream, &ticket);
        let echoed = match mode.as_str() {
            "risk" => {
                let mut sid = [0u8; 32];
                sid[..16].copy_from_slice(&probe);
                sid[16..].copy_from_slice(b"LEAKED_MEM_BYTES");
                sid.to_vec()
            }
            "observed" => probe.to_vec(),
            _ => vec![0u8; 8],
        };
        stream.write_all(&server_hello_record(&echoed)).unwrap();
    });
    (address, server)
}

#[test]
fn classify_session_id_risk_and_observed_paths() {
    let probe = [1u8, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
    let mut risk = [0u8; 32];
    risk[..16].copy_from_slice(&probe);
    risk[16..].fill(0xab);
    assert_eq!(classify_session_id(&probe, &risk), TicketbleedClass::Risk);
    assert_eq!(
        classify_session_id(&probe, &probe),
        TicketbleedClass::Observed
    );
    assert_eq!(
        classify_session_id(&probe, &probe[..8]),
        TicketbleedClass::NotAssessed
    );
    let mut mismatch = risk;
    mismatch[0] ^= 1;
    assert_eq!(
        classify_session_id(&probe, &mismatch),
        TicketbleedClass::NotAssessed
    );
}

#[test]
fn fixture_risk_path_never_retains_leaked_session_id_bytes() {
    let ticket = b"fixture-session-ticket-bytes".to_vec();
    let (address, server) = fixture_echo("risk", ticket.clone());
    let (class, _) = probe_with_ticket(
        endpoint(address),
        &ticket,
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(class, TicketbleedClass::Risk);
    let row = row(
        class,
        RISK_EVIDENCE,
        BTreeMap::from([(
            "Assessment".into(),
            vec!["ServerHello Session ID length 32 with matching 16-byte prefix".into()],
        )]),
    );
    assert_eq!(row.status, "risk_indicator");
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    let serialized = serde_json::to_string(&row).unwrap();
    assert!(!serialized.contains("LEAKED_MEM"));
    assert!(!serialized.contains("fixture-session-ticket"));
    assert!(row.evidence.len() <= 1024);
}

#[test]
fn fixture_observed_path_matches_sixteen_byte_echo() {
    let ticket = b"observed-ticket".to_vec();
    let (address, server) = fixture_echo("observed", ticket.clone());
    let (class, _) = probe_with_ticket(
        endpoint(address),
        &ticket,
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(class, TicketbleedClass::Observed);
}

#[test]
fn silent_peer_opens_transport_then_fails_without_ticket_retention() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let (ready_tx, ready_rx) = mpsc::channel();
    let server = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_millis(500)))
            .ok();
        let mut buf = [0u8; 5];
        let _ = stream.read(&mut buf);
        // Close without completing TLS. Connection failure is honest; no ticket
        // or Session ID material can be retained.
    });
    ready_rx.recv().unwrap();
    let result = run(endpoint(address), Duration::from_millis(800), &mut || true);
    server.join().unwrap();
    match result {
        Ok(row) => {
            assert_eq!(row.id, ID);
            assert_eq!(row.status, "not_assessed");
            assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
            let serialized = serde_json::to_string(&row).unwrap();
            assert!(!serialized.contains("session-ticket"));
        }
        Err(Error::Connection | Error::Deadline | Error::InvalidResponse) => {}
        Err(other) => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn non_unicast_non_tls_and_cancelled_scope_is_rejected_without_connecting() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();

    let mut multicast = endpoint(listener.local_addr().unwrap());
    multicast.address = "239.255.255.250:1900".parse().unwrap();
    assert_eq!(
        run(multicast, Duration::from_secs(1), &mut || panic!(
            "non-unicast endpoint must not be probed"
        ))
        .err(),
        Some(Error::InvalidResponse)
    );

    let mut not_tls = endpoint(listener.local_addr().unwrap());
    not_tls.tls = false;
    assert_eq!(
        run(not_tls, Duration::from_secs(1), &mut || panic!(
            "non-TLS endpoint must not be probed"
        ))
        .err(),
        Some(Error::InvalidResponse)
    );

    assert_eq!(
        run(
            endpoint(listener.local_addr().unwrap()),
            Duration::from_secs(1),
            &mut || false
        )
        .err(),
        Some(Error::Cancelled)
    );
    assert!(listener.accept().is_err());
}
