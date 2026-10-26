// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn packet(socket: &mut TcpStream) -> Vec<u8> {
    let mut head = [0u8; 16];
    socket.read_exact(&mut head).unwrap();
    let length = u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize;
    assert!((16..=MAX_BODY + 16).contains(&length));
    let mut body = vec![0; length - 16];
    socket.read_exact(&mut body).unwrap();
    let mut out = head.to_vec();
    out.extend(body);
    out
}

fn parsed(frame: &[u8]) -> (u16, u8, u16, u8, u8) {
    assert_eq!(&frame[..4], &0x446d6454u32.to_be_bytes());
    assert_eq!(
        u32::from_be_bytes(frame[4..8].try_into().unwrap()) as usize,
        frame.len()
    );
    assert_eq!(u32::from_be_bytes(frame[8..12].try_into().unwrap()), 1);
    (
        u16::from_be_bytes(frame[16..18].try_into().unwrap()),
        frame[18],
        u16::from(frame[19]) | (u16::from(frame[21]) << 8),
        frame[20],
        frame[22],
    )
}

fn reply(socket: &mut TcpStream, sequence: u8, connection: u16, body: &[u8]) {
    let mut frame = 0x744e6350u32.to_be_bytes().to_vec();
    frame.extend(((16 + body.len()) as u32).to_be_bytes());
    frame.extend([
        0x33,
        0x33,
        sequence,
        connection as u8,
        match sequence {
            0 => 0,
            2 => 5,
            _ => 1,
        },
        (connection >> 8) as u8,
        0,
        0,
    ]);
    frame.extend(body);
    socket.write_all(&frame).unwrap();
}

fn resolve_body(id: u32) -> Vec<u8> {
    let mut body = vec![0; 38];
    body[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
    body[12..16].copy_from_slice(&1u32.to_le_bytes());
    body[16..20].copy_from_slice(&id.to_le_bytes());
    body
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn field(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_le_bytes());
    out.extend(bytes);
    out.resize(out.len() + (4 - bytes.len() % 4) % 4, 0);
}

fn entry(name: &str, class: &str, subordinates: u32) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend((ENTRY_BIT | COUNT_BIT | BASE_CLASS_BIT | DN_BIT).to_le_bytes());
    out.extend(0u32.to_le_bytes());
    out.extend(subordinates.to_le_bytes());
    field(&mut out, &utf16(class));
    field(&mut out, &utf16(name));
    out.extend([0u8; 8]);
    out
}

fn search_body(entries: &[Vec<u8>], continuation: bool) -> Vec<u8> {
    let mut body = vec![0; 12];
    body.extend(if continuation { 0x10u32 } else { u32::MAX }.to_le_bytes());
    body.extend([0u8; 12]);
    body.extend((entries.len() as u32).to_le_bytes());
    for entry in entries {
        body.extend(entry);
    }
    body
}

#[test]
fn unauthenticated_search_retains_only_bounded_counts_and_discards_names() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();

        let create = packet(&mut socket);
        assert_eq!(parsed(&create), (0x1111, 0, u16::MAX, 1, 0));
        assert_eq!(create.len(), 23);
        reply(&mut socket, 0, 0x1234, &[]);

        let resolve = packet(&mut socket);
        assert_eq!(parsed(&resolve), (0x2222, 1, 0x1234, 1, 0x68));
        assert_eq!(resolve[23], 2);
        let nds = &resolve[24..];
        assert_eq!(u32::from_le_bytes(nds[8..12].try_into().unwrap()), 60);
        assert_eq!(u32::from_le_bytes(nds[16..20].try_into().unwrap()), 1);
        assert_eq!(u32::from_le_bytes(nds[36..40].try_into().unwrap()), 16);
        assert_eq!(&nds[40..56], &wide(b"[Root]\0\0")[..]);
        reply(&mut socket, 1, 0x1234, &resolve_body(0x99));

        let search = packet(&mut socket);
        assert_eq!(parsed(&search), (0x2222, 2, 0x1234, 5, 0x68));
        assert_eq!(search[23], 2);
        let nds = &search[24..];
        assert_eq!(u32::from_le_bytes(nds[16..20].try_into().unwrap()), 6);
        assert_eq!(u32::from_le_bytes(nds[36..40].try_into().unwrap()), 0x99);
        assert_eq!(u32::from_le_bytes(nds[80..84].try_into().unwrap()), 4);
        assert_eq!(&nds[84..88], &wide(b"*\0")[..]);
        assert_eq!(u32::from_le_bytes(nds[96..100].try_into().unwrap()), 10);
        assert_eq!(&nds[100..110], &wide(b"User\0")[..]);
        let entries = vec![
            entry("CN=PRIVATE_USER.O=PRIVATE_ORG", "User", 1),
            entry("CN=second.O=PRIVATE_ORG", "User", 0),
        ];
        reply(&mut socket, 2, 0x1234, &search_body(&entries, false));

        let destroy = packet(&mut socket);
        assert_eq!(parsed(&destroy), (0x5555, 3, 0x1234, 1, 0));
        reply(&mut socket, 3, 0x1234, &[]);
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true);
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    let details = &row.details["Class-filtered eDirectory user search"];
    assert!(details[0].contains("2 entries"));
    assert!(details[1].contains("2 entries carried"));
    assert!(details[2].contains("2 entries advertised"));
    assert!(details.last().unwrap().contains("No search continuation"));
    let serialized = serde_json::to_string(&row).unwrap();
    assert!(!serialized.contains("PRIVATE"));
    assert!(!serialized.contains("CN="));
    assert!(!serialized.contains("admin"));
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
fn rejected_or_truncated_search_is_unassessed_and_cleanup_still_runs() {
    for rejected in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            packet(&mut socket);
            reply(&mut socket, 0, 0x1234, &[]);
            packet(&mut socket);
            reply(&mut socket, 1, 0x1234, &resolve_body(0x99));
            packet(&mut socket);
            let body = if rejected {
                let mut body = resolve_body(0x99);
                body[8..12].copy_from_slice(&1u32.to_le_bytes());
                body
            } else {
                let mut body = search_body(&[], false);
                body[28..32].copy_from_slice(&2u32.to_le_bytes());
                body.extend(entry("CN=only.O=PRIVATE_ORG", "User", 0));
                body
            };
            reply(&mut socket, 2, 0x1234, &body);
            packet(&mut socket);
            reply(&mut socket, 3, 0x1234, &[]);
        });
        let row = run(endpoint(address), Duration::from_secs(1), &mut || true);
        server.join().unwrap();
        assert_eq!(row.status, "not_assessed");
        assert!(row.details["Class-filtered eDirectory user search"][0].contains("Not assessed"));
        assert!(row.details["Cleanup assessment"][0].contains("destruction acknowledged"));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    }
}

#[test]
fn malformed_entry_framing_bounds_and_completion_codes_are_rejected() {
    let mut body = vec![0; 32];
    body[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
    body[28..32].copy_from_slice(&1u32.to_le_bytes());
    assert!(search_summary(&body).is_err());
    let mut body = search_body(&[], false);
    body[8..12].copy_from_slice(&1u32.to_le_bytes());
    assert!(search_summary(&body).is_err());
    let mut body = search_body(&[], false);
    body[28..32].copy_from_slice(&((MAX_ENTRIES + 1) as u32).to_le_bytes());
    assert!(search_summary(&body).is_err());
    assert!(search_summary(&[]).is_err());
    assert!(
        search_summary(&search_body(&[], true))
            .unwrap()
            .continuation
    );
    let mut invalid = entry("CN=PRIVATE", "User", 0);
    invalid[3] = 0x80;
    let mut body = search_body(&[], false);
    body[28..32].copy_from_slice(&1u32.to_le_bytes());
    body.extend(invalid);
    assert!(search_summary(&body).is_err());
    assert!(resolved_id(&resolve_body(1)).is_ok());
    assert!(resolved_id(&resolve_body(1)[..20]).is_err());
}

#[test]
fn cancellation_and_non_unicast_are_rejected_before_any_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let row = run(endpoint(address), Duration::from_secs(1), &mut || false);
    assert_eq!(row.status, "not_assessed");
    assert!(listener.accept().is_err());
    let row = run(
        Endpoint {
            address: "224.0.0.1:524".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || panic!("non-unicast endpoint reached activity"),
    );
    assert_eq!(row.status, "not_assessed");
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
fn output_fields_decode_entry_and_subordinate_count_independently() {
    // DSI_ENTRY_FLAGS and DSI_SUBORDINATE_COUNT are distinct optional u32s.
    for (flags, fields, subordinates) in [
        (OUTPUT_BIT | ENTRY_BIT, vec![0x0123u32], 0u64),
        (OUTPUT_BIT | COUNT_BIT, vec![17u32], 17u64),
        (OUTPUT_BIT | ENTRY_BIT | COUNT_BIT, vec![0x0123, 17], 17),
    ] {
        let mut encoded = flags.to_le_bytes().to_vec();
        for value in fields {
            encoded.extend(value.to_le_bytes());
        }
        encoded.extend([0u8; 8]);
        let summary = search_summary(&search_body(&[encoded], false)).unwrap();
        assert_eq!(summary.entries, 1);
        assert_eq!(summary.subordinates, subordinates);
        assert_eq!(summary.named, 0);
    }
    // A field we did not request must not silently shift subsequent decoding.
    for unsupported in [1u32 << 1, 1 << 5, 1 << 10, 1 << 14] {
        let mut encoded = unsupported.to_le_bytes().to_vec();
        encoded.extend([0u8; 16]);
        assert!(search_summary(&search_body(&[encoded], false)).is_err());
    }
}

#[test]
fn mismatched_search_task_is_rejected_and_suppresses_slot_cleanup() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        packet(&mut socket);
        reply(&mut socket, 0, 0x1234, &[]);
        packet(&mut socket);
        reply(&mut socket, 1, 0x1234, &resolve_body(0x99));
        let search = packet(&mut socket);
        assert_eq!(parsed(&search).3, 5);
        let body = search_body(&[], false);
        let mut frame = 0x744e6350u32.to_be_bytes().to_vec();
        frame.extend(((16 + body.len()) as u32).to_be_bytes());
        // Deliberately echo task 1 instead of the search request's task 5.
        frame.extend([0x33, 0x33, 2, 0x34, 1, 0x12, 0, 0]);
        frame.extend(body);
        socket.write_all(&frame).unwrap();
        match socket.read(&mut [0]) {
            Ok(0) => (),
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => (),
            other => panic!("unexpected request after an uncorrelated task: {other:?}"),
        }
    });
    let row = run(endpoint(address), Duration::from_secs(1), &mut || true);
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(row.details["Cleanup assessment"][0].contains("suppressed"));
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn production_inventory_runs_one_user_search_after_confirmed_server_metadata() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        let accept = || {
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            loop {
                match listener.accept() {
                    Ok((socket, _)) => {
                        socket.set_nonblocking(false).unwrap();
                        socket
                            .set_read_timeout(Some(Duration::from_secs(2)))
                            .unwrap();
                        return socket;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "missing NCP production dispatch"
                        );
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(error) => panic!("NCP fixture accept failed: {error}"),
                }
            }
        };
        let mut socket = accept();
        assert_eq!(parsed(&packet(&mut socket)), (0x1111, 0, u16::MAX, 1, 0));
        reply(&mut socket, 0, 0x1234, &[]);
        let query = packet(&mut socket);
        assert_eq!(&query[22..], &[23, 0, 1, 17]);
        let mut metadata = vec![0; 78];
        metadata[..7].copy_from_slice(b"SERVER1");
        metadata[48] = 5;
        metadata[49] = 70;
        reply(&mut socket, 1, 0x1234, &metadata);
        assert_eq!(parsed(&packet(&mut socket)).0, 0x5555);
        let mut destroyed = 0x744e6350u32.to_be_bytes().to_vec();
        destroyed.extend(16u32.to_be_bytes());
        destroyed.extend([0x33, 0x33, 2, 0x34, 1, 0x12, 0, 0]);
        socket.write_all(&destroyed).unwrap();
        drop(socket);

        let mut socket = accept();
        assert_eq!(parsed(&packet(&mut socket)), (0x1111, 0, u16::MAX, 1, 0));
        reply(&mut socket, 0, 0x5678, &[]);
        assert_eq!(parsed(&packet(&mut socket)), (0x2222, 1, 0x5678, 1, 0x68));
        reply(&mut socket, 1, 0x5678, &resolve_body(0x99));
        assert_eq!(parsed(&packet(&mut socket)), (0x2222, 2, 0x5678, 5, 0x68));
        reply(
            &mut socket,
            2,
            0x5678,
            &search_body(&[entry("CN=PRIVATE_ACCOUNT", "User", 2)], false),
        );
        assert_eq!(parsed(&packet(&mut socket)), (0x5555, 3, 0x5678, 1, 0));
        reply(&mut socket, 3, 0x5678, &[]);
    });
    let rows =
        crate::native_inventory::run(endpoint(address), "NCP", Duration::from_secs(1), || true);
    server.join().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].id, "native-ncp-server-info");
    assert_eq!(rows[1].id, "native-ncp-enum-users");
    assert!(rows.iter().all(|row| row.status == "observed"));
    assert!(rows[1].details["Class-filtered eDirectory user search"][0].contains("1 entries"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
}
