// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut frame = [0; 4];
    socket.read_exact(&mut frame).unwrap();
    assert_eq!(frame[0], 0);
    let size = u32::from_be_bytes(frame) as usize;
    assert!(size <= MAX_SMB);
    let mut packet = vec![0; size];
    socket.read_exact(&mut packet).unwrap();
    packet
}

fn send(socket: &mut TcpStream, packet: &[u8]) {
    let mut frame = (packet.len() as u32).to_be_bytes().to_vec();
    frame.extend_from_slice(packet);
    socket.write_all(&frame).unwrap();
}

fn response(command: u8, status: u32, tid: u16, uid: u16, mid: u16) -> Vec<u8> {
    let mut packet = vec![0; SMB_HEADER];
    packet[..4].copy_from_slice(SMB1_MAGIC);
    packet[4] = command;
    packet[5..9].copy_from_slice(&status.to_le_bytes());
    packet[9] = 0x98;
    packet[10..12].copy_from_slice(&FLAGS2.to_le_bytes());
    packet[24..26].copy_from_slice(&tid.to_le_bytes());
    packet[28..30].copy_from_slice(&uid.to_le_bytes());
    packet[30..32].copy_from_slice(&mid.to_le_bytes());
    packet
}

fn negotiate_response() -> Vec<u8> {
    let mut packet = response(NEGOTIATE, 0, 0, 0, 1);
    packet.push(17);
    packet.extend([0u8; 34]);
    packet[33..35].copy_from_slice(&0u16.to_le_bytes());
    packet.extend([0u8, 0u8]);
    packet
}

fn session_response(uid: u16) -> Vec<u8> {
    let mut packet = response(SESSION_SETUP, 0, 0, uid, 1);
    packet.push(4);
    packet.extend([0xff, 0, 0, 0, 0, 0, 0, 0]);
    packet.extend([0u8, 0u8]);
    packet
}

fn tree_response(tid: u16) -> Vec<u8> {
    let mut packet = response(TREE_CONNECT, 0, tid, 0x1234, 1);
    packet.push(4);
    packet.extend([0xff, 0, 0, 0, 0, 0, 0, 0]);
    packet.extend([0u8, 0u8]);
    packet
}

fn transaction2_response(mid: u16, status: u32) -> Vec<u8> {
    let mut packet = response(TRANSACTION2, status, 0x5678, 0x1234, mid);
    packet[14..22].copy_from_slice(b"SECRETS!"); // Must never be retained.
    packet.push(0);
    packet.extend([0u8, 0u8]);
    packet
}

fn assert_probe_requests(
    negotiate: &[u8],
    session: &[u8],
    tree: &[u8],
    transaction: &[u8],
    server: &str,
) {
    assert_eq!(negotiate[4], NEGOTIATE);
    assert_eq!(negotiate[32], 0);
    assert_eq!(word(negotiate, 33).unwrap() as usize, 12);
    assert_eq!(&negotiate[35..], b"\x02NT LM 0.12\x00");

    assert_eq!(session[4], SESSION_SETUP);
    assert_eq!(session[32], 13);
    assert_eq!(session.len(), 32 + 1 + 26 + 2 + 4);
    assert_eq!(session[47..51], [0, 0, 0, 0]); // ANSI and Unicode passwords.
    assert_eq!(&session[61..], &[0, 0, 0, 0]); // Empty account strings.
    assert!(!session.windows(7).any(|window| window == b"Windows"));

    assert_eq!(tree[4], TREE_CONNECT);
    assert_eq!(tree[32], 4);
    assert_eq!(&tree[33..41], &[0xff, 0, 0, 0, 0, 0, 0, 0]);
    let byte_count = usize::from(word(tree, 41).unwrap());
    assert_eq!(tree.len(), 43 + byte_count);
    let mut expected = Vec::new();
    expected.extend([92u8, 92]);
    expected.extend(server.as_bytes());
    expected.push(92);
    expected.extend(b"IPC$");
    expected.push(0);
    expected.extend(b"?????");
    expected.push(0);
    assert_eq!(&tree[43..], expected);

    assert_eq!(transaction[4], TRANSACTION2);
    assert_eq!(word(transaction, 30).unwrap(), REQUEST_MID);
    assert_eq!(transaction[32], 15);
    assert_eq!(word(transaction, 33).unwrap() as usize, PING_PARAMETERS);
    assert_eq!(word(transaction, 51).unwrap() as usize, PING_PARAMETERS);
    assert_eq!(
        usize::from(word(transaction, 53).unwrap()),
        TRANS2_PARAMETER_OFFSET as usize
    );
    assert_eq!(transaction[59], 1);
    assert_eq!(
        word(transaction, 61).unwrap(),
        TRANS2_SESSION_SETUP,
        "the ping must use the SESSION_SETUP Trans2 subcommand"
    );
    assert_eq!(word(transaction, 63).unwrap() as usize, 3 + PING_PARAMETERS);
    assert_eq!(&transaction[65..68], &[0; 3]);
    assert_eq!(&transaction[68..80], &[0; PING_PARAMETERS]);
    assert_eq!(transaction.len(), 80);
}

fn fixture(
    transaction_mid: u16,
    transaction_status: u32,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = address.ip().to_string();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let negotiate = read_request(&mut socket);
        send(&mut socket, &negotiate_response());
        let session = read_request(&mut socket);
        send(&mut socket, &session_response(0x1234));
        let tree = read_request(&mut socket);
        send(&mut socket, &tree_response(0x5678));
        let transaction = read_request(&mut socket);
        assert_probe_requests(&negotiate, &session, &tree, &transaction, &server);
        send(
            &mut socket,
            &transaction2_response(transaction_mid, transaction_status),
        );
        crate::native_transport_fixture::finish(socket);
    });
    (address, handle)
}

fn rows_for(address: std::net::SocketAddr) -> Vec<ResultRow> {
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

#[test]
fn credential_free_probe_detects_the_documented_multiplex_id_delta() {
    let (address, server) = fixture(RESPONSE_MID, 0xc000_0002);
    let rows = rows_for(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-smb-double-pulsar-backdoor");
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].severity, "high");
    assert!(rows[0].details["Detection signal"][0].contains("0x51"));
    assert!(
        rows[0].details["Probe scope"][0].contains("no credentials, file, pipe, payload or write")
    );
    assert!(
        rows[0]
            .evidence
            .contains("no username, password or security blob")
    );
    assert!(!rows[0].evidence.contains("SECRETS!"));
}

#[test]
fn ordinary_multiplex_id_is_a_negative_presence_observation_only() {
    let (address, server) = fixture(REQUEST_MID, 0xc000_0002);
    let rows = rows_for(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details["Observed response"][0].contains("0x41"));
    assert!(
        rows[0]
            .evidence
            .contains("does not prove the backdoor is absent")
    );
    assert!(!rows[0].details.contains_key("Detection signal"));
}

#[test]
fn truncated_and_oversized_frames_never_produce_a_detection() {
    for oversized in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let _ = read_request(&mut socket);
            if oversized {
                socket.write_all(&[0, 0x7f, 0xff, 0xff]).unwrap();
            } else {
                send(&mut socket, &[0u8; 20]);
            }
            crate::native_transport_fixture::finish(socket);
        });
        let rows = rows_for(address);
        server.join().unwrap();
        assert_eq!(rows.len(), 1, "oversized={oversized}");
        assert_eq!(rows[0].status, "not_assessed", "oversized={oversized}");
        assert!(!rows[0].details.contains_key("Detection signal"));
    }
}

#[test]
fn refused_null_session_stops_before_tree_and_transaction2() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let _ = read_request(&mut socket);
        send(&mut socket, &negotiate_response());
        let _ = read_request(&mut socket);
        send(&mut socket, &response(SESSION_SETUP, 0xc000_0022, 0, 0, 1));
        crate::native_transport_fixture::finish(socket);
    });
    let rows = rows_for(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("0xc0000022"));
    assert!(
        rows[0]
            .evidence
            .contains("no tree, file or backdoor probe was sent")
    );
}

#[test]
fn missing_tree_identifier_stops_before_the_transaction2_ping() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let _ = read_request(&mut socket);
        send(&mut socket, &negotiate_response());
        let _ = read_request(&mut socket);
        send(&mut socket, &session_response(0x1234));
        let _ = read_request(&mut socket);
        send(&mut socket, &tree_response(0));
        crate::native_transport_fixture::finish(socket);
    });
    let rows = rows_for(address);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("no backdoor probe was sent"));
}

#[test]
fn cancelled_non_unicast_and_netbios_endpoints_never_send_a_probe() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(run(endpoint, Duration::from_secs(1), &mut || false).is_empty());
    assert!(listener.accept().is_err());

    for address in ["239.255.255.250:445", "0.0.0.0:445", "255.255.255.255:445"] {
        let rows = run(
            Endpoint {
                address: address.parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        assert_eq!(rows.len(), 1, "{address}");
        assert_eq!(rows[0].status, "not_assessed", "{address}");
        assert!(rows[0].evidence.contains("not a unicast address"));
        assert!(crate::protocol_checks::validate(&rows));
    }

    let rows = run(
        Endpoint {
            address: "127.0.0.1:139".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("TCP/139"));
}

#[test]
fn detected_rows_discard_signatures_and_identifiers_and_stay_within_budgets() {
    let (address, server) = fixture(RESPONSE_MID, 0xc000_0002);
    let rows = rows_for(address);
    server.join().unwrap();
    let serialized = serde_json::to_string(&rows).unwrap();
    for needle in ["SECRETS!", "4660", "22136", "PRIVATE"] {
        assert!(!serialized.contains(needle), "leaked {needle}");
    }
    assert!(raw_request_shapes_are_bounded());
}

fn raw_request_shapes_are_bounded() -> bool {
    let negotiate = negotiate_request();
    let session = session_setup_request();
    let tree = tree_connect_request("192.0.2.10").unwrap();
    let transaction = transaction2_request(1, 1);
    negotiate.len() == 47
        && session.len() == 65
        && tree.len() > 43
        && transaction.len() == 80
        && framed(vec![0; MAX_SMB + 1]).is_err()
}
