// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::{SocketAddr, UdpSocket},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_millis(100);

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn word(value: u32) -> [u8; 4] {
    value.to_be_bytes()
}

fn opaque(value: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&word(value.len() as u32));
    out.extend_from_slice(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

/// Complete target-info reply with all reference fields before the optional
/// memory description.
fn reply(xid: u32, error: u32, agent: &[u8], fields: Option<(&[u8], &[u8], &[u8])>) -> Vec<u8> {
    let mut out = Vec::new();
    for value in [xid, 1, 0] {
        out.extend_from_slice(&word(value));
    }
    out.extend_from_slice(&word(0)); // verifier flavor
    out.extend_from_slice(&word(0)); // verifier length
    out.extend_from_slice(&word(0)); // accepted
    out.extend_from_slice(&word(0)); // reply framing word
    out.extend_from_slice(&word(0)); // reply framing word
    out.extend_from_slice(&word(error));
    out.extend_from_slice(&opaque(agent));
    out.extend_from_slice(&word(1500)); // agent MTU
    out.extend_from_slice(&word(0)); // agent mode
    out.extend_from_slice(&word(0)); // target type
    if let Some((system, bsp, boot)) = fields {
        out.extend_from_slice(&opaque(system));
        out.extend_from_slice(&word(0)); // CPU type
        out.extend_from_slice(&word(0)); // has FPU
        out.extend_from_slice(&word(0)); // has write protection
        out.extend_from_slice(&word(4096)); // page size
        out.extend_from_slice(&word(0)); // endian
        out.extend_from_slice(&opaque(bsp));
        out.extend_from_slice(&opaque(boot));
    }
    out
}

fn standard_reply(xid: u32) -> Vec<u8> {
    reply(
        xid,
        0,
        b"2.0",
        Some((b"VxWorks5.4.2", b"PCD ARM940T REV 1", b"host:vxWorks.z")),
    )
}

struct Observed {
    xid: u32,
    procedure: u32,
    sequence: u32,
}

/// Verify one checksum-wrapped request and return its procedure and sequence.
fn inspect(buffer: &[u8]) -> Observed {
    assert_eq!(buffer.len(), 64, "request size");
    let value = |at: usize| u32::from_be_bytes(buffer[at..at + 4].try_into().unwrap());
    assert_eq!(value(4), 0, "RPC message type");
    assert_eq!(value(8), 2, "RPC version");
    assert_eq!(value(12), PROGRAM, "program number");
    assert_eq!(value(16), VERSION, "program version");
    let mut zeroed = buffer.to_vec();
    zeroed[0..4].fill(0);
    zeroed[40..44].fill(0);
    assert_eq!(&buffer[40..42], &[0xff, 0xff], "checksum flag");
    assert_eq!(
        u16::from_be_bytes(buffer[42..44].try_into().unwrap()),
        checksum(&zeroed).unwrap(),
        "VxWorks checksum"
    );
    assert_eq!(value(44), 60, "declared length excludes the checksum word");
    assert_eq!(&buffer[52..], &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0]);
    Observed {
        xid: value(0),
        procedure: value(20),
        sequence: value(48),
    }
}

/// Serve one connect exchange, optionally require and verify disconnect
/// cleanup, then fail if any additional datagram arrives.
fn exchange(
    make_reply: impl FnOnce(u32) -> Vec<u8> + Send + 'static,
    require_cleanup: bool,
) -> Vec<ResultRow> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0u8; 256];
        let (size, peer) = socket.recv_from(&mut buffer).expect("expected connect");
        let connect = inspect(&buffer[..size]);
        assert_eq!(connect.procedure, PROCEDURE_CONNECT);
        assert_eq!(connect.sequence, 1);
        socket.send_to(&make_reply(connect.xid), peer).unwrap();
        let mut next = [0u8; 256];
        let cleanup = socket.recv_from(&mut next);
        match cleanup {
            Ok((size, _)) => {
                let cleanup = inspect(&next[..size]);
                assert_eq!(cleanup.procedure, PROCEDURE_DISCONNECT);
                assert_eq!(cleanup.sequence, 2);
            }
            Err(_) => assert!(!require_cleanup, "expected disconnect cleanup"),
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        assert!(
            socket.recv_from(&mut next).is_err(),
            "no further datagram may be sent"
        );
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

#[test]
fn complete_target_info_is_an_observed_advertisement_with_cleanup() {
    let rows = exchange(standard_reply, true);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert_eq!(rows[0].details["Advertised agent version"], ["2.0"]);
    assert_eq!(
        rows[0].details["Advertised VxWorks version"],
        ["VxWorks5.4.2"]
    );
    assert_eq!(
        rows[0].details["Advertised board support package"],
        ["PCD ARM940T REV 1"]
    );
    assert!(!rows[0].details.contains_key("Advertised boot line"));
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("host:vxWorks.z")
    );
    assert_eq!(rows[0].details["Advertised agent MTU"], ["1500"]);
    assert_eq!(
        rows[0].details["Session cleanup"],
        ["One WDB_TARGET_DISCONNECT request was sent; its reply was not read or retained"]
    );
    assert!(rows[0].evidence.contains("unverified"));
    assert!(rows[0].evidence.contains("DISCONNECT"));
}

#[test]
fn legacy_reply_ending_after_the_target_type_is_accepted() {
    let rows = exchange(|xid| reply(xid, 0, b"1.0", None), true);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised agent version"], ["1.0"]);
    assert!(!rows[0].details.contains_key("Advertised VxWorks version"));
}

#[test]
fn optional_memory_description_is_parsed_and_its_contents_are_discarded() {
    let rows = exchange(
        |xid| {
            let mut bytes = standard_reply(xid);
            bytes.extend_from_slice(&word(0x1000)); // memory base
            bytes.extend_from_slice(&word(0x2000)); // memory size
            bytes.extend_from_slice(&word(1)); // region count
            bytes.extend_from_slice(&word(0x1000)); // region value
            bytes.extend_from_slice(&opaque(b"PRIVATE_HOSTPOOL"));
            bytes.extend_from_slice(&opaque(b"PRIVATE_HOSTPOOL_SIZE"));
            bytes
        },
        true,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised memory region count"], ["1"]);
    let saved = serde_json::to_string(&rows).unwrap();
    assert!(!saved.contains("PRIVATE_HOSTPOOL"));
}

#[test]
fn malformed_replies_stay_not_assessed() {
    type ReplyBuilder = Box<dyn FnOnce(u32) -> Vec<u8> + Send>;
    let cases: Vec<(&str, ReplyBuilder)> = vec![
        ("short datagram", Box::new(|_| vec![0u8; 3])),
        (
            "wrong RPC message type",
            Box::new(|xid| {
                let mut bytes = standard_reply(xid);
                bytes[4..8].copy_from_slice(&word(0));
                bytes
            }),
        ),
        (
            "widberror mask",
            Box::new(|xid| {
                let mut bytes = standard_reply(xid);
                bytes[32..36].copy_from_slice(&word(0x4000_0000));
                bytes
            }),
        ),
        (
            "RPC accept status",
            Box::new(|xid| {
                let mut bytes = standard_reply(xid);
                bytes[20..24].copy_from_slice(&word(2));
                bytes
            }),
        ),
        (
            "non-printable advertisement",
            Box::new(|xid| {
                let mut bytes = standard_reply(xid);
                bytes[40] = 0x01;
                bytes
            }),
        ),
        (
            "truncated value",
            Box::new(|xid| {
                let mut bytes = standard_reply(xid);
                bytes.truncate(bytes.len() - 2);
                bytes
            }),
        ),
        (
            "unrelated transaction identifier",
            Box::new(|xid| standard_reply(xid.wrapping_add(1))),
        ),
    ];
    for (name, make_reply) in cases {
        let rows = exchange(make_reply, false);
        assert_eq!(rows.len(), 1, "case: {name}");
        assert_eq!(rows[0].status, "not_assessed", "case: {name}");
        assert!(rows[0].evidence.len() <= 1024, "case: {name}");
    }
}

#[test]
fn cancellation_before_the_network_sends_nothing() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let rows = run(endpoint(socket.local_addr().unwrap()), TIMEOUT, &mut || {
        false
    });
    assert!(rows.is_empty());
    let mut buffer = [0u8; 64];
    assert!(socket.recv_from(&mut buffer).is_err());
}

#[test]
fn non_unicast_and_tls_endpoints_are_rejected_before_transport() {
    for text in [
        "255.255.255.255:17185",
        "224.0.0.1:17185",
        "0.0.0.0:17185",
        "[ff02::1]:17185",
    ] {
        let rows = run(endpoint(text.parse().unwrap()), TIMEOUT, &mut || true);
        assert_eq!(rows.len(), 1, "address: {text}");
        assert_eq!(rows[0].status, "not_assessed", "address: {text}");
        assert!(
            rows[0].details["Assessment"][0].contains("not a unicast address"),
            "address: {text}"
        );
        assert!(crate::protocol_checks::validate(&rows), "address: {text}");
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let rows = run(
        Endpoint {
            tls: true,
            ..endpoint(socket.local_addr().unwrap())
        },
        TIMEOUT,
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(socket.recv_from(&mut [0u8; 1]).is_err());
}

#[test]
fn udp_adapter_projects_the_advertisement_into_consistent_records() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0u8; 256];
        let (size, peer) = socket.recv_from(&mut buffer).unwrap();
        let connect = inspect(&buffer[..size]);
        socket.send_to(&standard_reply(connect.xid), peer).unwrap();
        let _ = socket.recv_from(&mut buffer);
        assert_eq!(connect.procedure, PROCEDURE_CONNECT);
    });
    let observation = probe_on(endpoint(address), TIMEOUT, &mut || true);
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert_eq!(observation.protocol, "Wind DeBug target advertisement");
    assert!(observation.evidence.len() <= 1024);
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "Advertised agent version" && record.value == "2.0")
    );
}

#[test]
fn boot_arguments_with_credentials_and_identifiers_are_never_retained() {
    let rows = exchange(
        |xid| {
            reply(
                xid,
                0,
                b"2.0",
                Some((
                    b"VxWorks",
                    b"board",
                    b"host=PRIVATE_HOST pw=PRIVATE_SECRET user=PRIVATE_USER",
                )),
            )
        },
        true,
    );
    assert_eq!(rows[0].status, "observed");
    let saved = serde_json::to_string(&rows).unwrap();
    for private in ["PRIVATE_HOST", "PRIVATE_SECRET", "PRIVATE_USER"] {
        assert!(!saved.contains(private));
    }
}

#[test]
fn silent_agent_still_receives_disconnect_within_the_original_deadline() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 256];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(inspect(&bytes[..size]).procedure, PROCEDURE_CONNECT);
        let (size, cleanup_peer) = socket
            .recv_from(&mut bytes)
            .expect("cleanup after lookup timeout");
        assert_eq!(peer, cleanup_peer);
        assert_eq!(inspect(&bytes[..size]).procedure, PROCEDURE_DISCONNECT);
    });
    let rows = run(endpoint(address), Duration::from_millis(400), &mut || true);
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Session cleanup"][0].contains("request was sent"));
}

#[test]
fn cancellation_after_connect_stops_cleanup_and_keeps_the_uncertainty_in_udp_records() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let active = Arc::new(AtomicBool::new(true));
    let server_active = Arc::clone(&active);
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 256];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        let connect = inspect(&bytes[..size]);
        server_active.store(false, Ordering::SeqCst);
        socket.send_to(&standard_reply(connect.xid), peer).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        assert!(
            socket.recv_from(&mut bytes).is_err(),
            "actual cancellation forbids further packets"
        );
    });
    let observation = probe_on(endpoint(address), Duration::from_millis(400), &mut || {
        active.load(Ordering::SeqCst)
    });
    server.join().unwrap();
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "Session cleanup"
                && record.value.contains("Disconnect not confirmed"))
    );
    crate::advanced::validate_report(&crate::advanced::Report {
        udp: vec![observation],
        ..Default::default()
    })
    .unwrap();
}
