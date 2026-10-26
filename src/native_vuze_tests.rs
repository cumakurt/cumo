// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{SocketAddr, UdpSocket};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn assert_request(request: &[u8]) {
    assert_eq!(request.len(), 42);
    assert_eq!(request[0] & 0x80, 0x80, "connection ID MSB");
    assert_eq!(&request[8..12], &ACTION_PING_REQUEST.to_be_bytes());
    assert_eq!(request[16], PROTOCOL_VERSION);
    assert_eq!(request[17], 0, "reference vendor advertisement");
    assert_eq!(&request[18..22], &[0, 0, 0, 0], "reference network");
    assert_eq!(request[22], PROTOCOL_VERSION);
    assert_eq!(request[23], 4, "IPv4 local address length");
    assert_eq!(&request[24..28], &[127, 0, 0, 1]);
    assert_ne!(u16::from_be_bytes([request[28], request[29]]), 0);
    let time = u64::from_be_bytes(request[34..42].try_into().unwrap());
    assert!(time > 1_000_000_000_000, "milliseconds since the epoch");
}

/// Builds a version-appropriate reply header, echoing the request transaction
/// and connection identifiers and using a fixed instance identifier so privacy
/// can be asserted.
fn reply(
    request: &[u8],
    action: u32,
    protocol: u8,
    vendor: Option<u8>,
    network: Option<u32>,
    body: &[u8],
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(action.to_be_bytes());
    out.extend(&request[12..16]);
    out.extend(&request[0..8]);
    out.push(protocol);
    if let Some(vendor) = vendor {
        out.push(vendor);
    }
    if let Some(network) = network {
        out.extend(network.to_be_bytes());
    }
    out.extend(0x1122_3344u32.to_be_bytes());
    out.extend(body);
    out
}

fn fixture(
    reply: impl FnOnce(&[u8]) -> Option<Vec<u8>> + Send + 'static,
    timeout: Duration,
) -> Vec<ResultRow> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut request = [0u8; 128];
        let (size, peer) = socket.recv_from(&mut request).expect("probe request");
        assert_request(&request[..size]);
        if let Some(reply) = reply(&request[..size]) {
            socket.send_to(&reply, peer).unwrap();
        }
    });
    let rows = run(endpoint(address), timeout, &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn assert_not_assessed(rows: &[ResultRow]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details.contains_key("Assessment"));
    assert!(rows[0].details["Assessment"][0].len() <= 512);
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn ping_reply_advertises_version_vendor_and_network_without_identifiers() {
    let rows = fixture(
        |request| Some(reply(request, ACTION_PING_REPLY, 50, Some(0), Some(0), &[])),
        Duration::from_millis(250),
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert_eq!(rows[0].details["Advertised protocol version"], ["50"]);
    assert_eq!(rows[0].details["Advertised vendor"], ["Azureus (0)"]);
    assert_eq!(rows[0].details["Advertised network"], ["Stable (0)"]);
    assert!(rows[0].evidence.len() <= 1024);
    let saved = serde_json::to_string(&rows).unwrap();
    for discarded in [
        "287454020",
        "Transaction id",
        "Connection id",
        "Instance id",
    ] {
        assert!(
            !saved.contains(discarded),
            "identifier persisted: {discarded}"
        );
    }
}

#[test]
fn version_dependent_reply_headers_and_vivaldi_body_are_handled() {
    let rows = fixture(
        |request| Some(reply(request, ACTION_PING_REPLY, 13, None, Some(0), &[])),
        Duration::from_millis(250),
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Advertised vendor"],
        ["not present below protocol version 14"]
    );
    assert_eq!(rows[0].details["Advertised network"], ["Stable (0)"]);

    let rows = fixture(
        |request| Some(reply(request, ACTION_PING_REPLY, 5, None, None, &[])),
        Duration::from_millis(250),
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Advertised vendor"],
        ["not present below protocol version 14"]
    );
    assert_eq!(
        rows[0].details["Advertised network"],
        ["not present below protocol version 9"]
    );

    let rows = fixture(
        |request| {
            Some(reply(
                request,
                ACTION_PING_REPLY,
                50,
                Some(1),
                Some(1),
                &[9, 8, 7],
            ))
        },
        Duration::from_millis(250),
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised vendor"], ["ShareNet (1)"]);
    assert_eq!(rows[0].details["Advertised network"], ["CVS (1)"]);
}

fn wrong_action(request: &[u8]) -> Vec<u8> {
    reply(request, 1026, 50, Some(0), Some(0), &[])
}

fn wrong_transaction(request: &[u8]) -> Vec<u8> {
    let mut reply = reply(request, ACTION_PING_REPLY, 50, Some(0), Some(0), &[]);
    reply[4] ^= 1;
    reply
}

fn wrong_connection(request: &[u8]) -> Vec<u8> {
    let mut reply = reply(request, ACTION_PING_REPLY, 50, Some(0), Some(0), &[]);
    reply[8] ^= 1;
    reply
}

fn truncated(request: &[u8]) -> Vec<u8> {
    let mut reply = reply(request, ACTION_PING_REPLY, 50, Some(0), Some(0), &[]);
    reply.truncate(20);
    reply
}

fn missing_network(request: &[u8]) -> Vec<u8> {
    reply(request, ACTION_PING_REPLY, 13, None, None, &[])
}

fn body_below_vivaldi(request: &[u8]) -> Vec<u8> {
    reply(request, ACTION_PING_REPLY, 5, None, None, &[1, 2, 3, 4])
}

fn oversized(_request: &[u8]) -> Vec<u8> {
    vec![0u8; MAX_RESPONSE + 1]
}

type Case = fn(&[u8]) -> Vec<u8>;

#[test]
fn silent_truncated_and_malformed_replies_are_not_assessed() {
    assert_not_assessed(&fixture(|_| None, Duration::from_millis(20)));
    let cases: [Case; 6] = [
        wrong_action,
        wrong_transaction,
        wrong_connection,
        truncated,
        missing_network,
        body_below_vivaldi,
    ];
    for case in cases {
        let rows = fixture(
            move |request| Some(case(request)),
            Duration::from_millis(250),
        );
        assert_not_assessed(&rows);
        let saved = serde_json::to_string(&rows).unwrap();
        assert!(!saved.contains("287454020"));
    }
    let rows = fixture(
        |request| Some(oversized(request)),
        Duration::from_millis(250),
    );
    assert_not_assessed(&rows);
    assert_eq!(rows[0].details["Assessment"], [Error::ByteLimit.reason()]);
}

#[test]
fn address_rejection_error_is_reported_without_retrying_or_retaining_the_address() {
    // ERROR type 1 followed by an address record (IPv4, port 8080).
    let body = [0u8, 0, 0, 1, 4, 10, 9, 8, 7, 0x1f, 0x90];
    let rows = fixture(
        move |request| {
            Some(reply(
                request,
                ACTION_ERROR_REPLY,
                50,
                Some(0),
                Some(0),
                &body,
            ))
        },
        Duration::from_millis(250),
    );
    assert_not_assessed(&rows);
    let assessment = &rows[0].details["Assessment"][0];
    assert!(assessment.contains("ERROR type 1"));
    assert!(assessment.contains("no retry"));
    let saved = serde_json::to_string(&rows).unwrap();
    assert!(!saved.contains("10.9.8.7"));

    let rows = fixture(
        |request| {
            Some(reply(
                request,
                ACTION_ERROR_REPLY,
                50,
                Some(0),
                Some(0),
                &[],
            ))
        },
        Duration::from_millis(250),
    );
    assert_not_assessed(&rows);
    assert!(rows[0].details["Assessment"][0].contains("without a complete error type"));
}

#[test]
fn cancellation_does_not_send_a_datagram() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    assert!(run(endpoint(address), Duration::from_secs(1), &mut || false).is_empty());
    let mut bytes = [0u8; 64];
    assert_eq!(
        socket.recv_from(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn non_unicast_or_tls_endpoint_is_rejected_before_transport() {
    for (address, tls) in [
        ("255.255.255.255:49160", false),
        ("239.1.2.3:49160", false),
        ("0.0.0.0:49160", false),
        ("127.0.0.1:49160", true),
    ] {
        let rows = run(
            Endpoint {
                address: address.parse().unwrap(),
                host: "localhost",
                interface: "",
                tls,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        assert_not_assessed(&rows);
        assert!(rows[0].details["Assessment"][0].contains("Non-unicast"));
    }
}
