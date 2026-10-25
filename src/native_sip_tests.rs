// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{BufRead, BufReader, Write};
fn transaction() -> Transaction {
    Transaction::new(
        Endpoint {
            address: "192.0.2.1:5060".parse().unwrap(),
            host: "sip.example",
            interface: "",
            tls: false,
        },
        "192.0.2.2:12345".parse().unwrap(),
        "UDP",
    )
    .unwrap()
}
fn response(request: &str, status: u16, compact: bool) -> String {
    let field = |name: &str| {
        request
            .lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap()
            .trim()
    };
    format!(
        "SIP/2.0 {status} Synthetic\r\n{}: {}\r\n{}: {}\r\n{}: {};tag=server\r\n{}: {}\r\nCSeq: {}\r\nAllow: INVITE, OPTIONS, ACK\r\nAllow: BYE, OPTIONS\r\nSupported: timer, replaces\r\nServer: FixtureSIP/1\r\nWWW-Authenticate: Digest nonce=PRIVATE_NONCE\r\nContact: <sip:outside.invalid>\r\nContent-Length: 0\r\n\r\n",
        if compact { "v" } else { "Via" },
        field("Via:"),
        if compact { "f" } else { "From" },
        field("From:"),
        if compact { "t" } else { "To" },
        field("To:"),
        if compact { "i" } else { "Call-ID" },
        field("Call-ID:"),
        field("CSeq:")
    )
}
fn lines(response: &str) -> Vec<String> {
    response
        .split("\r\n\r\n")
        .next()
        .unwrap()
        .split("\r\n")
        .map(str::to_owned)
        .collect()
}
#[test]
fn sip_reply_requires_every_transaction_identity_and_preserves_only_selected_advertisements() {
    let transaction = transaction();
    let request = String::from_utf8(transaction.packet()).unwrap();
    assert!(request.starts_with("OPTIONS sip:sip.example:5060 SIP/2.0\r\n"));
    assert!(request.contains("Max-Forwards: 0\r\n"));
    for compact in [false, true] {
        let response = response(&request, 200, compact);
        let (status, details) = parse(&lines(&response), &transaction).unwrap();
        assert_eq!(status, 200);
        assert_eq!(
            details["Method advertisements"],
            ["INVITE", "OPTIONS", "ACK", "BYE"]
        );
        let row = row(status, details);
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("PRIVATE_NONCE"));
        assert!(!encoded.contains("outside.invalid"));
    }
    let original = response(&request, 200, false);
    for (needle, replacement) in [
        (transaction.id.as_str(), "wrong@id"),
        (transaction.branch.as_str(), "z9hG4bKwrong"),
        (
            transaction.from.as_str(),
            "<sip:other@example.invalid>;tag=other",
        ),
        (transaction.to.as_str(), "<sip:other@example.invalid>"),
        ("CSeq: 1 OPTIONS", "CSeq: 1 INVITE"),
        ("Via: SIP/2.0/UDP", "Via: SIP/2.0/TCP"),
        ("Allow: INVITE, OPTIONS, ACK", "Allow: INVALID METHOD"),
    ] {
        assert!(
            parse(&lines(&original.replace(needle, replacement)), &transaction).is_err(),
            "accepted changed field: {needle}"
        );
    }
    let mut duplicate = lines(&original);
    duplicate.push(format!("i: {}", transaction.id));
    assert!(parse(&duplicate, &transaction).is_err());
    let mut folded = lines(&original);
    folded.push(" bad-folded-header".into());
    assert!(parse(&folded, &transaction).is_err());
    for value in ["-1", "+0", "8193", "no-length"] {
        let malformed = original.replace("Content-Length: 0", &format!("Content-Length: {value}"));
        assert!(parse(&lines(&malformed), &transaction).is_err());
    }
    let mut duplicate_length = lines(&original);
    duplicate_length.push("l: 0".into());
    assert!(parse(&duplicate_length, &transaction).is_err());
    let mut excessive = lines(&original);
    excessive.retain(|line| !line.starts_with("Allow:"));
    excessive.push(format!(
        "Allow: {}",
        (0..64)
            .map(|index| format!("METHOD{index}"))
            .collect::<Vec<_>>()
            .join(",")
    ));
    assert!(parse(&excessive, &transaction).is_err());
    let mut empty_allow = lines(&original);
    empty_allow.retain(|line| !line.starts_with("Allow:"));
    empty_allow.push("Allow:".into());
    assert!(parse(&empty_allow, &transaction).unwrap().1["Method advertisements"].is_empty());
    let parsed = crate::targets::Target::parse("[2001:db8::1]").unwrap();
    let transaction = Transaction::new(
        Endpoint {
            address: "[2001:db8::1]:5061".parse().unwrap(),
            host: &parsed.host,
            interface: "",
            tls: true,
        },
        "[2001:db8::2]:3000".parse().unwrap(),
        "TLS",
    )
    .unwrap();
    let request = String::from_utf8(transaction.packet()).unwrap();
    assert!(request.starts_with("OPTIONS sip:[2001:db8::1]:5061 SIP/2.0"));
    assert!(request.contains("Via: SIP/2.0/TLS [2001:db8::2]:3000"));
}
#[test]
fn sip_native_tcp_sends_only_options_and_ignores_provisional_responses() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut socket = BufReader::new(socket);
        let mut request = String::new();
        loop {
            let mut line = String::new();
            assert!(socket.read_line(&mut line).unwrap() > 0);
            request.push_str(&line);
            assert!(request.len() < 4096);
            if line == "\r\n" {
                break;
            }
        }
        assert!(request.starts_with("OPTIONS "));
        assert!(request.contains("Max-Forwards: 0\r\n"));
        assert!(!request.contains("Authorization:"));
        socket
            .get_mut()
            .write_all(response(&request, 100, false).as_bytes())
            .unwrap();
        socket
            .get_mut()
            .write_all(response(&request, 200, true).as_bytes())
            .unwrap();
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "SIP",
        Duration::from_millis(500),
        || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].id, "native-sip-methods");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["OPTIONS status"], ["200"]);
}
#[test]
fn sip_native_datagram_matches_peer_and_transaction_without_following_contacts() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 4096];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        let request = std::str::from_utf8(&bytes[..size]).unwrap();
        assert!(request.starts_with("OPTIONS sip:localhost:"));
        assert!(request.contains(&format!("Via: SIP/2.0/UDP {peer};branch=")));
        assert!(request.contains("Max-Forwards: 0\r\n"));
        socket.send_to(b"uncorrelated garbage", peer).unwrap();
        socket
            .send_to(response(request, 100, false).as_bytes(), peer)
            .unwrap();
        socket
            .send_to(response(request, 401, true).as_bytes(), peer)
            .unwrap();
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
    assert_eq!(observation.protocol, "SIP");
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation.clone()],
            ..Default::default()
        })
        .is_ok()
    );
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "OPTIONS status" && record.value == "401")
    );
    assert!(
        !serde_json::to_string(&observation)
            .unwrap()
            .contains("PRIVATE_NONCE")
    );
    let cancelled = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(50),
        &mut || false,
    );
    assert_eq!(cancelled.status, "unknown");
    assert!(cancelled.records[0].value.contains("cancelled"));
}
