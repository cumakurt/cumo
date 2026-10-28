// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::UdpSocket,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
};
fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "sip.example",
        interface: "",
        tls: false,
    }
}
fn field<'a>(request: &'a str, key: &str) -> &'a str {
    request
        .split("\r\n")
        .find_map(|line| line.strip_prefix(key))
        .unwrap()
        .trim()
}
fn user(request: &str) -> &str {
    request
        .strip_prefix("OPTIONS sip:")
        .unwrap()
        .split_once('@')
        .unwrap()
        .0
}
fn reply(request: &str, status: u16) -> Vec<u8> {
    format!("SIP/2.0 {status} Fixture\r\nVia: {}\r\nFrom: {}\r\nTo: {};tag=fixture\r\nCall-ID: {}\r\nCSeq: {}\r\nWWW-Authenticate: Digest realm=PRIVATE_REALM,nonce=PRIVATE_NONCE\r\nContact: <sip:outside.invalid:5060>\r\nContent-Length: 0\r\n\r\n",field(request,"Via:"),field(request,"From:"),field(request,"To:"),field(request,"Call-ID:"),field(request,"CSeq:")).into_bytes()
}
fn serve(
    count: usize,
    mut handler: impl FnMut(&UdpSocket, SocketAddr, &str) + Send + 'static,
) -> (Endpoint<'static>, thread::JoinHandle<Vec<String>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let endpoint = endpoint(socket.local_addr().unwrap());
    let thread = thread::spawn(move || {
        let mut requests = Vec::new();
        for _ in 0..count {
            let mut buffer = [0; 4096];
            let (size, peer) = socket.recv_from(&mut buffer).unwrap();
            let request = std::str::from_utf8(&buffer[..size]).unwrap();
            assert!(request.starts_with("OPTIONS sip:"));
            assert!(request.contains("Max-Forwards: 0\r\n"));
            assert!(request.ends_with("Content-Length: 0\r\n\r\n"));
            for forbidden in [
                "Authorization:",
                "Proxy-Authorization:",
                "INVITE ",
                "REGISTER ",
                "Contact:",
            ] {
                assert!(!request.contains(forbidden));
            }
            handler(&socket, peer, request);
            requests.push(request.to_owned());
        }
        requests
    });
    (endpoint, thread)
}
#[test]
fn options_account_routing_profile_has_fresh_bracketing_controls_and_no_secret_retention() {
    let (endpoint, server) = serve(5, |socket, peer, request| {
        let status = match user(request) {
            "alice" => 200,
            "bob" => 401,
            _ => 404,
        };
        socket.send_to(&reply(request, 100), peer).unwrap();
        socket.send_to(&reply(request, status), peer).unwrap();
        socket.send_to(&reply(request, status), peer).unwrap(); // identical retransmission
    });
    let candidates = vec!["alice".into(), "bob".into(), "missing".into()];
    let rows = run(
        endpoint,
        &candidates,
        Duration::from_millis(250),
        &mut || true,
    );
    let requests = server.join().unwrap();
    assert_eq!(rows[0].status, "observed", "{:?}", rows[0]);
    assert_eq!(
        rows[0].details["Candidate OPTIONS statuses"],
        ["alice: 200", "bob: 401", "missing: 404"]
    );
    assert_eq!(
        rows[0].details["Differentiated routing candidates"].len(),
        2
    );
    assert!(user(&requests[0]).starts_with("cumo-"));
    assert!(user(&requests[4]).starts_with("cumo-"));
    assert_ne!(user(&requests[0]), user(&requests[4]));
    assert_eq!(
        requests[1..4].iter().map(|r| user(r)).collect::<Vec<_>>(),
        ["alice", "bob", "missing"]
    );
    assert!(crate::protocol_checks::validate(&rows));
    let serialized = serde_json::to_string(&rows).unwrap();
    for value in [
        "PRIVATE_NONCE",
        "PRIVATE_REALM",
        "outside.invalid",
        user(&requests[0]),
        user(&requests[4]),
    ] {
        assert!(!serialized.contains(value));
    }
}
#[test]
fn catchall_and_global_denial_do_not_establish_user_differences() {
    for status in [200, 401, 403, 407, 483, 503] {
        let (endpoint, server) = serve(1, move |socket, peer, request| {
            socket.send_to(&reply(request, status), peer).unwrap();
        });
        let rows = run(
            endpoint,
            &["alice".into()],
            Duration::from_millis(80),
            &mut || true,
        );
        assert_eq!(rows[0].status, "not_assessed");
        assert!(
            !rows[0]
                .details
                .contains_key("Differentiated routing candidates")
        );
        server.join().unwrap();
    }
}
#[test]
fn changed_final_control_invalidates_apparent_candidate_response() {
    let mut count = 0;
    let (endpoint, server) = serve(3, move |socket, peer, request| {
        count += 1;
        let status = if count == 1 { 404 } else { 200 };
        socket.send_to(&reply(request, status), peer).unwrap();
    });
    let rows = run(
        endpoint,
        &["alice".into()],
        Duration::from_millis(150),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(!rows[0].details.contains_key("Candidate OPTIONS statuses"));
}
#[test]
fn reflection_conflicting_finals_oversize_and_bad_correlation_are_rejected_on_wire() {
    for mode in 0..5 {
        let (endpoint, server) = serve(1, move |socket, peer, request| match mode {
            0 => {
                socket.send_to(request.as_bytes(), peer).unwrap();
            }
            1 => {
                socket.send_to(&reply(request, 404), peer).unwrap();
                socket.send_to(&reply(request, 200), peer).unwrap();
            }
            2 => {
                let packet = String::from_utf8(reply(request, 404))
                    .unwrap()
                    .replace("CSeq: 1 OPTIONS", "CSeq: 1 INVITE");
                socket.send_to(packet.as_bytes(), peer).unwrap();
            }
            3 => {
                socket.send_to(&vec![b'x'; 9000], peer).unwrap();
            }
            _ => {
                let mut packet = reply(request, 404);
                packet.pop();
                socket.send_to(&packet, peer).unwrap();
            }
        });
        let rows = run(
            endpoint,
            &["alice".into()],
            Duration::from_millis(80),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].status, "not_assessed", "mode {mode}");
    }
}
#[test]
fn valid_response_from_another_source_port_is_never_accepted() {
    let (endpoint, server) = serve(1, |_socket, peer, request| {
        let other = UdpSocket::bind("127.0.0.1:0").unwrap();
        other.send_to(&reply(request, 404), peer).unwrap();
    });
    let rows = run(
        endpoint,
        &["alice".into()],
        Duration::from_millis(90),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}
#[test]
fn cancellation_after_first_request_stops_all_followups() {
    let sent = Arc::new(AtomicBool::new(false));
    let state = sent.clone();
    let (endpoint, server) = serve(1, move |socket, _peer, _request| {
        state.store(true, Ordering::SeqCst);
        socket
            .set_read_timeout(Some(Duration::from_millis(120)))
            .unwrap();
        assert!(socket.recv_from(&mut [0; 4096]).is_err());
    });
    let started = Instant::now();
    let rows = run(
        endpoint,
        &["alice".into()],
        Duration::from_secs(2),
        &mut || !sent.load(Ordering::SeqCst),
    );
    server.join().unwrap();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(
        rows[0].details["Comparison assessment"],
        [Error::Cancelled.reason()]
    );
}
fn transaction() -> Transaction {
    Transaction::new(
        endpoint("192.0.2.1:5060".parse().unwrap()),
        "alice",
        "192.0.2.2:12345".parse().unwrap(),
    )
    .unwrap()
}
#[test]
fn strict_sip_datagram_parser_rejects_identity_duplicates_and_ambiguous_framing() {
    let tx = transaction();
    let request = String::from_utf8(tx.packet()).unwrap();
    let original = String::from_utf8(reply(&request, 404)).unwrap();
    assert_eq!(response(original.as_bytes(), &tx).unwrap(), 404);
    let compact = original
        .replace("Via:", "v:")
        .replace("From:", "f:")
        .replace("To:", "t:")
        .replace("Call-ID:", "i:")
        .replace("Content-Length:", "l:");
    assert_eq!(response(compact.as_bytes(), &tx).unwrap(), 404);
    for (needle, replacement) in [
        (tx.id.as_str(), "wrong@id"),
        (tx.branch.as_str(), "z9hG4bKwrong"),
        (tx.from.as_str(), "<sip:other@cumo.invalid>;tag=other"),
        (tx.to.as_str(), "<sip:bob@sip.example:5060>"),
        ("CSeq: 1 OPTIONS", "CSeq: 2 OPTIONS"),
        ("CSeq: 1 OPTIONS", "CSeq: 1 REGISTER"),
        ("SIP/2.0/UDP 192.0.2.2:12345", "SIP/2.0/UDP 192.0.2.3:12345"),
        ("Content-Length: 0", "Content-Length: 1"),
        ("Content-Length: 0", "Content-Length: +0"),
        ("Content-Length: 0", "Content-Length: 0\r\nl: 0"),
        (";tag=fixture", ";tag=fixture;tag=second"),
        ("Via:", " Via:"),
        ("SIP/2.0 404 Fixture", "SIP/2.0 700 Fixture"),
    ] {
        assert!(
            response(original.replace(needle, replacement).as_bytes(), &tx).is_err(),
            "{needle}"
        );
    }
    for name in ["Via", "From", "To", "Call-ID", "CSeq"] {
        let field = field(&original, &format!("{name}:"));
        let changed = original.replace(
            "Content-Length: 0",
            &format!("{name}: {field}\r\nContent-Length: 0"),
        );
        assert!(response(changed.as_bytes(), &tx).is_err());
    }
    let reflected = tx.packet();
    assert!(response(&reflected, &tx).is_err());
    for end in 0..original.len() {
        assert!(response(&original.as_bytes()[..end], &tx).is_err());
    }
    let doubled = format!("{original}{original}");
    assert!(response(doubled.as_bytes(), &tx).is_err());
}
#[test]
fn explicit_candidates_are_bounded_and_ipv6_authorities_are_bracketed() {
    for candidates in [
        vec!["a@elsewhere".into()],
        vec!["a+b".into()],
        vec!["a\r\nFrom:x".into()],
        vec!["a".repeat(65)],
        vec!["a".into(); 2],
        (0..9).map(|n| n.to_string()).collect(),
    ] {
        assert!(validate_candidates(&candidates).is_err());
    }
    validate_candidates(&["Alice_1".into(), "alice-2.example".into()]).unwrap();
    let endpoint = Endpoint {
        address: "[2001:db8::1]:5060".parse().unwrap(),
        host: "2001:db8::1",
        interface: "",
        tls: false,
    };
    let tx = Transaction::new(endpoint, "alice", "[2001:db8::2]:12000".parse().unwrap()).unwrap();
    let packet = String::from_utf8(tx.packet()).unwrap();
    assert!(packet.starts_with("OPTIONS sip:alice@[2001:db8::1]:5060 SIP/2.0\r\n"));
    assert!(packet.contains("Via: SIP/2.0/UDP [2001:db8::2]:12000;branch="));
}
#[test]
fn invalid_scope_cancelled_and_zero_budget_send_no_datagrams() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = endpoint(socket.local_addr().unwrap());
    let candidates = vec!["alice".into()];
    for rows in [
        run(endpoint, &candidates, Duration::ZERO, &mut || true),
        run(endpoint, &candidates, Duration::from_secs(1), &mut || false),
        run(endpoint, &[], Duration::from_secs(1), &mut || true),
        run(
            Endpoint {
                tls: true,
                ..endpoint
            },
            &candidates,
            Duration::from_secs(1),
            &mut || true,
        ),
    ] {
        assert_eq!(rows[0].status, "not_assessed");
    }
    assert_eq!(
        socket.recv_from(&mut [0; 8192]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
#[test]
fn eight_explicit_candidates_use_exactly_ten_bounded_options_transactions() {
    let (endpoint, server) = serve(10, |socket, peer, request| {
        socket
            .send_to(
                &reply(
                    request,
                    if user(request).starts_with("cumo-") {
                        404
                    } else {
                        200
                    },
                ),
                peer,
            )
            .unwrap();
    });
    let candidates = (0..8).map(|n| format!("user{n}")).collect::<Vec<_>>();
    let started = Instant::now();
    let rows = run(
        endpoint,
        &candidates,
        Duration::from_millis(400),
        &mut || true,
    );
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 10);
    assert_eq!(rows[0].status, "observed", "{:?}", rows[0]);
    assert_eq!(rows[0].details["Candidate OPTIONS statuses"].len(), 8);
    assert!(started.elapsed() < Duration::from_secs(2));
    let ids = requests
        .iter()
        .map(|r| field(r, "Call-ID:"))
        .collect::<BTreeSet<_>>();
    let branches = requests
        .iter()
        .map(|r| field(r, "Via:"))
        .collect::<BTreeSet<_>>();
    assert_eq!(ids.len(), 10);
    assert_eq!(branches.len(), 10);
}
#[test]
fn aggregate_reply_bytes_are_bounded_across_transactions() {
    let (endpoint, server) = serve(2, |socket, peer, request| {
        let padding = (0..6)
            .map(|index| format!("X-Padding-{index}: {}\r\n", "x".repeat(500)))
            .collect::<String>();
        let mut packet = String::from_utf8(reply(
            request,
            if user(request).starts_with("cumo-") {
                404
            } else {
                200
            },
        ))
        .unwrap()
        .replace(
            "Content-Length: 0",
            &format!("{padding}Content-Length: 4000"),
        )
        .into_bytes();
        packet.extend([b'x'; 4000]);
        for _ in 0..7 {
            socket.send_to(&packet, peer).unwrap();
        }
    });
    let rows = run(
        endpoint,
        &["alice".into()],
        Duration::from_millis(300),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(
        rows[0].details["Comparison assessment"],
        [Error::ByteLimit.reason()]
    );
}
