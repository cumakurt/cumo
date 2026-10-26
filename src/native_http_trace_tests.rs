// SPDX-License-Identifier: AGPL-3.0-only
use super::{MARKER_HEADER, MARKER_PREFIX, run};
use crate::native_wire::Endpoint;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    thread,
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(2);

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn read_request(socket: &mut TcpStream) -> Vec<u8> {
    let mut request = Vec::new();
    let mut block = [0u8; 1024];
    while request.len() < 8192 {
        let count = socket.read(&mut block).unwrap();
        if count == 0 {
            break;
        }
        request.extend_from_slice(&block[..count]);
        if request.windows(4).any(|window| window == b"\r\n\r\n") {
            break;
        }
    }
    request
}

fn header(request: &[u8], name: &str) -> Option<String> {
    let text = String::from_utf8_lossy(request);
    text.lines().find_map(|line| {
        let (field, value) = line.split_once(':')?;
        field
            .trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_owned())
    })
}

fn marker_value(request: &[u8]) -> String {
    header(request, MARKER_HEADER).expect("request carried no trace probe marker")
}

fn budget(request: &[u8]) -> u8 {
    header(request, "Max-Forwards")
        .expect("request carried no Max-Forwards")
        .parse()
        .expect("Max-Forwards was not numeric")
}

fn assert_probe_request(request: &[u8], expected_budget: u8) {
    assert!(
        request.starts_with(b"TRACE / HTTP/1.1\r\n"),
        "unexpected request line: {}",
        String::from_utf8_lossy(request)
    );
    assert!(header(request, "Host").is_some(), "request carried no Host");
    assert_eq!(budget(request), expected_budget);
    assert_eq!(
        header(request, "Connection").as_deref(),
        Some("close"),
        "probe must not reuse the connection"
    );
    let marker = marker_value(request);
    let hex = marker
        .strip_prefix(MARKER_PREFIX)
        .expect("marker prefix missing");
    assert_eq!(hex.len(), 16, "marker nonce is not 16 hex characters");
    assert!(hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_eq!(
        String::from_utf8_lossy(request)
            .to_ascii_lowercase()
            .matches(&format!("{}:", MARKER_HEADER.to_ascii_lowercase()))
            .count(),
        1,
        "expected exactly one probe marker header"
    );
    let head_end = request
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .unwrap();
    assert_eq!(
        request.len(),
        head_end + 4,
        "the probe must not send a request body"
    );
}

fn respond(socket: &mut TcpStream, status: u16, body: &[u8]) {
    let head = format!(
        "HTTP/1.1 {status} Fixture\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    socket.write_all(head.as_bytes()).unwrap();
    socket.write_all(body).unwrap();
    socket.shutdown(std::net::Shutdown::Write).unwrap();
}

fn echo_body(request: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(request);
    let end = text.find("\r\n\r\n").unwrap();
    text[..end].as_bytes().to_vec()
}

type Plan = Box<dyn FnOnce(&[u8]) -> Option<(u16, Vec<u8>)> + Send + 'static>;

/// Serve one connection per element of `plans`; each entry decides the reply.
fn serve(plans: Vec<Plan>) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        for plan in plans {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let request = read_request(&mut socket);
            if let Some((status, body)) = plan(&request) {
                respond(&mut socket, status, &body);
            } else {
                socket.shutdown(std::net::Shutdown::Both).unwrap();
            }
        }
    });
    (address, handle)
}

fn echo(plan_budget: u8) -> Plan {
    Box::new(move |request| {
        assert_eq!(budget(request), plan_budget);
        Some((200, echo_body(request)))
    })
}

fn status(plan_budget: u8, code: u16, body: &'static str) -> Plan {
    Box::new(move |request| {
        assert_eq!(budget(request), plan_budget);
        Some((code, body.as_bytes().to_vec()))
    })
}

#[test]
fn echoing_budget_is_reported_as_the_forwarding_distance() {
    let (address, peer) = serve(vec![
        status(0, 403, "denied"),
        status(1, 403, "denied"),
        echo(2),
        status(3, 403, "denied"),
        status(4, 403, "denied"),
    ]);
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    peer.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-http-trace-hop");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "low");
    assert!(
        rows[0].details["TRACE-answering hop distance"][0].contains("budget: 2"),
        "{:?}",
        rows[0].details
    );
    assert_eq!(rows[0].details["Response by Max-Forwards budget"].len(), 5);
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn uniform_explicit_rejection_records_only_the_method_policy() {
    let (address, peer) = serve(vec![
        status(0, 405, "no"),
        status(1, 501, "no"),
        status(2, 405, "no"),
        status(3, 405, "no"),
        status(4, 405, "no"),
    ]);
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    peer.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Method policy"][0].contains("rejected TRACE"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn successful_responses_without_exact_reflection_produce_no_row() {
    for body in ["hello", "TRACE / HTTP/1.1 without the marker", ""] {
        // A static body cannot echo the fresh marker, so no budget qualifies.
        let (address, peer) = serve(vec![
            status(0, 200, body),
            status(1, 200, body),
            status(2, 200, body),
            status(3, 200, body),
            status(4, 200, body),
        ]);
        let rows = run(endpoint(address), TIMEOUT, &mut || true);
        peer.join().unwrap();
        assert!(rows.is_empty(), "unexpected row for body {body:?}");
    }
}

#[test]
fn the_walk_stops_at_the_first_failed_budget_without_repeating_requests() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        // Budget 0 is denied, budget 1 closes without a response, and the walk
        // must then stop rather than retry or escalate to budget 2.
        let (mut socket, _) = listener.accept().unwrap();
        let request = read_request(&mut socket);
        assert_eq!(budget(&request), 0);
        respond(&mut socket, 403, b"denied");
        let (mut socket, _) = listener.accept().unwrap();
        let request = read_request(&mut socket);
        assert_eq!(budget(&request), 1);
        socket.shutdown(std::net::Shutdown::Both).unwrap();
        listener.set_nonblocking(true).unwrap();
        std::thread::sleep(Duration::from_millis(120));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock,
            "the walk continued after a failed budget"
        );
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    peer.join().unwrap();
    assert!(rows.is_empty());
}

#[test]
fn probe_framing_is_fixed_and_budgets_are_ascending_with_distinct_markers() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let mut markers = std::collections::BTreeSet::new();
        for expected in 0..=4u8 {
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_read_timeout(Some(TIMEOUT)).unwrap();
            let request = read_request(&mut socket);
            assert_probe_request(&request, expected);
            assert!(
                markers.insert(marker_value(&request)),
                "each budget must use a fresh marker"
            );
            respond(&mut socket, 403, b"denied");
        }
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    peer.join().unwrap();
    // 403 is neither a reflection nor an explicit method-policy rejection, so the
    // walk completes without inventing an observation.
    assert!(rows.is_empty());
}

#[test]
fn reflected_headers_are_discarded_from_the_saved_row() {
    let (address, peer) = serve(vec![
        echo(0),
        status(1, 403, "denied"),
        status(2, 403, "denied"),
        status(3, 403, "denied"),
        status(4, 403, "denied"),
    ]);
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    peer.join().unwrap();
    let serialized = serde_json::to_string(&rows).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert!(!serialized.contains(MARKER_PREFIX), "{serialized}");
    assert!(!serialized.contains("PRIVATE"), "{serialized}");
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn cancellation_and_scope_rejection_never_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(run(endpoint(address), TIMEOUT, &mut || false).is_empty());
    assert!(
        run(
            Endpoint {
                address: "224.0.0.1:8080".parse().unwrap(),
                host: "unused",
                interface: "",
                tls: false,
            },
            TIMEOUT,
            &mut || true,
        )
        .is_empty()
    );
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn malformed_or_oversized_responses_never_panic_and_produce_no_row() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let _ = read_request(&mut socket);
        socket.write_all(b"not an HTTP response").unwrap();
        socket.shutdown(std::net::Shutdown::Both).unwrap();
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    peer.join().unwrap();
    assert!(rows.is_empty());

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket.set_read_timeout(Some(TIMEOUT)).unwrap();
        let _ = read_request(&mut socket);
        let declared = 1_000_000usize;
        socket
            .write_all(format!("HTTP/1.1 200 OK\r\nContent-Length: {declared}\r\n\r\n").as_bytes())
            .unwrap();
        socket.shutdown(std::net::Shutdown::Both).unwrap();
    });
    let rows = run(endpoint(address), TIMEOUT, &mut || true);
    peer.join().unwrap();
    assert!(rows.is_empty());
}
