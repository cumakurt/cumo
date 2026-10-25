// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn response(request: &[u8], identity: &str, nsid: bool) -> Vec<u8> {
    let mut at = 12;
    crate::advanced::name(request, &mut at).unwrap();
    at += 4;
    let mut bytes = request[..at].to_vec();
    bytes[2] = 0x84;
    bytes[3] = 0;
    bytes[7] = 1;
    bytes[11] = u8::from(nsid);
    bytes.extend([0xc0, 0x0c, 0, 16, 0, 3, 0, 0, 0, 0]);
    bytes.extend(((identity.len() + 2) as u16).to_be_bytes());
    bytes.push(2);
    bytes.extend(&identity.as_bytes()[..2]);
    bytes.push((identity.len() - 2) as u8);
    bytes.extend(&identity.as_bytes()[2..]);
    if nsid {
        bytes.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 6, 0, 3, 0, 2, 0xff, 0]);
    }
    bytes
}
#[test]
fn dns_identity_correlates_class_question_and_complete_compressed_records() {
    let request = query("id.server", true).unwrap();
    assert_eq!(request[2] & 1, 0);
    let reply = response(&request, "node-a", true);
    let details = parse(&request, &reply, "id.server").unwrap();
    assert_eq!(details["id.server"], ["node-a"]);
    assert_eq!(details["NSID hexadecimal"], ["ff00"]);
    assert!(!details.contains_key("NSID text"));
    for end in 0..reply.len() {
        assert!(parse(&request, &reply[..end], "id.server").is_err());
    }
    let mut bad = reply.clone();
    bad[0] ^= 1;
    assert!(parse(&request, &bad, "id.server").is_err());
    assert!(parse(&request, &reply, "version.bind").is_err());
    let mut bad = reply.clone();
    bad[2] |= 2;
    assert!(parse(&request, &bad, "id.server").is_err());
    let mut bad = reply;
    bad.extend([0]);
    assert!(parse(&request, &bad, "id.server").is_err());
}
#[test]
fn dns_denial_is_an_observed_response_code_without_fabricated_version() {
    let request = query("version.bind", false).unwrap();
    let mut reply = request.clone();
    reply[2] = 0x80;
    reply[3] = 5;
    let details = parse(&request, &reply, "version.bind").unwrap();
    assert_eq!(details["version.bind response code"], ["5"]);
    assert!(!details.contains_key("version.bind"));
    reply[6..8].copy_from_slice(&65_u16.to_be_bytes());
    assert!(parse(&request, &reply, "version.bind").is_err());
    reply[6..8].fill(0);
    reply[12..14].copy_from_slice(&[0xc0, 12]);
    assert!(parse(&request, &reply, "version.bind").is_err());
}
#[test]
fn tcp_identity_sends_only_two_nonrecursive_queries_to_the_selected_endpoint() {
    use std::io::Write;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for (expected, nsid) in [("id.server", true), ("version.bind", false)] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut length = [0; 2];
            socket.read_exact(&mut length).unwrap();
            let mut request = vec![0; u16::from_be_bytes(length) as usize];
            socket.read_exact(&mut request).unwrap();
            let mut at = 12;
            assert_eq!(crate::advanced::name(&request, &mut at).unwrap(), expected);
            assert_eq!(request[2..4], [0, 0]);
            assert_eq!(request[at..at + 4], [0, 16, 0, 3]);
            let reply = response(&request, "node-a", nsid);
            socket
                .write_all(&(reply.len() as u16).to_be_bytes())
                .unwrap();
            socket.write_all(&reply).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        }
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "DNS",
        Duration::from_millis(500),
        || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["version.bind"], ["node-a"]);
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn udp_identity_preserves_transaction_and_refuses_off_scope_names() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for nsid in [true, false] {
            let mut bytes = [0; 512];
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            let request = &bytes[..size];
            assert_eq!(request[2] & 1, 0);
            socket
                .send_to(&response(request, "node-a", nsid), peer)
                .unwrap();
        }
    });
    let records = udp(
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
    assert!(
        records
            .iter()
            .any(|r| r.name == "NSID hexadecimal" && r.value == "ff00")
    );
    assert_eq!(
        records.iter().filter(|r| r.name == "version.bind").count(),
        1
    );
}
#[test]
fn cancelled_dns_identity_never_opens_a_socket() {
    let endpoint = Endpoint {
        address: "127.0.0.1:1".parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(
        crate::native_inventory::run(endpoint, "DNS", Duration::from_secs(1), || false).is_empty()
    );
    let records = udp(endpoint, Duration::from_secs(1), &mut || false);
    assert_eq!(records[0].name, "Identity assessment");
}
#[test]
fn expired_udp_identity_does_not_send_another_query() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert_eq!(
        exchange_udp(endpoint, b"unused", Instant::now(), &mut || true),
        Err(Error::Deadline)
    );
    assert_eq!(
        socket.recv_from(&mut [0; 32]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
