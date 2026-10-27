use super::*;
use std::{net::UdpSocket, time::Instant};
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
fn response(command: u8, entries: &[&str], last: bool) -> Vec<u8> {
    let mut b = vec![0; 40];
    b[2] = 1;
    b[3] = command;
    b[4..8].copy_from_slice(&SIGNATURE);
    b[30] = u8::from(last);
    for entry in entries {
        b.extend(entry.as_bytes());
        b.push(0);
    }
    let n = b.len() as u16;
    b[..2].copy_from_slice(&n.to_le_bytes());
    b
}
fn receive(socket: &UdpSocket) -> (Vec<u8>, std::net::SocketAddr) {
    let mut b = [0; 8192];
    let (n, a) = socket.recv_from(&mut b).unwrap();
    (b[..n].to_vec(), a)
}
#[test]
fn both_inventory_modes_complete_multiple_packets_without_following_redirects() {
    for applications in [true, false] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (hello, peer) = receive(&socket);
            assert_eq!(hello, request(0x30, applications));
            let mut discovery = response(0x31, &[], true);
            discovery[12..16].copy_from_slice(&[192, 0, 2, 100]);
            socket.send_to(&discovery, peer).unwrap();
            if applications {
                let (packet, source) = receive(&socket);
                assert_eq!(source, peer);
                assert_eq!(packet, request(0x36, true));
                socket.send_to(&response(0x37, &[], true), peer).unwrap();
            }
            let (packet, source) = receive(&socket);
            assert_eq!(source, peer);
            assert_eq!(packet, request(0x32, applications));
            socket
                .send_to(&response(0x33, &["first"], false), peer)
                .unwrap();
            socket
                .send_to(&response(0x33, &["second"], true), peer)
                .unwrap();
        });
        let row = query(
            endpoint(address),
            applications,
            Duration::from_secs(1),
            &mut || true,
        )
        .unwrap();
        assert_eq!(
            row.details[if applications {
                "applications"
            } else {
                "servers"
            }],
            ["first", "second"]
        );
        server.join().unwrap();
    }
}
#[test]
fn framing_opcode_termination_and_control_bytes_are_validated() {
    let good = response(0x33, &["published"], true);
    assert_eq!(names(&good).unwrap(), (true, vec!["published".to_owned()]));
    for at in [0, 2, 3, 4, 30] {
        let mut b = good.clone();
        b[at] ^= 0x80;
        assert!(names(&b).is_err());
    }
    let mut b = good.clone();
    b.pop();
    let n = b.len() as u16;
    b[..2].copy_from_slice(&n.to_le_bytes());
    assert!(names(&b).is_err());
    assert!(names(&response(0x33, &["bad\nname"], true)).is_err());
    assert!(names(&response(0x33, &[""], true)).is_err());
    assert_eq!(names(&response(0x33, &[], true)).unwrap(), (true, vec![]));
}
#[test]
fn duplicate_pages_never_credit_an_incomplete_inventory() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (_, peer) = receive(&socket);
        socket.send_to(&response(0x31, &[], true), peer).unwrap();
        receive(&socket);
        let b = response(0x33, &["unfinished"], false);
        socket.send_to(&b, peer).unwrap();
        socket.send_to(&b, peer).unwrap();
    });
    assert!(matches!(
        query(
            endpoint(address),
            false,
            Duration::from_secs(1),
            &mut || true
        ),
        Err(Error::InvalidResponse)
    ));
    server.join().unwrap();
}
#[test]
fn mismatched_handshake_is_rejected_before_enumeration() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (_, peer) = receive(&socket);
        socket
            .send_to(&response(0x33, &["unsolicited"], true), peer)
            .unwrap();
    });
    assert!(matches!(
        query(
            endpoint(address),
            false,
            Duration::from_secs(1),
            &mut || true
        ),
        Err(Error::InvalidResponse)
    ));
    server.join().unwrap();
}
#[test]
fn silent_browser_is_cancellable_and_deadline_bound() {
    for cancel in [true, false] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let mut calls = 0;
        let start = Instant::now();
        let mut active = || {
            calls += 1;
            !cancel || calls < 5
        };
        assert_eq!(
            query(
                endpoint(address),
                false,
                Duration::from_millis(60),
                &mut active
            )
            .unwrap_err(),
            if cancel {
                Error::Cancelled
            } else {
                Error::Deadline
            }
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
#[test]
fn invalid_scope_and_precancelled_requests_send_nothing() {
    assert!(matches!(
        query(
            endpoint("239.1.2.3:1604".parse().unwrap()),
            false,
            Duration::from_secs(1),
            &mut || true
        ),
        Err(Error::InvalidResponse)
    ));
    assert!(matches!(
        query(
            endpoint("127.0.0.1:1".parse().unwrap()),
            false,
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
}

#[test]
fn name_count_and_string_size_follow_result_contract() {
    let entries = vec!["item"; 129];
    assert_eq!(
        names(&response(0x33, &entries, true)),
        Err(Error::ByteLimit)
    );
    let long = "a".repeat(256);
    assert!(names(&response(0x33, &[&long], true)).is_err());
}
