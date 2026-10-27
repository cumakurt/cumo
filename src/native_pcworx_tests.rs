use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Instant,
};
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
fn response(command: u8, length: usize) -> Vec<u8> {
    let mut b = vec![0; length];
    b[0] = 0x81;
    b[1] = command;
    b[2..4].copy_from_slice(&(length as u16).to_be_bytes());
    b
}
fn read_frame(socket: &mut TcpStream) -> Vec<u8> {
    let mut h = [0; 4];
    socket.read_exact(&mut h).unwrap();
    let n = u16::from_be_bytes([h[2], h[3]]) as usize;
    let mut b = h.to_vec();
    b.resize(n, 0);
    socket.read_exact(&mut b[4..]).unwrap();
    b
}
fn identity_response() -> Vec<u8> {
    let mut b = response(6, 180);
    for (at, s) in [
        (30, "ILC fixture"),
        (66, "1.2"),
        (79, "Mar  2 2012"),
        (91, "09:39:02"),
        (152, "1234567"),
    ] {
        b[at..at + s.len()].copy_from_slice(s.as_bytes());
    }
    b
}
#[test]
fn fixed_identification_queries_preserve_session_and_handle_tcp_fragmentation() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let hello = read_frame(&mut socket);
        assert_eq!(hello.len(), 26);
        assert_eq!(&hello[..4], &[1, 1, 0, 26]);
        assert_eq!(&hello[14..], b"IBETH01N0_M\0");
        let mut reply = response(1, 20);
        reply[17] = 0x45;
        for chunk in reply.chunks(3) {
            socket.write_all(chunk).unwrap();
        }
        let setup = read_frame(&mut socket);
        assert_eq!((setup[1], setup[11]), (5, 0x45));
        assert_eq!(&setup[12..], &[0, 0, 0, 6, 0, 4, 2, 0x95, 0, 0]);
        socket.write_all(&response(5, 12)).unwrap();
        let query = read_frame(&mut socket);
        assert_eq!(query, frame(6, 2, 0x45, &[4, 0]));
        socket.write_all(&identity_response()).unwrap();
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
    });
    let row = query(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    assert_eq!(row.details["plc_type"], ["ILC fixture"]);
    assert_eq!(row.details["model_number"], ["1234567"]);
    server.join().unwrap();
}
#[test]
fn malformed_welcome_stops_before_further_requests() {
    for reply in [
        vec![0x81, 6, 0, 20],
        vec![0x81, 1, 0, 3],
        vec![0x81, 1, 0xff, 0xff],
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            read_frame(&mut socket);
            socket.write_all(&reply).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        assert!(matches!(
            query(endpoint(address), Duration::from_secs(1), &mut || true),
            Err(Error::InvalidResponse)
        ));
        server.join().unwrap();
    }
}
#[test]
fn truncated_and_unterminated_identity_cannot_be_observed() {
    let good = identity_response();
    assert!(identity(&good).is_ok());
    for end in [0, 30, 66, 79, 91, 152] {
        assert!(identity(&good[..end]).is_err());
    }
    let mut bad = good.clone();
    bad[30..66].fill(b'A');
    assert_eq!(identity(&bad), Err(Error::InvalidResponse));
    let mut bad = good;
    bad[30] = b'\n';
    assert_eq!(identity(&bad), Err(Error::InvalidResponse));
}
#[test]
fn silent_pcworx_peer_is_cancellable_and_has_one_overall_deadline() {
    for cancel in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            read_frame(&mut socket);
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let started = Instant::now();
        let mut calls = 0;
        let mut active = || {
            calls += 1;
            !cancel || calls < 5
        };
        let result = query(endpoint(address), Duration::from_millis(60), &mut active);
        assert_eq!(
            result.unwrap_err(),
            if cancel {
                Error::Cancelled
            } else {
                Error::Deadline
            }
        );
        assert!(started.elapsed() < Duration::from_secs(1));
        server.join().unwrap();
    }
}
#[test]
fn cancelled_pcworx_never_connects() {
    assert!(matches!(
        query(
            endpoint("127.0.0.1:1".parse().unwrap()),
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
}
