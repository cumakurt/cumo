// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "selected.invalid",
        interface: "",
        tls: false,
    }
}
fn exact(socket: &mut TcpStream, bytes: &[u8]) {
    let mut actual = vec![0; bytes.len()];
    socket.read_exact(&mut actual).unwrap();
    assert_eq!(actual, bytes);
}
fn accept(listener: &TcpListener) -> TcpStream {
    listener.set_nonblocking(true).unwrap();
    let until = Instant::now() + Duration::from_secs(5);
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
                assert!(Instant::now() < until, "missing RFB capture dispatch");
                thread::sleep(Duration::from_millis(5));
            }
            Err(error) => panic!("RFB fixture accept:{error}"),
        }
    }
}
fn init(socket: &mut TcpStream, width: u16, height: u16) {
    let mut init = width.to_be_bytes().to_vec();
    init.extend(height.to_be_bytes());
    init.extend([32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend(20u32.to_be_bytes());
    init.extend(b"PRIVATE_DESKTOP_XYZ!");
    socket.write_all(&init).unwrap();
}
fn options(socket: &mut TcpStream, width: u16, height: u16) {
    exact(
        socket,
        &[
            0, 0, 0, 0, 32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0,
        ],
    );
    exact(socket, &[2, 0, 0, 1, 0, 0, 0, 0]);
    let mut request = vec![3, 0, 0, 0, 0, 0];
    request.extend(width.to_be_bytes());
    request.extend(height.to_be_bytes());
    exact(socket, &request);
}
#[test]
fn production_capture_gets_complete_custom_port_frame_without_input_for_all_three_versions() {
    for version in [3, 7, 8] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let peer = listener.try_clone().unwrap();
        let server = thread::spawn(move || {
            let mut socket = accept(&peer);
            socket
                .write_all(format!("RFB 003.{version:03}\n").as_bytes())
                .unwrap();
            exact(&mut socket, format!("RFB 003.{version:03}\n").as_bytes());
            if version == 3 {
                socket.write_all(&1u32.to_be_bytes()).unwrap();
            } else {
                socket.write_all(&[2, 2, 1]).unwrap();
                exact(&mut socket, &[1]);
                if version == 8 {
                    socket.write_all(&0u32.to_be_bytes()).unwrap();
                }
            }
            exact(&mut socket, &[1]);
            init(&mut socket, 2, 2);
            options(&mut socket, 2, 2);
            // Two independently specified horizontal raw rectangles form all4pixels.
            let mut update = vec![0, 0, 0, 2];
            update.extend([0, 0, 0, 0, 0, 2, 0, 1, 0, 0, 0, 0]);
            update.extend([0, 0, 255, 0, 0, 255, 0, 0]);
            update.extend([0, 0, 0, 1, 0, 2, 0, 1, 0, 0, 0, 0]);
            update.extend([255, 0, 0, 0, 13, 128, 250, 0]);
            for chunk in update.chunks(5) {
                socket.write_all(chunk).unwrap();
            }
            assert_eq!(socket.read(&mut [0]).unwrap(), 0); // No keyboard, pointer, clipboard or repeat request.
        });
        let screenshot = super::super::capture(
            endpoint(address),
            super::super::Protocol::Vnc,
            Duration::from_secs(3),
            &mut || true,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!((screenshot.width, screenshot.height), (2, 2));
        assert_eq!(screenshot.protocol, "VNC");
        let security_types = if version == 3 { "1" } else { "2, 1" };
        assert!(screenshot.evidence.contains(&format!(
            "recorded security types {security_types}, selected None"
        )));
        assert!(
            screenshot
                .evidence
                .contains("Direct RFB transport without outer TLS")
        );
        let (_, _, rgb) = super::super::png::tests::decode(&screenshot.png);
        assert_eq!(rgb, [255, 0, 0, 0, 255, 0, 0, 0, 255, 250, 128, 13]);
        assert!(!screenshot.evidence.contains("PRIVATE"));
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    }
}
#[test]
fn authentication_only_never_receives_an_unadvertised_selector_or_client_init() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let mut socket = accept(&listener);
        socket.write_all(b"RFB 003.008\n").unwrap();
        exact(&mut socket, b"RFB 003.008\n");
        socket.write_all(&[1, 2]).unwrap();
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
    });
    let error = super::super::capture(
        endpoint(address),
        super::super::Protocol::Vnc,
        Duration::from_secs(2),
        &mut || true,
    )
    .err()
    .unwrap();
    server.join().unwrap();
    assert!(error.contains("authentication"));
}
#[test]
fn oversized_or_partial_frame_never_creates_a_screenshot() {
    for complete in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = thread::spawn(move || {
            let mut socket = accept(&listener);
            socket.write_all(b"RFB 003.008\n").unwrap();
            exact(&mut socket, b"RFB 003.008\n");
            socket.write_all(&[1, 1]).unwrap();
            exact(&mut socket, &[1]);
            socket.write_all(&[0, 0, 0, 0]).unwrap();
            exact(&mut socket, &[1]);
            if complete {
                init(&mut socket, u16::MAX, u16::MAX);
            } else {
                init(&mut socket, 2, 2);
                options(&mut socket, 2, 2);
                socket
                    .write_all(&[0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 0, 255, 0])
                    .unwrap();
            }
        });
        assert!(
            super::super::capture(
                endpoint(address),
                super::super::Protocol::Vnc,
                Duration::from_secs(2),
                &mut || true
            )
            .is_err()
        );
        server.join().unwrap();
    }
}
#[test]
fn cancelled_or_non_unicast_capture_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    assert!(
        super::super::capture(
            endpoint(address),
            super::super::Protocol::Vnc,
            Duration::from_secs(1),
            &mut || false
        )
        .is_err()
    );
    listener.set_nonblocking(true).unwrap();
    assert!(listener.accept().is_err());
    let invalid = Endpoint {
        address: "224.0.0.1:5900".parse().unwrap(),
        ..endpoint(address)
    };
    assert!(
        super::super::capture(
            invalid,
            super::super::Protocol::Vnc,
            Duration::from_secs(1),
            &mut || panic!("non-unicast reached callback")
        )
        .is_err()
    );
}
