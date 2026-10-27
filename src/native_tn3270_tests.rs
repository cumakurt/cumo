// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn buffer_address(value: usize) -> [u8; 2] {
    [(value >> 8) as u8, value as u8]
}
fn initial() -> Vec<u8> {
    let mut bytes = vec![0xf5, 0xc3, 0x1d, 0x60];
    bytes.extend([0xd3, 0xd6, 0xc7, 0xc9, 0xd5]); // LOGIN in invariant Latin EBCDIC.
    bytes.push(0x11);
    bytes.extend(buffer_address(80));
    bytes.extend([0x1d, 0x4c, 0xe2, 0xc5, 0xc3, 0xd9, 0xc5, 0xe3]); // Non-display SECRET.
    bytes.push(0x11);
    bytes.extend(buffer_address(100));
    bytes.extend([0x1d, 0x40]);
    bytes
}
#[test]
fn initial_display_hides_non_display_fields_and_supports_buffer_wrap_and_repeat() {
    let projected = display(&initial()).unwrap();
    assert!(projected.lines[0].contains("LOGIN"));
    assert!(!format!("{projected:?}").contains("SECRET"));
    assert_eq!(projected.fields, 3);
    assert_eq!(projected.hidden, 19);
    let mut raw_flags = initial();
    raw_flags[1] = 0;
    raw_flags[3] = 0xe0;
    assert_eq!(display(&raw_flags).unwrap().lines, projected.lines);
    let mut wrapped = vec![0xf5, 0xc3, 0xe2, 0xc5, 0xc3, 0xd9, 0xc5, 0xe3, 0x11];
    wrapped.extend(buffer_address(1910));
    wrapped.extend([0x1d, 0x4c]);
    assert!(display(&wrapped).unwrap().lines.is_empty());
    let mut repeat = vec![0xf5, 0xc3, 0x3c, 0, 0, 0xc1];
    assert_eq!(display(&repeat).unwrap().lines.len(), 24);
    repeat.extend([0x11, 0, 0, 0x1d, 0x4c]);
    assert!(display(&repeat).unwrap().lines.is_empty());
    assert_eq!(address(&[0xc1, 0x40]).unwrap(), 64);
    assert!(address(&[0xff, 0xff]).is_err());
    assert!(address(&buffer_address(1920)).is_err());
    assert!(display(&[0xf5, 0xc3, 0x11, 0]).is_err());
    assert!(display(&[0xf5, 0xc3, 0x1d]).is_err());
    assert!(display(&[0xf5, 0xc3, 0x3c, 0, 0]).is_err());
    assert!(display(&[0xf5, 0xc3, 0x29]).is_err());
    assert!(display(&[0xf1, 0xc3, 0xc1]).is_err());
}
#[test]
fn fresh_live_dispatch_negotiates_classic_terminal_and_receives_one_record_without_keystrokes() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut offers = [0; 15];
        socket.read_exact(&mut offers).unwrap();
        assert_eq!(
            offers,
            [
                255, 251, 24, 255, 251, 0, 255, 253, 0, 255, 251, 25, 255, 253, 25
            ]
        );
        socket
            .write_all(&[255, 253, 24, 255, 250, 24, 1, 255, 240])
            .unwrap();
        let mut terminal = [0; 16];
        socket.read_exact(&mut terminal).unwrap();
        assert_eq!(&terminal, b"\xff\xfa\x18\x00IBM-3278-2\xff\xf0");
        socket
            .write_all(&[255, 251, 25, 255, 253, 25, 255, 251, 0, 255, 253, 0])
            .unwrap();
        // Fragmented application data and Telnet escaping share the real parser.
        for byte in initial() {
            socket.write_all(&[byte]).unwrap();
        }
        socket.write_all(&[255, 239]).unwrap();
        let mut extra = [0; 64];
        assert_eq!(socket.read(&mut extra).unwrap(), 0);
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "TN3270",
        Duration::from_secs(1),
        || true,
    );
    peer.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("TN3270")
    );
    assert!(format!("{:?}", rows[0]).contains("LOGIN"));
    assert!(!format!("{:?}", rows[0]).contains("SECRET"));
}
#[test]
fn incomplete_negotiation_and_read_request_never_produce_a_screen_or_terminal_data_reply() {
    for payload in [
        vec![255, 254, 24],
        vec![255, 239],
        vec![0xf5, 0xc3, 0xc1],
        vec![255, 250, 24, 1, 255, 240],
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut offers = [0; 15];
            socket.read_exact(&mut offers).unwrap();
            socket.write_all(&payload).unwrap();
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            // The client rejects the incomplete exchange and may close with an
            // RST while unread bytes are still queued. Either a clean EOF or a
            // reset is acceptable; a terminal-data reply is not.
            match socket.read(&mut [0; 32]) {
                Ok(0) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected
                    ) => {}
                result => panic!("unexpected terminal data reply: {result:?}"),
            }
        });
        assert!(
            run(
                Endpoint {
                    address,
                    host: "localhost",
                    interface: "",
                    tls: false
                },
                Duration::from_secs(1),
                &mut || true
            )
            .is_err()
        );
        server.join().unwrap();
    }
    assert!(
        run(
            Endpoint {
                address: "127.0.0.1:9".parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: false
            },
            Duration::from_secs(1),
            &mut || false
        )
        .is_err()
    );
}

fn cics_panel(socket: &mut std::net::TcpStream, contents: &[u8]) {
    socket.write_all(&[0xf5, 0xc3]).unwrap();
    socket.write_all(contents).unwrap();
    socket.write_all(&[255, 239]).unwrap();
}
fn cics_input_fixture(socket: &mut std::net::TcpStream, expected: &[u8]) {
    let mut request = vec![0; expected.len() + 8];
    socket.read_exact(&mut request).unwrap();
    assert_eq!(&request[..6], &[0x7d, 0, expected.len() as u8, 0x11, 0, 0]);
    assert_eq!(&request[6..6 + expected.len()], expected);
    assert_eq!(&request[request.len() - 2..], &[255, 239]);
}
#[test]
fn configured_cics_performs_only_fixed_inquiries_and_optional_single_signon() {
    for authenticate in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut offers = [0; 15];
            socket.read_exact(&mut offers).unwrap();
            socket
                .write_all(&[255, 253, 24, 255, 250, 24, 1, 255, 240])
                .unwrap();
            let mut terminal = [0; 16];
            socket.read_exact(&mut terminal).unwrap();
            assert_eq!(&terminal, b"\xff\xfa\x18\x00IBM-3278-2\xff\xf0");
            socket
                .write_all(&[255, 251, 25, 255, 253, 25, 255, 251, 0, 255, 253, 0])
                .unwrap();
            cics_panel(&mut socket, &[0xc3, 0xc9, 0xc3, 0xe2]);
            if authenticate {
                let mut clear = [0; 3];
                socket.read_exact(&mut clear).unwrap();
                assert_eq!(clear, [0x6d, 255, 239]);
                cics_panel(&mut socket, &[]);
                cics_input_fixture(&mut socket, &[0xc3, 0xc5, 0xe2, 0xd5]);
                // Protected label, visible user field, nondisplay password field.
                cics_panel(
                    &mut socket,
                    &[
                        0x1d, 0x60, 0xc3, 0xc5, 0xe2, 0xd5, 0x11, 0, 79, 0x1d, 0x40, 0x11, 0, 159,
                        0x1d, 0x4c, 0x11, 0, 239, 0x1d, 0x60,
                    ],
                );
                let mut login = [0; 19];
                socket.read_exact(&mut login).unwrap();
                assert_eq!(&login[..6], &[0x7d, 0, 164, 0x11, 0, 80]);
                assert_eq!(&login[6..10], &[0xe4, 0xe2, 0xc5, 0xd9]);
                assert_eq!(&login[10..17], &[0x11, 0, 160, 0xd7, 0xc1, 0xe2, 0xe2]);
                assert_eq!(&login[17..19], &[255, 239]);
                cics_panel(
                    &mut socket,
                    &[0xc4, 0xc6, 0xc8, 0xc3, 0xc5, 0xf3, 0xf5, 0xf4, 0xf9],
                );
            }
            for expected in [
                &[
                    0xc3, 0xc5, 0xd4, 0xe3, 0x40, 0xc9, 0xd5, 0xd8, 0xe4, 0xc9, 0xd9, 0xc5, 0x40,
                    0xe2, 0xe8, 0xe2, 0xe3, 0xc5, 0xd4,
                ]
                .as_slice(),
                &[
                    0xc3, 0xc5, 0xd4, 0xe3, 0x40, 0xc9, 0xd5, 0xd8, 0xe4, 0xc9, 0xd9, 0xc5, 0x40,
                    0xc4, 0xe2, 0xd5, 0xc1, 0xd4, 0xc5,
                ]
                .as_slice(),
                &[
                    0xc3, 0xc5, 0xd4, 0xe3, 0x40, 0xc9, 0xd5, 0xd8, 0xe4, 0xc9, 0xd9, 0xc5, 0x40,
                    0xd3, 0xc9, 0xc2, 0xd9, 0xc1, 0xd9, 0xe8,
                ]
                .as_slice(),
                &[
                    0xc3, 0xc5, 0xd4, 0xe3, 0x40, 0xc9, 0xd5, 0xd8, 0xe4, 0xc9, 0xd9, 0xc5, 0x40,
                    0xe3, 0xc1, 0xe2, 0xd2,
                ]
                .as_slice(),
                &[
                    0xc3, 0xc5, 0xd4, 0xe3, 0x40, 0xc9, 0xd5, 0xd8, 0xe4, 0xc9, 0xd9, 0xc5, 0x40,
                    0xe3, 0xd9, 0xc1, 0xd5, 0xe2, 0xc1, 0xc3, 0xe3, 0xc9, 0xd6, 0xd5, 0x4d, 0x5c,
                    0x5d,
                ]
                .as_slice(),
                &[
                    0xc3, 0xc5, 0xd4, 0xe3, 0x40, 0xc9, 0xd5, 0xd8, 0xe4, 0xc9, 0xd9, 0xc5, 0x40,
                    0xd7, 0xd9, 0xd6, 0xc7, 0xd9, 0xc1, 0xd4, 0x4d, 0x5c, 0x5d,
                ]
                .as_slice(),
            ] {
                let mut pf3 = [0; 5];
                socket.read_exact(&mut pf3).unwrap();
                assert_eq!(pf3, [0xf3, 0, 0, 255, 239]);
                cics_panel(&mut socket, &[]);
                let mut clear = [0; 3];
                socket.read_exact(&mut clear).unwrap();
                assert_eq!(clear, [0x6d, 255, 239]);
                cics_panel(&mut socket, &[]);
                cics_input_fixture(&mut socket, expected);
                cics_panel(
                    &mut socket,
                    &[
                        0xd6, 0xa2, 0x93, 0x85, 0xa5, 0x85, 0x93, 0x4d, 0xf0, 0xf2, 0x4b, 0xf0,
                        0xf5, 0x4b, 0xf0, 0xf0, 0x5d, 0x40, 0xc1, 0xd7, 0xd7, 0xd3, 0xc9, 0xc4,
                        0x4d, 0xc5, 0xe7, 0xc1, 0xd4, 0xd7, 0xd3, 0xc5, 0x5d,
                    ],
                );
            }
            crate::native_transport_fixture::finish(socket);
        });
        let credentials = authenticate.then_some(("USER", "PASS"));
        let row = cics_inventory(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            credentials,
            Duration::from_secs(3),
            &mut || true,
        )
        .unwrap();
        server.join().unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(
            row.details
                .keys()
                .filter(|name| name.starts_with("CEMT INQUIRE "))
                .count(),
            6
        );
        assert!(row.details["CEMT INQUIRE SYSTEM"].contains(&"Oslevel: 02.05.00".into()));
        assert!(row.details["CEMT INQUIRE SYSTEM"].contains(&"APPLID: EXAMPLE".into()));
        let json = serde_json::to_string(&row).unwrap();
        assert!(!json.contains("PASS"));
    }
}
#[test]
fn cics_invalid_supplied_credentials_fail_before_transport() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    for credential in [
        ("", "PASS"),
        ("TOO_LONG_USER", "PASS"),
        ("USER", "bad\r\ncredential"),
    ] {
        assert!(
            cics_inventory(
                endpoint,
                Some(credential),
                Duration::from_secs(1),
                &mut || true
            )
            .is_err()
        );
    }
    assert!(listener.accept().is_err());
}
