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
