// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::Write;
#[test]
fn literal_echo_scope_has_no_implicit_dns_multicast_or_zone_dependent_destination() {
    let mut options = crate::advanced::Options {
        extended_checks: false,
        ..Default::default()
    };
    assert!(options.socks_echo_target.is_empty());
    options.socks_echo_target = "192.0.2.9:7007".into();
    assert!(crate::advanced::validate(&options).is_err());
    options.extended_checks = true;
    assert!(crate::advanced::validate(&options).is_ok());
    options.tcp = false;
    assert!(crate::advanced::validate(&options).is_err());
    assert!(validate("").is_ok());
    assert!(validate("127.0.0.1:7").is_ok());
    assert!(validate("[2001:db8::1]:7007").is_ok());
    for target in [
        "example.test:7",
        "127.0.0.1:0",
        "0.0.0.0:7",
        "224.0.0.1:7",
        "255.255.255.255:7",
        "[::]:7",
        "[ff02::1]:7",
        "[fe80::1]:7",
        "[::1%1]:7",
    ] {
        assert!(validate(target).is_err(), "{target}");
    }
    assert_eq!(
        connect_request("192.0.2.9:7007".parse().unwrap()),
        [5, 1, 0, 1, 192, 0, 2, 9, 0x1b, 0x5f]
    );
    let row = run(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "proxy.example.test",
            interface: "",
            tls: false,
        },
        "192.0.2.9:7007",
        "192.0.2.0/24",
        Duration::from_secs(1),
        &mut || panic!("excluded target must not touch transport"),
    );
    assert_eq!(row.status, "not_assessed");
    assert!(row.details.contains_key("Scope assessment"));
}
#[test]
fn method_rejection_never_sends_connect_or_credentials_and_cancellation_precedes_transport() {
    for method in [255, 2] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut hello = [0; 3];
            peer.read_exact(&mut hello).unwrap();
            assert_eq!(hello, [5, 1, 0]);
            peer.write_all(&[5, method]).unwrap();
            assert_eq!(peer.read(&mut [0; 64]).unwrap(), 0);
        });
        let row = run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "192.0.2.9:7007",
            "",
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(
            row.status,
            if method == 255 {
                "observed"
            } else {
                "not_assessed"
            }
        );
        assert!(!row.details.contains_key("CONNECT reply"));
    }
    let row = run(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        "192.0.2.9:7007",
        "",
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(row.status, "not_assessed");
    assert!(!row.details.contains_key("CONNECT reply"));
}
#[test]
fn private_real_relay_forwards_only_one_fresh_echo_and_closes_both_channels() {
    let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let target = echo.local_addr().unwrap();
    let echoed = std::thread::spawn(move || {
        let (mut socket, _) = echo.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut nonce = [0; 44];
        socket.read_exact(&mut nonce).unwrap();
        assert!(nonce.starts_with(b"CUMO-ECHO:"));
        assert!(nonce.ends_with(b"\r\n"));
        assert!(nonce[10..42].iter().all(u8::is_ascii_hexdigit));
        socket.write_all(&nonce).unwrap();
        assert_eq!(socket.read(&mut [0; 16]).unwrap(), 0);
    });
    let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = proxy.local_addr().unwrap();
    let relayed = std::thread::spawn(move || {
        let (mut client, _) = proxy.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut hello = [0; 3];
        client.read_exact(&mut hello).unwrap();
        assert_eq!(hello, [5, 1, 0]);
        client.write_all(&[5, 0]).unwrap();
        let mut request = [0; 10];
        client.read_exact(&mut request).unwrap();
        assert_eq!(request.as_slice(), connect_request(target));
        let mut destination = std::net::TcpStream::connect(target).unwrap();
        destination
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        client
            .write_all(&[5, 0, 0, 1, 192, 0, 2, 99, 0, 7])
            .unwrap();
        let mut nonce = [0; 44];
        client.read_exact(&mut nonce).unwrap();
        destination.write_all(&nonce).unwrap();
        destination.read_exact(&mut nonce).unwrap();
        client.write_all(&nonce).unwrap();
        assert_eq!(client.read(&mut [0; 16]).unwrap(), 0);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &target.to_string(),
        "",
        Duration::from_secs(1),
        &mut || true,
    );
    relayed.join().unwrap();
    echoed.join().unwrap();
    assert_eq!(row.status, "risk_indicator");
    assert!(
        row.details
            .contains_key("Controlled forwarding observation")
    );
    assert!(!format!("{row:?}").contains("192.0.2.99"));
    assert!(!format!("{row:?}").contains("CUMO-ECHO:"));
}
#[test]
fn explicit_connect_denial_or_wrong_nonce_never_establishes_forwarding() {
    for status in [0, 2] {
        let proxy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = proxy.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut client, _) = proxy.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            client.read_exact(&mut [0; 3]).unwrap();
            client.write_all(&[5, 0]).unwrap();
            client.read_exact(&mut [0; 10]).unwrap();
            client
                .write_all(&[5, status, 0, 1, 0, 0, 0, 0, 0, 0])
                .unwrap();
            if status == 0 {
                let mut nonce = [0; 44];
                client.read_exact(&mut nonce).unwrap();
                nonce[10] ^= 1;
                client.write_all(&nonce).unwrap();
            }
            assert_eq!(client.read(&mut [0; 16]).unwrap(), 0);
        });
        let row = run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "192.0.2.9:7007",
            "",
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(row.status, "observed");
        assert!(
            !row.details
                .contains_key("Controlled forwarding observation")
        );
    }
}
