// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::{IpAddr, TcpListener};

fn fixture(mode: u8) -> (Vec<ResultRow>, Vec<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let octets = match address.ip() {
        IpAddr::V4(v4) => v4.octets(),
        _ => panic!("expected ipv4"),
    };
    let high = format!(
        "PORT {},{},{},{},80,80\r\n",
        octets[0], octets[1], octets[2], octets[3]
    );
    let low = format!(
        "PORT {},{},{},{},0,80\r\n",
        octets[0], octets[1], octets[2], octets[3]
    );
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket.write_all(b"220 Fixture FTP\r\n").unwrap();
        let mut input = BufReader::new(socket.try_clone().unwrap());
        let mut seen = Vec::new();
        loop {
            let mut command = String::new();
            if input.read_line(&mut command).unwrap() == 0 {
                break;
            }
            seen.push(command.clone());
            let reply = if command == "AUTH TLS\r\n" {
                "502 Unsupported\r\n"
            } else if command == "USER anonymous\r\n" {
                "331 need password\r\n"
            } else if command == "PASS cumo@cumo.invalid\r\n" {
                "230 Anonymous accepted\r\n"
            } else if command == high {
                match mode {
                    0 | 1 => "200 PORT ok\r\n",
                    _ => "500 PORT denied\r\n",
                }
            } else if command == low {
                match mode {
                    0 => "200 PORT ok\r\n",
                    _ => "500 PORT denied\r\n",
                }
            } else if command == "QUIT\r\n" {
                "221 Goodbye\r\n"
            } else {
                "500 unexpected\r\n"
            };
            socket.write_all(reply.as_bytes()).unwrap();
            if command == "QUIT\r\n" || (mode == 2 && command == high) {
                if mode == 2 && command == high {
                    // Client still sends QUIT after high-port denial.
                    continue;
                }
                break;
            }
        }
        crate::native_transport_fixture::finish(socket);
        seen
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    );
    let seen = server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    (rows, seen)
}

#[test]
fn both_port_acceptances_are_a_qualified_bounce_risk() {
    let (rows, requests) = fixture(0);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-ftp-bounce");
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(requests.iter().any(|r| r.ends_with(",80,80\r\n")));
    assert!(requests.iter().any(|r| r.ends_with(",0,80\r\n")));
    assert!(!requests.iter().any(|r| {
        let u = r.to_ascii_uppercase();
        u.starts_with("PASV")
            || u.starts_with("EPSV")
            || u.starts_with("LIST")
            || u.starts_with("RETR")
    }));
}

#[test]
fn high_only_acceptance_is_observed_without_risk() {
    let (rows, _) = fixture(1);
    assert_eq!(rows[0].status, "observed");
    assert_ne!(rows[0].status, "risk_indicator");
}

#[test]
fn denied_high_port_is_observed_without_low_port_probe() {
    let (rows, requests) = fixture(2);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        requests.iter().filter(|r| r.starts_with("PORT ")).count(),
        1
    );
}

#[test]
fn cancel_sends_no_commands() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });
    assert!(
        run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || false,
        )
        .is_empty()
    );
    server.join().unwrap();
}
