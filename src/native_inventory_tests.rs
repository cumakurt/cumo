// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{BufRead, BufReader, Read, Write};
#[test]
fn heuristic_greetings_and_display_markers_cannot_confirm_an_application_protocol() {
    for id in [
        "native-cccam-version",
        "native-skypev2-version",
        "native-cics-info",
    ] {
        let row = ResultRow {
            id: id.into(),
            status: "observed".into(),
            ..Default::default()
        };
        assert_eq!(confirmed_protocol(&[row]), None);
    }
    let screen = ResultRow {
        id: "native-tn3270-initial-screen".into(),
        status: "observed".into(),
        ..Default::default()
    };
    assert_eq!(confirmed_protocol(&[screen]), Some("TN3270"));
}
#[test]
fn native_transport_refinement_requires_supported_success_and_consistent_live_adapter_details() {
    let mut row = ResultRow {
        id: "native-nrpe-version".into(),
        status: "observed".into(),
        details: Details::from([("Validated transport".into(), vec!["tls".into()])]),
        ..Default::default()
    };
    assert_eq!(confirmed_transport(&[row.clone()]), Some("tls"));
    row.status = "not_assessed".into();
    assert_eq!(confirmed_transport(&[row.clone()]), None);
    row.status = "observed".into();
    row.id = "native-fixture-unknown".into();
    assert_eq!(confirmed_transport(&[row.clone()]), None);
    row.id = "native-giop-naming-list".into();
    let mut other = row.clone();
    other
        .details
        .insert("Validated transport".into(), vec!["tcp".into()]);
    assert_eq!(confirmed_transport(&[row.clone(), other.clone()]), None);
    assert_eq!(confirmed_transport(&[other]), Some("tcp"));
    for values in [vec![], vec!["udp".into()], vec!["tls".into(), "tcp".into()]] {
        row.details.insert("Validated transport".into(), values);
        assert_eq!(confirmed_transport(&[row.clone()]), None);
    }
    row.details.clear();
    assert_eq!(confirmed_transport(&[row]), None);
}
#[test]
fn confirmed_plaintext_protocol_overrides_implicit_tls_port_conventions() {
    assert!(!implicit_tls("FTP", 990));
    assert!(!implicit_tls("IMAP", 993));
    assert!(implicit_tls("", 993));
    assert!(implicit_tls("FTPS", 49152));
    assert!(implicit_tls("MQTTS", 49152));
    assert!(implicit_tls("", 8883));
    assert!(implicit_tls("RTSPS", 49152));
    assert!(implicit_tls("", 322));
    assert!(!implicit_tls("RTSP", 322));
    assert!(implicit_tls("ICAPS", 49152));
    assert!(!implicit_tls("ICAP", 1344));
    assert!(implicit_tls("LDAPS", 49152));
    assert!(implicit_tls("", 3269));
    assert!(!implicit_tls("LDAP", 636));
    assert!(!implicit_tls("", 389));
    assert!(implicit_tls("", 5223));
    assert!(implicit_tls("XMPPS", 49152));
    assert!(implicit_tls("XMPP-CLIENT-TLS", 49152));
    assert!(!implicit_tls("XMPP", 5223));
}
fn fixture(protocol: &str, greeting: &str, steps: Vec<(&str, &str)>) -> ResultRow {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let greeting = greeting.to_owned();
    let steps: Vec<_> = steps
        .into_iter()
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .collect();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(greeting.as_bytes()).unwrap();
        let mut input = BufReader::new(socket.try_clone().unwrap());
        for (expected, response) in steps {
            let mut line = String::new();
            input.read_line(&mut line).unwrap();
            assert_eq!(line, expected);
            socket.write_all(response.as_bytes()).unwrap();
        }
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let mut end = [0];
        assert_eq!(socket.read(&mut end).unwrap(), 0);
    });
    let mut rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        protocol,
        Duration::from_millis(500),
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows.remove(0)
}
#[test]
fn capabilities_preserve_values_and_completion_boundaries() {
    let imap = fixture(
        "IMAP",
        "* ok IMAP4rev1\r\n",
        vec![(
            "cumo1 CAPABILITY\r\n",
            "* capability IMAP4rev1 AUTH=PLAIN STARTTLS IDLE\r\ncumo1 ok done\r\n",
        )],
    );
    assert_eq!(imap.status, "observed");
    assert!(imap.details["Capabilities"].contains(&"AUTH=PLAIN".into()));
    let pop = fixture(
        "POP3",
        "+OK POP3\r\n",
        vec![(
            "CAPA\r\n",
            "+OK capabilities\r\nSASL PLAIN LOGIN\r\nUIDL\r\nSTLS\r\n.\r\n",
        )],
    );
    assert!(pop.details["Capabilities"].contains(&"SASL PLAIN LOGIN".into()));
    let bad = fixture(
        "IMAP",
        "* OK IMAP4rev1\r\n",
        vec![(
            "cumo1 CAPABILITY\r\n",
            "* CAPABILITY IDLE\r\nother OK done\r\n",
        )],
    );
    assert_eq!(bad.status, "not_assessed");
    let pop = fixture(
        "POP3",
        "+OK POP3\r\n",
        vec![("CAPA\r\n", "+OK capabilities\r\nUIDL\r\n")],
    );
    assert_eq!(pop.status, "not_assessed");
}
#[test]
fn smtp_and_ftp_send_only_inventory_commands() {
    let smtp = fixture(
        "SMTP",
        "220 server ESMTP\r\n",
        vec![
            (
                "EHLO cumo.invalid\r\n",
                "250-server\r\n250 AUTH PLAIN LOGIN\r\n",
            ),
            ("HELP\r\n", "214-Commands\r\n214 HELP QUIT\r\n"),
        ],
    );
    assert_eq!(smtp.details["HELP status"], ["214"]);
    let ftp = fixture(
        "FTP",
        "220 FTP server\r\n",
        vec![
            ("SYST\r\n", "215 UNIX Type: L8\r\n"),
            ("STAT\r\n", "530 Login required\r\n"),
        ],
    );
    assert_eq!(ftp.details["STAT status"], ["530"]);
}
#[test]
fn rsync_requires_the_terminator_and_never_selects_modules() {
    let row = fixture(
        "Rsync",
        "@RSYNCD: 31.0\n",
        vec![
            ("@RSYNCD: 29.0\n", ""),
            ("\n", "public\tRead only\narchive\tBackups\n@RSYNCD: EXIT\n"),
        ],
    );
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Modules"].len(), 2);
    let bad = fixture(
        "Rsync",
        "@RSYNCD: 31.0\n",
        vec![("@RSYNCD: 29.0\n", ""), ("\n", "public\tRead only\n")],
    );
    assert_eq!(bad.status, "not_assessed");
}
#[test]
fn socks_matches_each_offer_without_connecting_through_proxy() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in 0..3 {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0; 3];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request, [5, 1, method]);
            socket
                .write_all(&[5, if method == 1 { 255 } else { method }])
                .unwrap();
            let mut rest = [0];
            assert_eq!(socket.read(&mut rest).unwrap(), 0);
        }
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "SOCKS5",
        Duration::from_millis(500),
        || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].details["Accepted methods"].len(), 2);
    assert_eq!(rows[0].details["Rejected methods"], ["GSSAPI"]);
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("SOCKS5")
    );
}
#[test]
fn cancellation_and_known_different_protocol_do_not_connect() {
    let endpoint = Endpoint {
        address: "127.0.0.1:1080".parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(run(endpoint, "SOCKS5", Duration::from_millis(50), || false).is_empty());
    assert!(run(endpoint, "HTTP", Duration::from_millis(50), || true).is_empty());
}
#[test]
fn daytime_reads_only_a_single_line_and_preserves_server_claim() {
    let row = fixture("Daytime", "Thu Oct 22 12:00:00 UTC 2026\r\n", vec![]);
    assert_eq!(
        row.details["Reported text"],
        ["Thu Oct 22 12:00:00 UTC 2026"]
    );
}
#[test]
fn rfc868_uses_a_complete_network_order_reply_without_sending_commands() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(&2208988800u32.to_be_bytes()).unwrap();
        socket.shutdown(std::net::Shutdown::Write).unwrap();
        let mut bytes = [0];
        assert_eq!(socket.read(&mut bytes).unwrap(), 0);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "Time",
        Duration::from_millis(500),
        || true,
    );
    server.join().unwrap();
    assert_eq!(row[0].details["Reported UTC"], ["1970-01-01 00:00:00"]);
}

#[test]
fn smtp_port_context_requires_current_protocol_success_and_does_not_assign_risk() {
    let mut base = observed(
        "native-smtp-commands",
        "SMTP capabilities",
        Details::new(),
        "fixture",
    );
    for port in [25, 465, 587, 2525, 49152] {
        let row = smtp_port_context(&base, port, true).unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(row.severity, "info");
        assert_eq!(row.details["Initial connection transport"], ["TLS"]);
        assert_eq!(
            row.details["Port profile relation"][0].starts_with("Within"),
            [25, 465, 587].contains(&port)
        );
        assert!(crate::protocol_checks::validate(&[row]));
    }
    base.status = "not_assessed".into();
    assert!(smtp_port_context(&base, 2525, false).is_none());
    base.status = "observed".into();
    base.id = "native-ftp-system".into();
    assert!(smtp_port_context(&base, 25, false).is_none());
}
#[test]
fn smtp_alternate_port_context_follows_only_a_successful_selected_exchange() {
    for accepted in [false, true] {
        let rows = crate::native_transport_fixture::run("SMTP", move |mut socket| {
            socket.write_all(b"220 fixture SMTP\r\n").unwrap();
            assert_eq!(
                crate::native_transport_fixture::bytes(&mut socket, 19),
                b"EHLO cumo.invalid\r\n"
            );
            if accepted {
                socket.write_all(b"250 fixture\r\n").unwrap();
                assert_eq!(
                    crate::native_transport_fixture::bytes(&mut socket, 6),
                    b"HELP\r\n"
                );
                socket.write_all(b"502 unsupported\r\n").unwrap();
            } else {
                socket.write_all(b"550 denied\r\n").unwrap();
            }
            crate::native_transport_fixture::finish(socket);
        });
        assert_eq!(
            rows.iter().any(|row| row.id == "native-smtp-port-context"),
            accepted
        );
    }
}

#[test]
fn configured_rdp_inventory_preserves_outer_tls_and_never_sends_plaintext_fallback() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run_configured(
        Endpoint {
            address: listener.local_addr().unwrap(),
            host: "selected.invalid",
            interface: "",
            tls: true,
        },
        "RDP",
        &crate::advanced::Options::default(),
        &[],
        &crate::auth::AuditConfig::default(),
        Duration::from_millis(100),
        || true,
    );
    assert!(
        rows.iter()
            .any(|row| row.id == "native-rdp-enum-encryption" && row.status == "not_assessed")
    );
    assert!(listener.accept().is_err());
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn configured_ircs_channel_inventory_never_downgrades_to_plaintext() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..2 {
            let until = std::time::Instant::now() + Duration::from_secs(3);
            let mut socket = loop {
                match listener.accept() {
                    Ok((socket, _)) => break socket,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        assert!(
                            std::time::Instant::now() < until,
                            "expected both TLS requests"
                        );
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(error) => panic!("{error}"),
                }
            };
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut prefix = [0];
            socket.read_exact(&mut prefix).unwrap();
            assert_eq!(
                prefix,
                [0x16],
                "TLS service aliases must never transmit plaintext IRC registration"
            );
        }
    });
    let options = crate::advanced::Options {
        extended_checks: true,
        irc_guest_inventory: true,
        irc_channels: vec!["#ops".into()],
        ..Default::default()
    };
    let rows = run_configured(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        "IRCS",
        &options,
        &[address.port()],
        &crate::auth::AuditConfig::default(),
        Duration::from_millis(300),
        || true,
    );
    server.join().unwrap();
    assert!(
        rows.iter()
            .any(|row| row.id == "native-irc-botnet-channels" && row.status == "not_assessed")
    );
}
