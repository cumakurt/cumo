// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{BufRead, BufReader, Write};
fn fixture(steps: Vec<(&'static str, &'static str)>) -> Vec<ResultRow> {
    crate::native_transport_fixture::run("FTP", move |mut socket| {
        socket.write_all(b"220 Fixture FTP\r\n").unwrap();
        let mut input = BufReader::new(socket.try_clone().unwrap());
        for (expected, response) in steps {
            let mut command = String::new();
            input.read_line(&mut command).unwrap();
            assert_eq!(command, expected);
            socket.write_all(response.as_bytes()).unwrap();
        }
        drop(input);
        crate::native_transport_fixture::finish(socket);
    })
}
#[test]
fn ftp_fallback_is_one_public_anonymous_control_login_then_system_status_and_quit_only() {
    let rows = fixture(vec![
        ("SYST\r\n", "530 Login required\r\n"),
        ("AUTH TLS\r\n", "502 Unsupported\r\n"),
        ("USER anonymous\r\n", "331 Public email required\r\n"),
        ("PASS cumo@cumo.invalid\r\n", "230 Anonymous accepted\r\n"),
        ("SYST\r\n", "215 UNIX Type: L8\r\n"),
        (
            "STAT\r\n",
            "211-Server status\r\nPublic metadata\r\n211 End\r\n",
        ),
        ("QUIT\r\n", "221 Goodbye\r\n"),
    ]);
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["SYST status"], ["215"]);
    assert_eq!(
        rows[0].details["SYST request outcomes"],
        ["Reply 530", "Reply 215"]
    );
    assert_eq!(rows[1].status, "observed");
    assert_eq!(rows[1].details["Anonymous PASS status"], ["230"]);
    assert!(rows[1].details["Cleanup"][0].contains("QUIT completed"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("cumo@"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("FTP")
    );
}
#[test]
fn ftp_user_acceptance_or_denial_does_not_guess_passwords_accounts_or_directory_permissions() {
    for (user_status, user_reply) in [
        (230, "230 Accepted\r\n"),
        (530, "530 Rejected\r\n"),
        (332, "332 Account required\r\n"),
    ] {
        let mut steps = vec![
            ("SYST\r\n", "503 Login required\r\n"),
            ("AUTH TLS\r\n", "500 Unsupported\r\n"),
            ("USER anonymous\r\n", user_reply),
        ];
        if user_status == 230 {
            steps.push(("SYST\r\n", "215 Unverified system ad\r\n"));
        }
        steps.push(("STAT\r\n", "530 No status allowed\r\n"));
        if user_status == 230 {
            steps.push(("QUIT\r\n", "221 Goodbye\r\n"));
        }
        let rows = fixture(steps);
        assert_eq!(rows[1].status, "observed");
        assert!(!rows[1].details.contains_key("Anonymous PASS status"));
        assert_eq!(
            rows[1].details["Anonymous USER status"],
            [user_status.to_string()]
        );
        assert!(rows.iter().all(|row| row.severity == "info"));
    }
    let rows = fixture(vec![
        ("SYST\r\n", "530 Login required\r\n"),
        ("AUTH TLS\r\n", "502 Unsupported\r\n"),
        ("USER anonymous\r\n", "331 Public email required\r\n"),
        ("PASS cumo@cumo.invalid\r\n", "530 Rejected\r\n"),
        ("STAT\r\n", "530 Status denied\r\n"),
    ]);
    assert_eq!(rows[1].details["Anonymous PASS status"], ["530"]);
    assert!(!rows[1].details.contains_key("Cleanup"));
}
#[test]
fn ftp_tls_policy_denial_or_failed_upgrade_never_sends_plaintext_login_or_cleanup() {
    let rows = fixture(vec![
        ("SYST\r\n", "530 Login required\r\n"),
        ("AUTH TLS\r\n", "534 Policy denies\r\n"),
    ]);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[1].status, "not_assessed");
    assert!(!rows[1].details.contains_key("Anonymous USER status"));
    let rows = crate::native_transport_fixture::run("FTP", |mut socket| {
        socket.write_all(b"220 Fixture FTP\r\n").unwrap();
        assert_eq!(
            crate::native_transport_fixture::bytes(&mut socket, 6),
            b"SYST\r\n"
        );
        socket.write_all(b"530 Login required\r\n").unwrap();
        assert_eq!(
            crate::native_transport_fixture::bytes(&mut socket, 10),
            b"AUTH TLS\r\n"
        );
        socket.write_all(b"234 Continue TLS\r\n").unwrap();
        let header = crate::native_transport_fixture::bytes(&mut socket, 5);
        assert_eq!(&header[..2], &[22, 3]);
        let length = u16::from_be_bytes(header[3..5].try_into().unwrap()) as usize;
        crate::native_transport_fixture::bytes(&mut socket, length);
        socket.write_all(&[21, 3, 3, 0, 2, 2, 40]).unwrap();
        use std::io::Read;
        let mut remaining = Vec::new();
        let _ = socket.read_to_end(&mut remaining);
        assert!(
            !remaining
                .windows(5)
                .any(|part| part == b"USER " || part == b"PASS " || part == b"QUIT\r")
        );
    });
    assert_eq!(rows[0].details["SYST status"], ["530"]);
    assert_eq!(rows[1].status, "not_assessed");
    assert!(!rows[1].details.contains_key("Anonymous USER status"));
}
#[test]
fn ftp_successful_syst_is_preserved_after_later_truncation_and_does_not_trigger_login() {
    let rows = fixture(vec![
        ("SYST\r\n", "215 UNIX Type: L8\r\n"),
        ("STAT\r\n", "211-Incomplete status\r\n"),
    ]);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["SYST status"], ["215"]);
    assert!(rows[0].details.contains_key("Remaining assessment"));
    let rows = fixture(vec![
        ("SYST\r\n", "500 Unsupported\r\n"),
        ("STAT\r\n", "530 Permission denied\r\n"),
    ]);
    assert_eq!(rows.len(), 1);
    assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
}
#[test]
fn ftp_cancelled_or_nonunicast_never_connects() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    for row in [
        run(endpoint, Duration::from_secs(1), &mut || false).remove(0),
        run(
            Endpoint {
                address: "224.0.0.1:21".parse().unwrap(),
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || true,
        )
        .remove(0),
    ] {
        assert_eq!(row.status, "not_assessed");
    }
    assert!(listener.accept().is_err());
}

#[test]
#[ignore = "requires OpenSSL, Python and local TLS sockets"]
fn ftp_anonymous_system_fallback_uses_real_explicit_and_implicit_tls_without_data_operations() {
    use std::process::{Command, Stdio};
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("cumo-ftp-tls")));
    std::fs::create_dir(&directory.0).unwrap();
    let cert = directory.0.join("cert.pem");
    let key = directory.0.join("key.pem");
    assert!(
        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-out"
            ])
            .arg(&cert)
            .arg("-keyout")
            .arg(&key)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let script = r#"
import socket,ssl,sys
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.num_tickets=0;context.load_cert_chain(sys.argv[1],sys.argv[2])
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(2);listener.settimeout(5)
print(listener.getsockname()[1],flush=True)
def command(sock,expected,response):
    line=b''
    while not line.endswith(b'\r\n'):
        part=sock.recv(1);assert part;line+=part;assert len(line)<128
    assert line==expected,(line,expected)
    sock.sendall(response)
for implicit in [False,True]:
    raw,_=listener.accept();raw.settimeout(3)
    secure=context.wrap_socket(raw,server_side=True) if implicit else raw
    secure.sendall(b'220 Fixture FTP\r\n')
    command(secure,b'SYST\r\n',b'530 Login required\r\n')
    if not implicit:
        command(secure,b'AUTH TLS\r\n',b'234 Continue TLS\r\n')
        secure=context.wrap_socket(secure,server_side=True)
    command(secure,b'USER anonymous\r\n',b'331 Public email required\r\n')
    command(secure,b'PASS cumo@cumo.invalid\r\n',b'230 Anonymous accepted\r\n')
    command(secure,b'SYST\r\n',b'215 UNIX Type: L8\r\n')
    command(secure,b'STAT\r\n',b'211-Server status\r\n211 Anonymous control profile\r\n')
    command(secure,b'QUIT\r\n',b'221 Goodbye\r\n')
    try: assert secure.recv(1)==b'', 'unexpected data, file or additional control command'
    except (ConnectionResetError,ssl.SSLEOFError): pass
    secure.close()
listener.settimeout(.1)
try: listener.accept();raise AssertionError('unexpected data connection or control retry')
except socket.timeout: pass
"#;
    let mut running = Running(
        Command::new("python3")
            .args(["-u", "-c", script])
            .arg(&cert)
            .arg(&key)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(running.0.stdout.take().unwrap());
    let mut port = String::new();
    output.read_line(&mut port).unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    for protocol in ["FTP", "FTPS"] {
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            protocol,
            Duration::from_secs(1),
            || true,
        );
        assert!(crate::protocol_checks::validate(&rows));
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[0].details["SYST status"], ["215"]);
        assert_eq!(rows[1].status, "observed");
        assert!(rows[1].details["Control transport"][0].contains("TLS"));
        assert_eq!(rows[1].details["Anonymous PASS status"], ["230"]);
        assert!(!serde_json::to_string(&rows).unwrap().contains("cumo@"));
    }
    assert!(running.0.wait().unwrap().success());
}

#[test]
fn anonymous_listing_pins_epsv_data_and_projects_modes_without_file_operations() {
    use std::net::TcpListener;
    let data = TcpListener::bind("127.0.0.1:0").unwrap();
    let data_port = data.local_addr().unwrap().port();
    let control = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = control.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = control.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(b"220 Test\r\n").unwrap();
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        for (expected, response) in [
            ("AUTH TLS\r\n", "502 Unsupported\r\n".into()),
            ("USER anonymous\r\n", "230 Accepted\r\n".into()),
            (
                "EPSV\r\n",
                format!("229 Extended passive (|||{data_port}|)\r\n"),
            ),
            ("LIST\r\n", "150 Opening data\r\n".into()),
        ] {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, expected);
            socket.write_all(response.as_bytes()).unwrap();
        }
        let (mut transfer, peer) = data.accept().unwrap();
        assert_eq!(peer.ip(), address.ip());
        transfer.write_all(b"-rw-rw-r-- 1 ftp ftp 12 Jan 01 2026 public.txt\r\ndr-xr-xr-x 2 ftp ftp 0 Jan 01 2026 archive\r\n").unwrap();
        drop(transfer);
        socket.write_all(b"226 Listing finished\r\n").unwrap();
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "QUIT\r\n");
        socket.write_all(b"221 Goodbye\r\n").unwrap();
        drop(reader);
        crate::native_transport_fixture::finish(socket);
    });
    let row = anonymous_listing(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &[data_port],
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Directory listing"].len(), 2);
    assert_eq!(row.details["Advertised writable modes"].len(), 1);
    assert!(
        row.details["Advertised writable modes"][0]
            .contains("effective anonymous write not tested")
    );
}
#[test]
fn anonymous_listing_rejects_out_of_scope_epsv_before_connect_or_list() {
    let data = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = data.local_addr().unwrap().port();
    data.set_nonblocking(true).unwrap();
    let control = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = control.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = control.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket.write_all(b"220 Test\r\n").unwrap();
        let mut reader = BufReader::new(socket.try_clone().unwrap());
        for (expected, response) in [
            ("AUTH TLS\r\n", "502 Unsupported\r\n".into()),
            ("USER anonymous\r\n", "230 Accepted\r\n".into()),
            ("EPSV\r\n", format!("229 Passive (|||{port}|)\r\n")),
            ("QUIT\r\n", "221 Goodbye\r\n".into()),
        ] {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            assert_eq!(line, expected);
            socket.write_all(response.as_bytes()).unwrap();
        }
    });
    let allowed = if port == 65535 { port - 1 } else { port + 1 };
    let row = anonymous_listing(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &[allowed],
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(row.details["Data scope"][0].contains("outside explicitly selected"));
    assert!(data.accept().is_err());
    for invalid in [
        "229 Passive (127.0.0.1,1234)",
        "229 Passive (|||0|)",
        "229 Passive (|||65536|)",
        "229 Passive (||127.0.0.1|1234|)",
    ] {
        assert!(passive_port(&[invalid.into()]).is_err());
    }
}
