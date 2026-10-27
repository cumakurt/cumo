// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    thread,
};
fn audit() -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        protocols: vec![],
        usernames: vec!["fixture<&user".into()],
        passwords: vec!["fixture<&password".into()],
        max_attempts: 1,
        ..Default::default()
    }
}
fn expected_auth() -> &'static [u8] {
    b"<authenticate><credentials><username>fixture&lt;&amp;user</username><password>fixture&lt;&amp;password</password></credentials></authenticate>"
}
fn peer(
    auth: &'static [u8],
    reply: Option<Vec<u8>>,
) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let task = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = vec![0; expected_auth().len()];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(request, expected_auth());
        socket.write_all(auth).unwrap();
        if let Some(reply) = reply {
            let mut request = vec![0; b"<get_targets/>".len()];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request, b"<get_targets/>");
            for part in reply.chunks(7) {
                if socket.write_all(part).is_err() {
                    break;
                }
            }
        }
        let mut extra = [0; 1];
        assert!(
            matches!(socket.read(&mut extra), Ok(0) | Err(_)),
            "unexpected follow-up request"
        );
    });
    (address, task)
}
fn exchange(auth: &'static [u8], reply: Option<Vec<u8>>) -> (ResultRow, Result<(), Error>) {
    let (address, server) = peer(auth, reply);
    let config = audit();
    let mut row = crate::native_wire::failed(ID, TITLE, Error::InvalidResponse);
    let mut active = || true;
    let mut session = Session::connect(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Instant::now() + Duration::from_secs(2),
        &mut active,
    )
    .unwrap();
    let result = inventory(&mut session, credentials(&config).unwrap(), &mut row);
    drop(session);
    server.join().unwrap();
    (row, result)
}
#[test]
fn exact_authentication_gate_and_fragmented_management_inventory_never_follow_returned_hosts() {
    let (row, result) = exchange(b"<authenticate_response status=\"200\"/>", Some(b"<get_targets_response status=\"200\"><target id=\"discard\"><name>fixture&lt;&amp;password network</name><hosts>203.0.113.9,https://outside.invalid/</hosts><port_list><name>ignored nested name</name></port_list></target><target><name>second</name><hosts>192.0.2.0/24</hosts></target><target_count><filtered>500</filtered></target_count></get_targets_response>".to_vec()));
    result.unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Configured target name advertisements"],
        ["[redacted] network", "second"]
    );
    assert_eq!(row.details["Returned target count"], ["2"]);
    assert!(
        !serde_json::to_string(&row)
            .unwrap()
            .contains("fixture<&password")
    );
    assert!(crate::protocol_checks::validate(&[row]));
}
#[test]
fn denied_authentication_never_sends_inventory_and_denied_inventory_is_unassessed() {
    let (row, result) = exchange(
        b"<authenticate_response status=\"400\" status_text=\"secret ignored\"/>",
        None,
    );
    result.unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(!row.details.contains_key("Target response status"));
    let (row, result) = exchange(
        b"<authenticate_response status=\"200\"/>",
        Some(b"<get_targets_response status=\"403\"/>".to_vec()),
    );
    result.unwrap();
    assert_eq!(row.status, "not_assessed");
}
#[test]
fn malformed_xml_entities_ambiguous_fields_wrong_status_and_limits_fail_closed() {
    for body in [
        b"<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/passwd'>]><get_targets_response status=\"200\"/>".to_vec(),
        b"<get_targets_response status=\"200\"><target><name>&external;</name><hosts>x</hosts></target></get_targets_response>".to_vec(),
        b"<get_targets_response status=\"200\"><target><name>x</name><name>y</name><hosts>x</hosts></target></get_targets_response>".to_vec(),
        b"<other status=\"200\"/>".to_vec(),
        b"<get_targets_response status=\"0200\"/>".to_vec(),
        b"<get_targets_response status=\"200\"/><extra/>".to_vec(),
        format!("<get_targets_response status=\"200\"><target><name>{}</name><hosts>x</hosts></target></get_targets_response>", "x".repeat(513)).into_bytes(),
        format!("<get_targets_response status=\"200\">{}</get_targets_response>", "<target><name>x</name><hosts>x</hosts></target>".repeat(129)).into_bytes(),
        format!("<get_targets_response status=\"200\">{}", "x".repeat(33000)).into_bytes(),
    ] {
        let (row, result) = exchange(b"<authenticate_response status=\"200\"/>", Some(body));
        assert!(result.is_err());
        assert_eq!(row.status, "not_assessed");
    }
    let (_, result) = exchange(b"<wrong status=\"200\"/>", None);
    assert_eq!(result, Err(Error::InvalidResponse));
}
#[test]
fn explicit_account_tls_scope_and_cancellation_gate_before_credentials() {
    let endpoint = Endpoint {
        address: "127.0.0.1:1".parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    let config = audit();
    assert!(
        run(endpoint, &config, Duration::from_secs(1), &mut || panic!(
            "plaintext must not connect"
        ))[0]
            .details["Assessment"][0]
            .contains("TLS")
    );
    let mut multiple = audit();
    multiple.passwords.push("second".into());
    assert!(credentials(&multiple).is_none());
    let mut defaults = audit();
    defaults.factory_defaults = true;
    assert!(credentials(&defaults).is_none());
    let row = run(
        Endpoint {
            tls: true,
            ..endpoint
        },
        &config,
        Duration::from_secs(1),
        &mut || false,
    )
    .remove(0);
    assert!(row.details["Assessment"][0].contains("cancelled"));
    assert!(selected(9390, ""));
    assert!(selected(44000, "GMP"));
    assert!(!selected(443, "HTTPS"));
}
#[test]
#[ignore = "requires openssl, python3 and loopback TLS sockets"]
fn real_tls_same_session_authentication_gate_inventory_and_secret_redaction() {
    use std::{
        fs,
        io::BufRead,
        process::{Command, Stdio},
    };
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Process(std::process::Child);
    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("omp-tls-fixture")));
    fs::create_dir(&directory.0).unwrap();
    assert!(
        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-keyout",
                "key.pem",
                "-out",
                "cert.pem"
            ])
            .current_dir(&directory.0)
            .output()
            .unwrap()
            .status
            .success()
    );
    let script = r#"
import socket,ssl
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('cert.pem','key.pem')
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(1)
print(s.getsockname()[1],flush=True)
try:
 with ctx.wrap_socket(s.accept()[0],server_side=True) as c:
  c.settimeout(3)
  assert c.recv(1)==b'', 'credentials sent before TLS trust'
except ssl.SSLError:
 pass
print('UNTRUSTED_REJECTED',flush=True)
with ctx.wrap_socket(s.accept()[0],server_side=True) as c:
 c.settimeout(3)
 auth=b''
 while not auth.endswith(b'</authenticate>'): auth+=c.recv(1)
 assert auth==b'<authenticate><credentials><username>fixture&lt;&amp;user</username><password>fixture&lt;&amp;password</password></credentials></authenticate>'
 c.sendall(b'<authenticate_response status="200"/>')
 request=b''
 while not request.endswith(b'/>'): request+=c.recv(1)
 assert request==b'<get_targets/>'
 c.sendall(b'<get_targets_response status="200"><target><name>fixture&lt;&amp;password</name><hosts>203.0.113.254</hosts></target></get_targets_response>')
 assert c.recv(1)==b''
print('FIXTURE_OK',flush=True)
"#;
    let mut server = Process(
        Command::new("python3")
            .args(["-u", "-c", script])
            .current_dir(&directory.0)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let mut stdout = std::io::BufReader::new(server.0.stdout.take().unwrap());
    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let port: u16 = line.trim().parse().unwrap();
    let endpoint = Endpoint {
        address: ([127, 0, 0, 1], port).into(),
        host: "localhost",
        interface: "",
        tls: true,
    };
    let rejected = run(endpoint, &audit(), Duration::from_secs(3), &mut || true);
    assert_eq!(rejected[0].status, "not_assessed");
    line.clear();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "UNTRUSTED_REJECTED");
    let mut trusted = audit();
    trusted.omp_ca_certificates = fs::read_to_string(directory.0.join("cert.pem")).unwrap();
    let rows = run(
        Endpoint {
            address: ([127, 0, 0, 1], port).into(),
            host: "localhost",
            interface: "",
            tls: true,
        },
        &trusted,
        Duration::from_secs(3),
        &mut || true,
    );
    assert_eq!(rows[0].status, "observed", "{rows:?}");
    assert_eq!(
        rows[0].details["Configured target name advertisements"],
        ["[redacted]"]
    );
    assert!(crate::protocol_checks::validate(&rows));
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("fixture<&password")
    );
    line.clear();
    stdout.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "FIXTURE_OK");
    assert!(server.0.wait().unwrap().success());
}

#[test]
fn stalled_target_reply_obeys_deadline_and_cancellation_without_additional_commands() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    for cancel in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let running = Arc::new(AtomicBool::new(true));
        let server_running = Arc::clone(&running);
        let server = thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut auth = vec![0; expected_auth().len()];
            socket.read_exact(&mut auth).unwrap();
            assert_eq!(auth, expected_auth());
            socket
                .write_all(b"<authenticate_response status=\"200\"/>")
                .unwrap();
            let mut command = vec![0; 14];
            // The only authorized post-authentication command is thirteen bytes.
            command.truncate(b"<get_targets/>".len());
            socket.read_exact(&mut command).unwrap();
            assert_eq!(command, b"<get_targets/>");
            if cancel {
                server_running.store(false, Ordering::SeqCst);
            }
            thread::sleep(Duration::from_millis(180));
            let mut extra = [0];
            assert!(matches!(socket.read(&mut extra), Ok(0) | Err(_)));
        });
        let mut active = || running.load(Ordering::SeqCst);
        let mut session = Session::connect(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Instant::now() + Duration::from_millis(100),
            &mut active,
        )
        .unwrap();
        let config = audit();
        let mut row = crate::native_wire::failed(ID, TITLE, Error::InvalidResponse);
        let result = inventory(&mut session, credentials(&config).unwrap(), &mut row);
        assert_eq!(
            result,
            Err(if cancel {
                Error::Cancelled
            } else {
                Error::Deadline
            })
        );
        drop(session);
        server.join().unwrap();
    }
}

#[test]
fn advanced_inventory_account_validation_is_independent_of_generic_protocol_selection() {
    let mut config = audit();
    assert!(validate_audit(&config).is_ok());
    config.protocols = vec!["ssh".into(), "http".into()];
    assert!(validate_audit(&config).is_ok());
    config.passwords.push("another".into());
    let error = validate_audit(&config).unwrap_err();
    assert!(!error.contains(&config.passwords[0]));
    assert!(!error.contains(&config.usernames[0]));
}
