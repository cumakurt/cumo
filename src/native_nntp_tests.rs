// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{finish, run as fixture};
use std::io::{BufRead, BufReader, Read, Write};
fn request(socket: &mut BufReader<std::net::TcpStream>) -> String {
    let mut line = String::new();
    socket.read_line(&mut line).unwrap();
    line
}
fn positive(generic: bool) -> Vec<ResultRow> {
    fixture("NNTP", move |socket| {
        let mut socket = BufReader::new(socket);
        socket
            .get_mut()
            .write_all(b"200 Synthetic news server\r\n")
            .unwrap();
        assert_eq!(request(&mut socket), "CAPABILITIES\r\n");
        let type1 = crate::digest::base64_encode(&crate::auth_attempt::ntlm_type1());
        if generic {
            socket
                .get_mut()
                .write_all(b"500 Unknown command\r\n")
                .unwrap();
            assert_eq!(request(&mut socket), "AUTHINFO GENERIC NTLM\r\n");
            socket.get_mut().write_all(b"381 Proceed\r\n").unwrap();
            assert_eq!(
                request(&mut socket),
                format!("AUTHINFO GENERIC {type1}\r\n")
            );
        } else {
            socket
                .get_mut()
                .write_all(
                    b"101 Capabilities\r\nVERSION 2\r\nAUTHINFO SASL\r\nSASL NTLM PLAIN\r\n.\r\n",
                )
                .unwrap();
            assert_eq!(
                request(&mut socket),
                format!("AUTHINFO SASL NTLM {type1}\r\n")
            );
        }
        let token = crate::digest::base64_encode(&crate::native_ntlm::fixture());
        socket
            .get_mut()
            .write_all(format!("{} {token}\r\n", if generic { 381 } else { 383 }).as_bytes())
            .unwrap();
        finish(socket.into_inner());
    })
}
#[test]
fn nntp_sasl_and_legacy_generic_collect_type2_then_close_before_type3_or_article_commands() {
    for generic in [false, true] {
        let rows = positive(generic);
        assert_eq!(rows[0].status, "observed");
        let serialized = serde_json::to_string(&rows).unwrap();
        assert!(serialized.contains("DC01"));
        assert!(!serialized.contains("SECRET12"));
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("NNTP")
        );
    }
}
#[test]
fn nntp_authinfo_restrictions_denials_and_incomplete_capabilities_prevent_auth_negotiation() {
    for response in [
        "101 Capabilities\r\nAUTHINFO\r\nSASL NTLM\r\n.\r\n",
        "480 Authentication required\r\n",
        "101 Capabilities\r\nSASL NTLM\r\n",
        "101 Capabilities\r\nSASL NTLM\r\nSASL NTLM\r\n.\r\n",
    ] {
        let rows = fixture("NNTP", move |socket| {
            let mut socket = BufReader::new(socket);
            socket.get_mut().write_all(b"201 Ready\r\n").unwrap();
            assert_eq!(request(&mut socket), "CAPABILITIES\r\n");
            socket.get_mut().write_all(response.as_bytes()).unwrap();
            finish(socket.into_inner());
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert!(rows[0].details.is_empty());
    }
}
#[test]
fn nntp_starttls_attempt_uses_the_original_connection_and_never_sends_plaintext_type1_after_failure()
 {
    let rows = fixture("NNTP", |socket| {
        let mut socket = BufReader::new(socket);
        socket.get_mut().write_all(b"200 Ready\r\n").unwrap();
        assert_eq!(request(&mut socket), "CAPABILITIES\r\n");
        socket
            .get_mut()
            .write_all(b"101 Capabilities\r\nSTARTTLS\r\nAUTHINFO SASL\r\nSASL NTLM\r\n.\r\n")
            .unwrap();
        assert_eq!(request(&mut socket), "STARTTLS\r\n");
        socket.get_mut().write_all(b"382 Begin TLS\r\n").unwrap();
        let mut header = [0; 5];
        socket.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22);
        assert_eq!(header[1], 3);
    });
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details.is_empty());
}
#[test]
#[ignore = "requires openssl, python3 and local TLS sockets"]
fn nntp_real_starttls_refreshes_capabilities_and_stops_before_authentication() {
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
    let directory = Directory(std::env::temp_dir().join(format!(
            "cumo-nntp-tls-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    std::fs::create_dir(&directory.0).unwrap();
    let cert = directory.0.join("cert.pem");
    let key = directory.0.join("key.pem");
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
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(sys.argv[1],sys.argv[2])
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(4);listener.settimeout(5)
print(listener.getsockname()[1],flush=True)
def line(sock):
    result=b''
    while not result.endswith(b'\r\n'):
        value=sock.recv(1)
        assert value and len(result)<12000
        result+=value
    return result
for mode in ['starttls','restricted','snews','nntps']:
    restricted=(mode=='restricted')
    plain,_=listener.accept();plain.settimeout(3)
    if mode in ['snews','nntps']:
        secure=context.wrap_socket(plain,server_side=True)
        secure.sendall(b'200 Ready\r\n');assert line(secure)==b'CAPABILITIES\r\n'
    else:
        plain.sendall(b'200 Ready\r\n');assert line(plain)==b'CAPABILITIES\r\n'
        plain.sendall(b'101 Capabilities\r\nSTARTTLS\r\nAUTHINFO SASL\r\nSASL NTLM\r\n.\r\n')
        assert line(plain)==b'STARTTLS\r\n';plain.sendall(b'382 Begin TLS\r\n')
        secure=context.wrap_socket(plain,server_side=True)
        assert line(secure)==b'CAPABILITIES\r\n'
    secure.sendall(b'101 Capabilities\r\nAUTHINFO'+(b'' if restricted else b' SASL')+b'\r\nSASL NTLM\r\n.\r\n')
    if not restricted:
        assert line(secure)==b'AUTHINFO SASL NTLM '+sys.argv[3].encode()+b'\r\n'
        secure.sendall(b'383 '+sys.argv[4].encode()+b'\r\n')
    assert secure.recv(1)==b''
    secure.close()
listener.close()
"#;
    let mut running = Running(
        Command::new("python3")
            .args(["-u", "-c", script])
            .arg(&cert)
            .arg(&key)
            .arg(crate::digest::base64_encode(
                &crate::auth_attempt::ntlm_type1(),
            ))
            .arg(crate::digest::base64_encode(&crate::native_ntlm::fixture()))
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(running.0.stdout.take().unwrap());
    let mut port = String::new();
    output.read_line(&mut port).unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    for (protocol, restricted, implicit) in [
        ("NNTP", false, false),
        ("NNTP", true, false),
        ("SNEWS", false, true),
        ("NNTPS", false, true),
    ] {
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
        assert_eq!(
            rows[0].status,
            if restricted {
                "not_assessed"
            } else {
                "observed"
            }
        );
        if !restricted {
            assert_eq!(
                rows[0].details["Transport"],
                [if implicit {
                    "Previously identified TLS"
                } else {
                    "Advertised STARTTLS upgraded on the original socket"
                }]
            );
        }
        assert!(crate::protocol_checks::validate(&rows));
    }
    assert!(running.0.wait().unwrap().success());
}
