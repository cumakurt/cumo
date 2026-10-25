// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
const HEADER: &str = "<s:stream xmlns:s='http://etherx.jabber.org/streams' xmlns='jabber:client' version='1.0' id='PRIVATE-ID' from='PRIVATE.invalid'>";
const FEATURES: &str = "<s:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism><mechanism>SCRAM-SHA-256</mechanism></mechanisms><compression xmlns='http://jabber.org/features/compress'><method>zlib</method></compression><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/><c xmlns='http://jabber.org/protocol/caps' node='PRIVATE-node' ver='PRIVATE-version'/><unknown xmlns='urn:PRIVATE' key='PRIVATE'><payload>PRIVATE text</payload></unknown></s:features>";
fn opening(stream: &mut std::net::TcpStream, mode: Mode) {
    let mut bytes = Vec::new();
    while !bytes
        .windows(b"<stream:stream".len())
        .any(|w| w == b"<stream:stream")
        || !bytes.ends_with(b">")
    {
        let mut byte = [0];
        stream.read_exact(&mut byte).unwrap();
        bytes.push(byte[0]);
        assert!(bytes.len() < 2048);
    }
    let text = std::str::from_utf8(&bytes).unwrap();
    assert!(text.contains("to='selected.invalid'"));
    assert!(text.contains(&format!("xmlns='{}'", mode.namespace())));
    assert!(text.contains("version='1.0'"));
    assert_eq!(
        text.contains("from='cumo.invalid'"),
        matches!(mode, Mode::Server)
    );
}
#[test]
fn namespace_aware_open_stream_features_never_retain_ids_caps_fingerprints_or_unknown_contents() {
    let frame = format!("{HEADER}{FEATURES}");
    let root = document(frame.as_bytes()).unwrap();
    let Reply::Features(features) = decode(root).unwrap() else {
        panic!("missing features")
    };
    assert_eq!(features.mechanisms, ["PLAIN", "SCRAM-SHA-256"]);
    assert_eq!(features.compression, ["zlib"]);
    assert_eq!(features.unknown, 1);
    for length in 0..frame.len() {
        assert!(
            document(&frame.as_bytes()[..length])
                .and_then(|root| decode(root).ok())
                .is_none()
        );
    }
    for invalid in [
        frame.replace("SCRAM-SHA-256", "PLAIN"),
        frame
            .replace("xmpp-sasl", "wrong-sasl")
            .replace("<s:features>", "<wrong:features>"),
        frame.replace("version='1.0'", "version='0.9'"),
        frame.replace("<s:features>", "<s:features>PRIVATE text"),
        format!("<!DOCTYPE x [<!ENTITY leak SYSTEM 'file:///PRIVATE'>]>{frame}"),
    ] {
        assert!(
            document(invalid.as_bytes())
                .and_then(|root| decode(root).ok())
                .is_none()
        );
    }
}
#[test]
fn selected_client_and_server_streams_collect_features_without_sasl_or_user_stanzas() {
    for mode in [Mode::Client, Mode::Server] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            opening(&mut stream, mode);
            for chunk in format!("{HEADER}{FEATURES}").as_bytes().chunks(7) {
                stream.write_all(chunk).unwrap();
            }
            let mut close = vec![0; b"</stream:stream>".len()];
            stream.read_exact(&mut close).unwrap();
            assert_eq!(close, b"</stream:stream>");
            crate::native_transport_fixture::finish(stream);
        });
        let row = run(
            Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: false,
            },
            mode,
            Duration::from_secs(1),
            &mut || true,
        )
        .unwrap();
        worker.join().unwrap();
        assert_eq!(row.status, "observed");
        assert!(
            row.details["Before TLS selected feature advertisements"]
                .contains(&"Resource binding".into())
        );
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn explicit_starttls_failure_and_stream_redirect_never_trigger_plaintext_fallback_or_returned_target()
 {
    for redirect in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            opening(&mut stream, Mode::Client);
            if redirect {
                stream.write_all(format!("{HEADER}<s:error><see-other-host xmlns='urn:ietf:params:xml:ns:xmpp-streams'>PRIVATE.invalid:5222</see-other-host><text xmlns='urn:ietf:params:xml:ns:xmpp-streams'>PRIVATE error text</text></s:error>").as_bytes()).unwrap();
            } else {
                stream.write_all(format!("{HEADER}<s:features><starttls xmlns='{TLS}'><required/></starttls></s:features>").as_bytes()).unwrap();
                let expected = format!("<starttls xmlns='{TLS}'/>");
                let mut request = vec![0; expected.len()];
                stream.read_exact(&mut request).unwrap();
                assert_eq!(request, expected.as_bytes());
                stream
                    .write_all(
                        format!("<failure xmlns='{TLS}'><text>PRIVATE text</text></failure>")
                            .as_bytes(),
                    )
                    .unwrap();
            }
            crate::native_transport_fixture::finish(stream);
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let row = run(
            Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: false,
            },
            Mode::Client,
            Duration::from_secs(1),
            &mut || true,
        )
        .unwrap();
        worker.join().unwrap();
        if redirect {
            assert_eq!(row.status, "not_assessed");
            assert_eq!(
                row.details["Initial stream error condition"],
                ["see-other-host"]
            );
        } else {
            assert_eq!(row.status, "observed");
            assert!(row.details["STARTTLS assessment"][0].starts_with("Explicit failure"));
        }
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn invalid_hosts_and_cancelled_streams_never_connect() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "selected.invalid",
        interface: "",
        tls: false,
    };
    assert!(matches!(
        run(endpoint, Mode::Client, Duration::from_secs(1), &mut || {
            false
        }),
        Err(Error::Cancelled)
    ));
    assert!(
        run(
            Endpoint {
                host: "x' invalid='true",
                ..endpoint
            },
            Mode::Client,
            Duration::from_secs(1),
            &mut || panic!("invalid selected host must not reach transport")
        )
        .is_err()
    );
    assert!(listener.accept().is_err());
}
#[test]
#[ignore = "requires openssl, python3 and local TLS sockets"]
fn xmpp_starttls_restarts_the_stream_on_the_original_socket_without_authentication() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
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
            "cumo-xmpp-tls-{}-{}",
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
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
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
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);context.load_cert_chain(sys.argv[1],sys.argv[2]);context.num_tickets=0
listener=socket.socket();listener.bind(('127.0.0.1',0));listener.listen(2);listener.settimeout(5)
print(listener.getsockname()[1],flush=True)
def opening(sock):
    value=b''
    while b'<stream:stream' not in value or not value.endswith(b'>'):
        byte=sock.recv(1);assert byte and len(value)<2048;value+=byte
    assert b"to='localhost'" in value and b"xmlns='jabber:client'" in value and b"from=" not in value
    return value
def exact(sock,count):
    value=b''
    while len(value)<count:
        byte=sock.recv(count-len(value));assert byte;value+=byte
    return value
header=b"<s:stream xmlns:s='http://etherx.jabber.org/streams' xmlns='jabber:client' version='1.0' id='PRIVATE-ID' from='PRIVATE.invalid'>"
for implicit in [False,True]:
    plain,_=listener.accept();plain.settimeout(3)
    if implicit:
        secure=context.wrap_socket(plain,server_side=True);opening(secure)
    else:
        before=opening(plain)
        plain.sendall(header+b"<s:features><starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'><required/></starttls><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>PLAIN</mechanism></mechanisms></s:features>")
        expected=b"<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>"
        assert exact(plain,len(expected))==expected
        plain.sendall(b"<proceed xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>")
        secure=context.wrap_socket(plain,server_side=True);assert opening(secure)==before
    secure.sendall(header+b"<s:features><mechanisms xmlns='urn:ietf:params:xml:ns:xmpp-sasl'><mechanism>SCRAM-SHA-256</mechanism></mechanisms><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'/></s:features>")
    assert exact(secure,len(b'</stream:stream>'))==b'</stream:stream>'
    try: assert secure.recv(1)==b''
    except ConnectionResetError: pass
    secure.close()
listener.close()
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
    for implicit in [false, true] {
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            if implicit { "XMPPS" } else { "XMPP" },
            Duration::from_secs(1),
            || true,
        );
        let row = &rows[0];
        assert_eq!(row.status, "observed");
        assert!(crate::protocol_checks::validate(&rows));
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("XMPP")
        );
        assert_eq!(
            row.details[if implicit {
                "TLS SASL1 mechanism advertisements"
            } else {
                "After TLS SASL1 mechanism advertisements"
            }],
            ["SCRAM-SHA-256"]
        );
        if !implicit {
            assert_eq!(
                row.details["Before TLS SASL1 mechanism advertisements"],
                ["PLAIN"]
            );
            assert!(row.details["STARTTLS assessment"][0].starts_with("Completed TLS"));
        }
        assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
    }
    assert!(running.0.wait().unwrap().success());
}
#[test]
fn accepted_starttls_followed_by_handshake_failure_never_sends_a_plaintext_closing_stream() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        opening(&mut stream, Mode::Client);
        stream
            .write_all(
                format!("{HEADER}<s:features><starttls xmlns='{TLS}'/></s:features>").as_bytes(),
            )
            .unwrap();
        let expected = format!("<starttls xmlns='{TLS}'/>");
        let mut request = vec![0; expected.len()];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(request, expected.as_bytes());
        stream
            .write_all(format!("<proceed xmlns='{TLS}'/>").as_bytes())
            .unwrap();
        let mut header = [0; 5];
        stream.read_exact(&mut header).unwrap();
        assert_eq!(header[0], 22);
        assert_eq!(header[1], 3);
        let length = u16::from_be_bytes([header[3], header[4]]) as usize;
        assert!(length < 8192);
        let mut hello = vec![0; length];
        stream.read_exact(&mut hello).unwrap();
        assert_eq!(hello[0], 1);
        stream.write_all(&[21, 3, 3, 0, 2, 2, 40]).unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        crate::native_transport_fixture::finish(stream);
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let row = run(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        Mode::Client,
        Duration::from_secs(1),
        &mut || true,
    )
    .unwrap();
    worker.join().unwrap();
    assert_eq!(row.status, "observed");
    assert!(row.details["STARTTLS assessment"][0].starts_with("Not assessed:"));
    assert!(!row.details.contains_key("Cleanup"));
    assert!(
        !row.details
            .contains_key("After TLS SASL1 mechanism advertisements")
    );
    assert!(crate::protocol_checks::validate(&[row]));
}
