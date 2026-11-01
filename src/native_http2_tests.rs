// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
};

fn endpoint(address: std::net::SocketAddr, tls: bool) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls,
    }
}

#[test]
fn protocol_labels_and_transport_classes_are_mapped_explicitly() {
    assert_eq!(
        NegotiatedProtocol::from_alpn(Some("h2")),
        Ok(NegotiatedProtocol::H2)
    );
    assert_eq!(
        NegotiatedProtocol::from_alpn(Some("http/1.1")),
        Ok(NegotiatedProtocol::Http11)
    );
    assert_eq!(
        NegotiatedProtocol::from_alpn(None),
        Ok(NegotiatedProtocol::None)
    );
    assert_eq!(
        NegotiatedProtocol::from_alpn(Some("h3")),
        Err(Error::InvalidResponse)
    );
    assert_eq!(NegotiatedProtocol::H2.label(), "h2");
    assert_eq!(NegotiatedProtocol::Http11.label(), "http/1.1");
    assert_eq!(NegotiatedProtocol::None.label(), "none");

    assert_eq!(
        classify(NegotiatedProtocol::H2),
        TransportClass::Http2CapableUnassessed
    );
    assert_eq!(classify(NegotiatedProtocol::Http11), TransportClass::Http1);
    assert_eq!(classify(NegotiatedProtocol::None), TransportClass::Http1);
    assert_eq!(
        TransportClass::Http2CapableUnassessed.as_str(),
        "http2_capable_unassessed"
    );
    assert_eq!(TransportClass::Http1.as_str(), "http1");
    assert_eq!(TransportClass::Unassessed.as_str(), "unassessed");
    assert_eq!(TransportClass::NotApplicable.as_str(), "not_applicable");
}

#[test]
fn http1_framing_is_never_permitted_after_h2_or_an_unassessed_probe() {
    assert!(!http1_framing_permitted(
        TransportClass::Http2CapableUnassessed
    ));
    assert!(!http1_framing_permitted(TransportClass::Unassessed));
    assert!(http1_framing_permitted(TransportClass::Http1));
    assert!(http1_framing_permitted(TransportClass::NotApplicable));
}

#[test]
fn plaintext_endpoint_is_not_applicable_without_connecting() {
    let capability = probe(
        endpoint("127.0.0.1:1".parse().unwrap(), false),
        Duration::from_millis(50),
        || true,
    );
    assert_eq!(capability.transport, TransportClass::NotApplicable);
    assert_eq!(capability.negotiated, None);
    assert_eq!(capability.connection_attempts, 0);
    assert_eq!(capability.tls_handshakes, 0);
    assert_eq!(capability.failure, None);

    let row = observation(&capability);
    assert_eq!(row.id, "native-http2-alpn");
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.severity, "info");
    assert!(row.evidence.contains("plaintext"));
    assert_eq!(row.details["Transport classification"], ["not_applicable"]);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
fn cancelled_probe_is_typed_and_not_a_capability_claim() {
    let capability = probe(
        endpoint("127.0.0.1:1".parse().unwrap(), true),
        Duration::from_secs(1),
        || false,
    );
    assert_eq!(capability.transport, TransportClass::Unassessed);
    assert_eq!(capability.negotiated, None);
    assert_eq!(capability.connection_attempts, 0);
    assert_eq!(capability.failure, Some(Error::Cancelled));
    assert!(!http1_framing_permitted(capability.transport));

    let row = observation(&capability);
    assert_eq!(row.status, "not_assessed");
    assert!(row.evidence.contains("cancelled"));
    assert_eq!(row.details["Transport classification"], ["unassessed"]);
}

#[test]
fn failed_handshake_is_unassessed_and_uses_one_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let thread = {
        let accepted = accepted.clone();
        let stop = stop.clone();
        std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((socket, _)) => {
                        accepted.fetch_add(1, Ordering::SeqCst);
                        // Dropping the socket aborts the TLS handshake.
                        drop(socket);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
        })
    };
    let capability = probe(endpoint(address, true), Duration::from_secs(1), || true);
    for _ in 0..2000 {
        if accepted.load(Ordering::SeqCst) >= 1 {
            break;
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    stop.store(true, Ordering::SeqCst);
    thread.join().unwrap();

    assert_eq!(capability.transport, TransportClass::Unassessed);
    assert_eq!(capability.negotiated, None);
    assert_eq!(capability.connection_attempts, 1);
    assert_eq!(capability.tls_handshakes, 0);
    assert_eq!(capability.failure, Some(Error::Connection));
    assert_eq!(accepted.load(Ordering::SeqCst), 1);

    let row = observation(&capability);
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.details["Connection attempts"], ["1"]);
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
#[ignore = "requires openssl, python3 and loopback TLS sockets"]
fn alpn_fixture_classifies_h2_as_unassessed_without_sending_application_data() {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-http2"));
    std::fs::create_dir_all(&directory).unwrap();
    let generated = Command::new("openssl")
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
            "cert.pem",
        ])
        .current_dir(&directory)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let program = r#"
import socket,ssl
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(2);s.settimeout(5)
print(s.getsockname()[1],flush=True)
for protocols,expected in [(['h2'],'h2'),(['http/1.1'],'http/1.1')]:
 c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain('cert.pem','key.pem');c.set_alpn_protocols(protocols)
 x,_=s.accept();x.settimeout(3)
 with c.wrap_socket(x,server_side=True) as t:
  assert t.selected_alpn_protocol()==expected,(expected,t.selected_alpn_protocol())
  try: assert t.recv(1)==b'', 'unexpected application data'
  except (BrokenPipeError,ConnectionResetError,ssl.SSLEOFError): pass
"#;
    let mut child = Command::new("python3")
        .args(["-c", program])
        .current_dir(&directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    let h2 = probe(endpoint(address, true), Duration::from_secs(1), || true);
    let h1 = probe(endpoint(address, true), Duration::from_secs(1), || true);
    let result = child.wait_with_output().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );

    assert_eq!(h2.transport, TransportClass::Http2CapableUnassessed);
    assert_eq!(h2.negotiated, Some(NegotiatedProtocol::H2));
    assert_eq!(h2.connection_attempts, 1);
    assert_eq!(h2.tls_handshakes, MAX_TLS_HANDSHAKES);
    assert!(!http1_framing_permitted(h2.transport));

    assert_eq!(h1.transport, TransportClass::Http1);
    assert_eq!(h1.negotiated, Some(NegotiatedProtocol::Http11));
    assert_eq!(h1.connection_attempts, 1);
    assert!(http1_framing_permitted(h1.transport));

    let rows = [observation(&h2), observation(&h1)];
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert_eq!(rows[0].details["Negotiated protocol"], ["h2"]);
    assert_eq!(
        rows[0].details["Transport classification"],
        ["http2_capable_unassessed"]
    );
    assert_eq!(rows[1].details["Negotiated protocol"], ["http/1.1"]);
    assert_eq!(rows[1].details["Transport classification"], ["http1"]);
    for row in &rows {
        assert!(!row.evidence.contains("localhost"));
        assert!(!row.evidence.contains("PRIVATE"));
        assert!(row.evidence.len() <= 1024);
    }
    assert!(crate::protocol_checks::validate(&rows));
}
