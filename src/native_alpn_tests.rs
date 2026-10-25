// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn alpn_candidates_are_unique_bounded_and_exclude_datagram_only_and_cleartext_ids() {
    assert_eq!(
        PROTOCOLS.len(),
        PROTOCOLS
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len()
    );
    assert!(
        PROTOCOLS
            .iter()
            .all(|protocol| !protocol.is_empty() && protocol.len() <= 255)
    );
    for excluded in ["h2c", "h3", "doq", "co"] {
        assert!(!PROTOCOLS.contains(&excluded));
    }
    let row = run(
        "127.0.0.1:9".parse().unwrap(),
        "localhost",
        "",
        Duration::from_millis(50),
        || false,
    );
    assert_eq!(row.status, "not_assessed");
    assert!(row.evidence.contains("cancelled"));
    assert!(row.details.is_empty());
}
#[test]
#[ignore = "requires openssl, python3 and loopback TLS sockets"]
fn alpn_enumeration_decodes_real_tls12_and_tls13_without_sending_application_data() {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-alpn"));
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
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(8);s.settimeout(5)
print(s.getsockname()[1],flush=True)
for version in [ssl.TLSVersion.TLSv1_2,ssl.TLSVersion.TLSv1_3]:
 c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.minimum_version=version;c.maximum_version=version
 c.load_cert_chain('cert.pem','key.pem');c.set_alpn_protocols(['h2','http/1.1'])
 for expected in ['h2','http/1.1',None]:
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
    let mut results = Vec::new();
    for _ in 0..2 {
        results.push(run(
            address,
            "localhost",
            "",
            Duration::from_millis(500),
            || true,
        ));
    }
    let result = child.wait_with_output().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    for (index, row) in results.iter().enumerate() {
        assert_eq!(row.status, "observed");
        assert_eq!(
            row.details["Selected application protocols"],
            ["h2", "http/1.1"]
        );
        assert_eq!(row.details["Connection attempts"], ["3"]);
        assert_eq!(row.details["Completed TLS handshakes"].len(), 3);
        assert!(
            row.details["Completed TLS handshakes"]
                .iter()
                .all(|description| description.starts_with(if index == 0 {
                    "TLSv1.2:"
                } else {
                    "TLSv1.3:"
                }))
        );
        assert!(row.details["Assessment limits"][0].contains("does not prove"));
    }
    assert!(crate::protocol_checks::validate(&results));
}
