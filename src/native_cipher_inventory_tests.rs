// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn cancellation_and_non_unicast_never_connect_and_report_incomplete_coverage() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: true,
    };
    let profiles = vec![CipherProfile {
        version: 0x0303,
        name: "AES128-SHA".into(),
    }];
    let row = enumerate(
        endpoint,
        Instant::now() + Duration::from_secs(1),
        &profiles,
        &mut || false,
    );
    assert_eq!(row.status, "not_assessed");
    assert!(row.details["Candidate coverage"][0].contains("attempted=0"));
    assert!(listener.accept().is_err());
    assert_eq!(
        probe_on(
            Endpoint {
                address: "239.1.2.3:443".parse().unwrap(),
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || panic!("multicast must not connect")
        )[0]
        .status,
        "not_assessed"
    );
}
#[test]
fn plaintext_fixture_cannot_establish_any_cipher_acceptance() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = [0; 2048];
        assert!(socket.read(&mut request).unwrap() > 0);
        assert_eq!(request[0], 0x16);
        socket
            .write_all(b"HTTP/1.1 200 TLS_AES_128_GCM_SHA256\r\n\r\n")
            .unwrap();
    });
    let row = enumerate(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: true,
        },
        Instant::now() + Duration::from_secs(1),
        &[CipherProfile {
            version: 0x0303,
            name: "AES128-SHA".into(),
        }],
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(!row.details.keys().any(|key| key.starts_with("Accepted")));
}
#[test]
#[ignore = "uses independent Rust/OpenSSL TLS server and generated public certificate"]
fn real_tls_fixture_enumerates_exact_ciphers_and_exhausts_selected_candidate_universe() {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-cipher-fixture"));
    std::fs::create_dir(&directory).unwrap();
    let output = Command::new("openssl")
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
    assert!(output.status.success());
    let cumo_fixture_mode = "cipher";
    let mut child = crate::test_peer::command(cumo_fixture_mode)
        .current_dir(&directory)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let endpoint = Endpoint {
        address: format!("127.0.0.1:{}", line.trim()).parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: true,
    };
    let profiles =
        ["AES128-SHA", "AES256-SHA", "ECDHE-RSA-AES128-GCM-SHA256"].map(|name| CipherProfile {
            version: 0x0303,
            name: name.into(),
        });
    let row = enumerate(
        endpoint,
        Instant::now() + Duration::from_secs(5),
        &profiles,
        &mut || true,
    );
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Accepted TLSv1.2 suites page 1"],
        vec!["AES128-SHA", "AES256-SHA"]
    );
    assert!(
        row.details["Candidate coverage"][0]
            .contains("attempted=3; candidates=3; completed_handshakes=2")
    );
    assert!(child.wait().unwrap().success());
    std::fs::remove_dir_all(directory).unwrap();
}
