// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn fixture() -> Vec<u8> {
    let hex = include_str!("native_certificate_fixture.hex").trim();
    (0..hex.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
        .collect()
}
#[test]
fn real_certificate_names_decode_private_ipv4_ipv6_mapped_addresses_and_dns_literals() {
    let bytes = fixture();
    let result = inventory(&bytes);
    assert_eq!(result.status, "observed");
    let values = &result.details["Selected certificate names"];
    for expected in [
        "Subject CN: 10.23.45.67",
        "SAN IP: 192.168.1.5",
        "SAN IP: fd00::1",
        "SAN IP: 10.2.3.4",
        "SAN DNS literal: 172.16.1.2",
    ] {
        assert!(
            values.iter().any(|value| value == expected),
            "missing {expected}"
        );
    }
    assert!(
        !values
            .iter()
            .any(|value| value.contains("1.1.1.1") || value.contains("example.invalid"))
    );
    assert!(crate::protocol_checks::validate(&[result]));
    for end in 0..bytes.len() {
        assert!(parse(&bytes[..end]).is_err());
    }
    let mut trailing = bytes;
    trailing.push(0);
    assert!(parse(&trailing).is_err());
}
#[test]
fn public_documentation_unspecified_and_multicast_addresses_are_not_private_topology() {
    for address in [
        "1.1.1.1",
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "0.0.0.0",
        "224.0.0.1",
        "::",
        "2001:db8::1",
        "ff02::1",
    ] {
        assert!(
            private(address.parse().unwrap()).is_none(),
            "classified {address}"
        );
    }
    for address in [
        "10.0.0.1",
        "172.16.1.1",
        "172.31.255.255",
        "192.168.1.1",
        "169.254.1.2",
        "127.0.0.1",
        "::1",
        "fc00::1",
        "fe80::1",
    ] {
        assert!(private(address.parse().unwrap()).is_some());
    }
}
#[test]
fn private_byte_patterns_in_other_fields_are_not_names_and_der_lengths_are_strict() {
    let mut bytes = fixture();
    let public = bytes
        .windows(b"example.invalid".len())
        .position(|value| value == b"example.invalid")
        .unwrap();
    bytes[public..public + 15].copy_from_slice(b"10.0.0.1xx.test");
    let values = parse(&bytes).unwrap();
    assert!(!values.iter().any(|value| value.contains("10.0.0.1xx")));
    for bytes in [
        vec![0x30, 0x80, 0, 0],
        vec![0x30, 0x81, 0x01, 0],
        vec![0x30, 0x82, 0, 0x80],
        vec![0x3f, 0],
        vec![0x30, 0x83, 1, 0, 1],
    ] {
        assert!(parse(&bytes).is_err());
    }
    let mut names_only = vec![0x30, 6, 0x87, 4, 10, 0, 0, 1];
    let mut values = BTreeSet::new();
    names(&names_only, &mut values).unwrap();
    assert!(values.contains("SAN IP: 10.0.0.1"));
    names_only[3] = 3;
    assert!(names(&names_only, &mut BTreeSet::new()).is_err());
}
#[test]
fn certificate_metadata_never_turns_parse_failure_into_a_clean_result() {
    let result = inventory(&[0; 12]);
    assert_eq!(result.status, "not_assessed");
    assert!(result.details.is_empty());
    assert!(crate::protocol_checks::validate(&[result]));
    assert_eq!(parse(&vec![0; 65537]).unwrap_err(), Error::ByteLimit);
}
#[test]
#[ignore = "requires openssl, python3 and a loopback TLS socket"]
fn observed_peer_certificate_populates_analysis_without_additional_handshake_or_application_data() {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };
    struct Fixture(std::path::PathBuf);
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let fixture = Fixture(std::env::temp_dir().join(crate::operations::id("cumo-certificate")));
    std::fs::create_dir(&fixture.0).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&fixture.0, std::fs::Permissions::from_mode(0o700)).unwrap();
    let generated = Command::new("openssl")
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
            "/CN=10.2.3.4",
            "-addext",
            "subjectAltName=IP:fd00::1",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .current_dir(&fixture.0)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let program = r#"
import socket,ssl
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(1);s.settimeout(5)
print(s.getsockname()[1],flush=True)
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain('cert.pem','key.pem')
x,_=s.accept();x.settimeout(3)
with c.wrap_socket(x,server_side=True) as t:
 try: assert t.recv(1)==b'', 'unexpected application data'
 except (ConnectionResetError,BrokenPipeError,ssl.SSLEOFError): pass
s.settimeout(.1)
try:
 x,_=s.accept();x.close();raise AssertionError('unexpected additional connection')
except socket.timeout: pass
"#;
    let mut child = Command::new("python3")
        .args(["-c", program])
        .current_dir(&fixture.0)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let port = port.trim().parse().unwrap();
    let service = crate::model::Service {
        port,
        protocol: "TCP".into(),
        name: "smtps".into(),
        evidence: String::new(),
        basis: String::new(),
        web_pages: vec![],
        web_probe_error: None,
        desktop_captures: Vec::new(),
        fingerprint: Default::default(),
        audit: Default::default(),
        exposure_observations: vec![],
    };
    let result = crate::fingerprint::enrich(
        "localhost",
        std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        &service,
    );
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let row = result
        .protocol_checks
        .iter()
        .find(|row| row.id == "native-certificate-internal-addresses")
        .unwrap();
    assert_eq!(row.status, "observed");
    assert!(
        row.details["Selected certificate names"]
            .iter()
            .any(|value| value == "SAN IP: fd00::1")
    );
    assert!(result.certificate.is_some());
    let roca = result
        .protocol_checks
        .iter()
        .find(|row| row.id == "native-rsa-roca")
        .unwrap();
    assert_eq!(roca.status, "not_assessed"); // This fixture deliberately uses an EC public key.
    assert!(crate::protocol_checks::validate(&result.protocol_checks));
}
