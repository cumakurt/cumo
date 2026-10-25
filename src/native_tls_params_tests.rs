// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn dh(bits: u32) -> Snapshot {
    Snapshot {
        kind: "DH",
        bits,
        group: None,
        modulus_hash: Some("ab".repeat(32)),
        generator_bits: Some(2),
        small_generator: Some(2),
    }
}
#[test]
fn finite_field_size_indicator_is_separate_from_group_safety_and_other_exchanges() {
    for (bits, status, severity) in [
        (1024, "risk_indicator", "medium"),
        (2048, "observed", "info"),
        (3072, "observed", "info"),
    ] {
        let row = assess(Some(dh(bits)), "TLSv1.2");
        assert_eq!(row.status, status);
        assert_eq!(row.severity, severity);
        if bits < 2048 {
            assert!(row.evidence.contains("1024-bit"));
        }
        assert_eq!(row.details["Provider key bit length"], [bits.to_string()]);
        assert_eq!(row.details["Small generator value"], ["2"]);
        assert!(crate::protocol_checks::validate(&[row]));
    }
    for kind in ["X25519", "X448", "EC"] {
        let row = assess(
            Some(Snapshot {
                kind,
                bits: 255,
                group: None,
                modulus_hash: None,
                generator_bits: None,
                small_generator: None,
            }),
            "TLSv1.3",
        );
        assert_eq!(row.status, "not_assessed");
        assert!(!row.details.contains_key("Modulus SHA-256"));
        assert!(row.details["Finite-field DH assessment"][0].contains("not security strength"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
    let missing = unsafe { inspect(|| (false, std::ptr::null_mut()), "TLSv1.2") };
    assert_eq!(missing.status, "not_assessed");
    assert!(!missing.details.contains_key("Provider key bit length"));
}
#[test]
#[ignore = "requires openssl, python3 and loopback TLS sockets"]
fn real_tls_peer_parameters_distinguish_dhe_ecdhe_and_tls13_without_application_requests() {
    use std::{
        io::{BufRead, Read},
        process::{Command, Stdio},
        time::{Duration, Instant},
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
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("cumo-dh-fixture")));
    std::fs::create_dir(&directory.0).unwrap();
    for args in [
        vec![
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
        ],
        vec![
            "genpkey",
            "-genparam",
            "-algorithm",
            "DH",
            "-pkeyopt",
            "group:ffdhe2048",
            "-out",
            "dh.pem",
        ],
    ] {
        let generated = Command::new("openssl")
            .args(args)
            .current_dir(&directory.0)
            .output()
            .unwrap();
        assert!(
            generated.status.success(),
            "{}",
            String::from_utf8_lossy(&generated.stderr)
        );
    }
    let program = r#"
import socket,ssl
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(4);s.settimeout(5)
print(s.getsockname()[1],flush=True)
for index in range(3):
 c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain('cert.pem','key.pem')
 version=ssl.TLSVersion.TLSv1_3 if index==2 else ssl.TLSVersion.TLSv1_2
 c.minimum_version=version;c.maximum_version=version
 if index==0:
  c.load_dh_params('dh.pem');c.set_ciphers('DHE-RSA-AES128-GCM-SHA256')
 elif index==1:c.set_ciphers('ECDHE-RSA-AES128-GCM-SHA256')
 if index>0:c.set_ecdh_curve('prime256v1' if index==1 else 'X25519')
 x,_=s.accept();x.settimeout(3)
 with c.wrap_socket(x,server_side=True) as t:
  t.sendall(b'OK')
  try:assert t.recv(1)==b'', 'unexpected application request'
  except (BrokenPipeError,ConnectionResetError,ssl.SSLEOFError):pass
"#;
    let mut server = Running(
        Command::new("python3")
            .args(["-c", program])
            .current_dir(&directory.0)
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap(),
    );
    let mut port = String::new();
    std::io::BufReader::new(server.0.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    for index in 0..3 {
        let socket =
            std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut tls = crate::tls::TlsStream::wrap_socket_profile(
            socket,
            "localhost",
            if index == 2 { 0x0304 } else { 0x0303 },
            match index {
                0 => Some("DHE-RSA-AES128-GCM-SHA256"),
                1 => Some("ECDHE-RSA-AES128-GCM-SHA256"),
                _ => None,
            },
        )
        .unwrap();
        let clock = tls.random_time_check();
        assert!(crate::protocol_checks::validate(std::slice::from_ref(
            &clock
        )));
        if index == 2 {
            assert_eq!(clock.status, "not_assessed");
            assert!(
                !clock
                    .details
                    .contains_key("Unverified prefix time candidate")
            );
        }
        assert!(
            !clock
                .details
                .contains_key("Difference from request start seconds")
        );
        let row = tls.key_exchange_check();
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        if index == 0 {
            assert_eq!(row.status, "observed");
            assert_eq!(row.details["Provider key bit length"], ["2048"]);
            assert_eq!(row.details["Small generator value"], ["2"]);
            assert_eq!(row.details["Modulus SHA-256"][0].len(), 64);
        } else {
            assert_eq!(row.status, "not_assessed");
            assert!(
                row.details.contains_key("Peer temporary key algorithm"),
                "profile {index}: {row:?}"
            );
        }
        let mut message = [0; 2];
        tls.read_exact(&mut message).unwrap();
        assert_eq!(&message, b"OK");
    }
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = server.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn metadata_capture_preserves_prior_errors_and_discards_only_its_new_errors() {
    use std::ffi::c_ulong;
    unsafe extern "C" {
        fn ERR_new();
        fn ERR_set_error(library: c_int, reason: c_int, format: *const c_char, ...);
        fn ERR_peek_last_error() -> c_ulong;
        fn ERR_get_error() -> c_ulong;
    }
    unsafe {
        ERR_clear_error();
        ERR_new();
        ERR_set_error(1, 2, c"fixture prior diagnostic".as_ptr());
        let prior = ERR_peek_last_error();
        assert_ne!(prior, 0);
        let row = inspect(
            || {
                ERR_new();
                ERR_set_error(1, 3, c"fixture metadata diagnostic".as_ptr());
                (false, std::ptr::null_mut())
            },
            "TLSv1.2",
        );
        assert_eq!(row.status, "not_assessed");
        assert_eq!(ERR_peek_last_error(), prior);
        assert_eq!(ERR_get_error(), prior);
        assert_eq!(ERR_get_error(), 0);
        let _row = inspect(
            || {
                ERR_new();
                ERR_set_error(1, 3, c"fixture metadata diagnostic".as_ptr());
                (false, std::ptr::null_mut())
            },
            "TLSv1.2",
        );
        assert_eq!(ERR_peek_last_error(), 0);
    }
}
