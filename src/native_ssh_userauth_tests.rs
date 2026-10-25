// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn public() -> Vec<u8> {
    let mut bytes = Vec::new();
    native_ssh::encode_string(b"ssh-ed25519", &mut bytes);
    native_ssh::encode_string(&[7; 32], &mut bytes);
    bytes
}
#[test]
fn user_and_public_key_scope_is_explicit_and_canonical_without_private_or_signed_material() {
    let public = public();
    let text = format!(
        "ssh-ed25519 {} discarded-comment",
        crate::digest::base64_encode(&public)
    );
    assert!(validate("selected-user", &text, "").is_ok());
    assert_eq!(key(&text).unwrap(), public);
    for user in ["a\0b", "two users", "a\nb"] {
        assert!(validate(user, "", "").is_err());
    }
    assert!(validate("", &text, "").is_err());
    assert!(validate("user", "-----BEGIN PRIVATE KEY-----", "").is_err());
    assert!(validate("user", &text.replace("ssh-ed25519", "ssh-rsa"), "").is_err());
    assert!(validate("user", &text.replace(" discarded-comment", "=garbage"), "").is_err());
    assert!(validate("user", "", "SHA256:bad").is_err());
    let pin = format!(
        "SHA256:{}",
        crate::digest::base64_encode(&[0; 32]).trim_end_matches('=')
    );
    assert!(validate("user", "", &pin).is_ok());
    for present in [false, true] {
        let request = request("selected-user", present.then_some(public.as_slice()));
        assert_eq!(request[0], 50);
        let mut rest = &request[1..];
        assert_eq!(native_ssh::string(&mut rest).unwrap(), b"selected-user");
        assert_eq!(native_ssh::string(&mut rest).unwrap(), b"ssh-connection");
        assert_eq!(
            native_ssh::string(&mut rest).unwrap(),
            if present {
                b"publickey".as_slice()
            } else {
                b"none"
            }
        );
        if present {
            assert_eq!(rest[0], 0);
            rest = &rest[1..];
            assert_eq!(native_ssh::string(&mut rest).unwrap(), b"ssh-ed25519");
            assert_eq!(native_ssh::string(&mut rest).unwrap(), public);
        }
        assert!(rest.is_empty());
    }
}
#[test]
fn method_and_unsigned_key_replies_require_complete_correlated_fields() {
    let mut failure = vec![51];
    native_ssh::encode_string(b"publickey,password", &mut failure);
    failure.push(0);
    assert_eq!(
        answer(&failure, None).unwrap(),
        Answer::Methods(vec!["publickey".into(), "password".into()], false)
    );
    for cut in 0..failure.len() {
        assert!(answer(&failure[..cut], None).is_err());
    }
    let mut duplicate = vec![51];
    native_ssh::encode_string(b"publickey,publickey", &mut duplicate);
    duplicate.push(0);
    assert!(answer(&duplicate, None).is_err());
    let mut ok = vec![60];
    native_ssh::encode_string(b"ssh-ed25519", &mut ok);
    native_ssh::encode_string(&public(), &mut ok);
    assert_eq!(answer(&ok, Some(&public())).unwrap(), Answer::PublicKeyOk);
    assert!(answer(&ok, None).is_err());
    let mut wrong = public();
    wrong[30] ^= 1;
    assert!(answer(&ok, Some(&wrong)).is_err());
    assert_eq!(answer(&[52], None).unwrap(), Answer::Success);
    assert!(answer(&[52, 0], None).is_err());
}
#[test]
fn absent_scope_or_cancellation_never_starts_user_authentication() {
    let endpoint = Endpoint {
        address: "127.0.0.1:9".parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(
        run(
            endpoint,
            "",
            "",
            "",
            Duration::from_secs(1),
            &mut || panic!("disabled profile must not enter transport")
        )
        .is_empty()
    );
    let rows = run(
        endpoint,
        "selected-user",
        "",
        "",
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
}
#[test]
#[ignore = "requires sshd, ssh-keygen and private loopback sockets"]
fn real_ssh_daemon_returns_fresh_methods_and_unsigned_public_key_decline_without_signed_login() {
    use std::{
        process::{Command, Stdio},
        time::Instant,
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
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("cumo-ssh-methods")));
    std::fs::create_dir(&directory.0).unwrap();
    let key = directory.0.join("host_key");
    assert!(
        Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success()
    );
    let output = Command::new("ssh-keygen")
        .args(["-l", "-E", "sha256", "-f"])
        .arg(key.with_extension("pub"))
        .output()
        .unwrap();
    assert!(output.status.success());
    let fingerprint = std::str::from_utf8(&output.stdout)
        .unwrap()
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .to_owned();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let config = directory.0.join("sshd_config");
    let log = directory.0.join("sshd.log");
    std::fs::write(&config,format!("Port {}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nAuthorizedKeysFile none\nLogLevel DEBUG2\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nCiphers aes128-ctr\nMACs hmac-sha2-256\nLoginGraceTime 5\n",address.port(),key.display(),directory.0.join("pid").display())).unwrap();
    let executable = if std::path::Path::new("/usr/sbin/sshd").exists() {
        "/usr/sbin/sshd"
    } else {
        "sshd"
    };
    let mut running = Running(
        Command::new(executable)
            .args(["-D", "-f"])
            .arg(&config)
            .arg("-E")
            .arg(&log)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.contains("Server listening") {
            break;
        }
        assert!(
            Instant::now() < until && running.0.try_wait().unwrap().is_none(),
            "fixture startup failed: {text}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let public = format!("ssh-ed25519 {}", crate::digest::base64_encode(&public()));
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "cumo-unallocated-method-fixture",
        &public,
        &fingerprint,
        Duration::from_secs(2),
        &mut || true,
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "observed"), "{rows:?}");
    assert!(rows[0].details["Remaining method advertisements"].contains(&"publickey".into()));
    assert!(rows[1].details["Unsigned precheck outcome"][0].starts_with("Failure response"));
    assert!(crate::protocol_checks::validate(&rows));
    running.0.kill().unwrap();
    running.0.wait().unwrap();
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(!text.contains("Accepted "));
    assert!(!text.contains("Starting session"));
    assert!(!text.contains("subsystem request"));
}
