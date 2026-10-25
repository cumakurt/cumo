// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn public_blob() -> Vec<u8> {
    let mut value = Vec::new();
    native_ssh::encode_string(b"ssh-ed25519", &mut value);
    native_ssh::encode_string(&[7; 32], &mut value);
    value
}
fn public_packet() -> Vec<u8> {
    let mut packet = vec![31];
    native_ssh::encode_string(&public_blob(), &mut packet);
    native_ssh::encode_string(&[9; 32], &mut packet);
    let mut signature = Vec::new();
    native_ssh::encode_string(b"ssh-ed25519", &mut signature);
    native_ssh::encode_string(&[3; 64], &mut signature);
    native_ssh::encode_string(&signature, &mut packet);
    packet
}
#[test]
fn ssh_public_key_reply_requires_exact_typed_key_ephemeral_and_signature_fields() {
    let good = public_packet();
    let parsed = public_reply(&good).unwrap();
    assert_eq!(parsed.key, [7; 32]);
    assert_eq!(parsed.ephemeral, [9; 32]);
    for length in 0..good.len() {
        assert!(public_reply(&good[..length]).is_err());
    }
    let mut extra = good;
    extra.push(0);
    assert!(public_reply(&extra).is_err());
    let mut proposal = proposal().unwrap();
    assert_eq!(selected(&proposal).unwrap(), ("curve25519-sha256", false));
    let last = proposal.len() - 5;
    proposal[last] = 1;
    assert_eq!(selected(&proposal).unwrap(), ("curve25519-sha256", false));
}

#[test]
fn ssh_invalid_signature_never_produces_a_key_result_or_sends_newkeys_or_authentication() {
    use crate::native_transport_fixture::finish;
    use std::io::{BufRead, BufReader, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).unwrap();
        assert_eq!(line, "SSH-2.0-Cumo_0.1\r\n");
        socket
            .get_mut()
            .write_all(b"SSH-2.0-ExampleServer\r\n")
            .unwrap();
        fn payload(socket: &mut impl std::io::Read) -> Vec<u8> {
            let mut header = [0; 5];
            socket.read_exact(&mut header).unwrap();
            let length = u32::from_be_bytes(header[..4].try_into().unwrap()) as usize;
            assert!(length < 8192);
            let mut body = vec![0; length - 1];
            socket.read_exact(&mut body).unwrap();
            body.truncate(body.len() - header[4] as usize);
            body
        }
        let proposal = payload(&mut socket);
        assert_eq!(proposal[0], 20);
        socket
            .get_mut()
            .write_all(&native_ssh::packet(&proposal))
            .unwrap();
        let init = payload(&mut socket);
        assert_eq!(init[0], 30);
        assert_eq!(&init[1..5], &[0, 0, 0, 32]);
        assert_eq!(init.len(), 37);
        socket
            .get_mut()
            .write_all(&native_ssh::packet(&public_packet()))
            .unwrap();
        finish(socket.into_inner());
        // All client messages were consumed before finish; no NEWKEYS/service/user-auth message follows.
    });
    let result = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert!(matches!(result, Err(Error::InvalidResponse)));
}
#[test]
#[ignore = "requires sshd, ssh-keygen and local SSH sockets"]
fn ssh_hostkey_matches_real_daemon_fingerprint_and_stops_before_user_authentication() {
    use std::{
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
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("cumo-ssh-hostkey")));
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
    let expected = std::str::from_utf8(&output.stdout)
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
    std::fs::write(&config,format!("Port {}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nPasswordAuthentication no\nKbdInteractiveAuthentication no\nUsePAM no\nAuthorizedKeysFile none\nLogLevel VERBOSE\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nCiphers aes128-ctr\nMACs hmac-sha2-256\nLoginGraceTime 5\n",address.port(),key.display(),directory.0.join("pid").display())).unwrap();
    let sshd = if std::path::Path::new("/usr/sbin/sshd").exists() {
        "/usr/sbin/sshd"
    } else {
        "sshd"
    };
    let mut running = Running(
        Command::new(sshd)
            .args(["-D", "-f"])
            .arg(&config)
            .arg("-E")
            .arg(&log)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let text = std::fs::read_to_string(&log).unwrap_or_default();
        if text.contains("Server listening") {
            break;
        }
        assert!(
            Instant::now() < deadline && running.0.try_wait().unwrap().is_none(),
            "local SSH fixture did not start: {text}"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    assert_eq!(row.details["SHA-256 fingerprint"], [expected]);
    assert!(row.details["Verification"][0].starts_with("Ed25519 signature"));
    assert_eq!(row.status, "observed");
    let legacy = crate::native_ssh1::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    assert_eq!(legacy.status, "observed");
    assert_eq!(
        legacy.details["Server identification protocol advertisement"],
        ["2.0"]
    );
    assert_eq!(legacy.severity, "info");
    running.0.kill().unwrap();
    running.0.wait().unwrap();
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(
        !log.contains("Accepted ")
            && !log.contains("Failed password")
            && !log.contains("userauth-request")
    );
}
