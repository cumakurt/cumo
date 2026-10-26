// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn public() -> Vec<u8> {
    let mut bytes = Vec::new();
    native_ssh::encode_string(b"ssh-ed25519", &mut bytes);
    native_ssh::encode_string(&[7; 32], &mut bytes);
    bytes
}
/// Deterministic post-NEWKEYS transport; encryption/framing are covered separately.
struct Fake {
    replies: std::collections::VecDeque<Vec<u8>>,
    sent: Vec<Vec<u8>>,
}
impl Fake {
    fn new(replies: Vec<Vec<u8>>) -> Self {
        Self {
            replies: replies.into(),
            sent: Vec::new(),
        }
    }
}
impl Transport for Fake {
    fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.sent.push(payload.to_vec());
        Ok(())
    }
    fn receive(&mut self) -> Result<Vec<u8>, Error> {
        self.replies.pop_front().ok_or(Error::InvalidResponse)
    }
}
fn service_accept() -> Vec<u8> {
    let mut bytes = vec![6];
    native_ssh::encode_string(b"ssh-userauth", &mut bytes);
    bytes
}
fn method_list(methods: &str, partial: bool) -> Vec<u8> {
    let mut bytes = vec![51];
    native_ssh::encode_string(methods.as_bytes(), &mut bytes);
    bytes.push(u8::from(partial));
    bytes
}
fn public_key_ok(public: &[u8]) -> Vec<u8> {
    let mut bytes = vec![60];
    native_ssh::encode_string(b"ssh-ed25519", &mut bytes);
    native_ssh::encode_string(public, &mut bytes);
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
}
#[test]
fn none_and_publickey_requests_use_auth_request_framing_without_signature() {
    let public = public();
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
                b"none".as_slice()
            }
        );
        if present {
            assert_eq!(
                rest[0], 0,
                "publickey must advertise has_signature=false, never a signature"
            );
            rest = &rest[1..];
            assert_eq!(native_ssh::string(&mut rest).unwrap(), b"ssh-ed25519");
            assert_eq!(native_ssh::string(&mut rest).unwrap(), public);
        }
        assert!(
            rest.is_empty(),
            "no signature or trailing field may follow the none/publickey request"
        );
    }
}
#[test]
fn method_and_unsigned_key_replies_require_complete_correlated_fields() {
    let mut failure = vec![51];
    native_ssh::encode_string(b"publickey,password", &mut failure);
    failure.push(0);
    assert_eq!(
        answer(&failure, None).unwrap(),
        Step::Methods {
            methods: vec!["publickey".into(), "password".into()],
            partial: false,
        }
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
    assert_eq!(answer(&ok, Some(&public())).unwrap(), Step::PublicKeyOk);
    assert!(answer(&ok, None).is_err());
    let mut wrong = public();
    wrong[30] ^= 1;
    assert!(answer(&ok, Some(&wrong)).is_err());
    assert_eq!(answer(&[52], None).unwrap(), Step::Success);
    assert!(answer(&[52, 0], None).is_err());
}
#[test]
fn none_method_outcomes_schedule_publickey_only_after_a_complete_advertisement() {
    // SUCCESS with a supplied key never schedules a publickey request.
    let mut rows = vec![row(false), row(true)];
    assert!(!none_outcome(Step::Success, true, &mut rows).unwrap());
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[0].severity, "low");
    assert_eq!(
        rows[0].details["None-method outcome"][0],
        "Server emitted USERAUTH_SUCCESS without credentials; no channel requested; effective access untested"
    );
    assert_eq!(rows[1].status, "not_assessed");
    assert!(!rows[1].details.contains_key("Precheck scheduling"));

    // A partial-success advertisement suppresses the precheck and records why.
    let mut rows = vec![row(false), row(true)];
    assert!(
        !none_outcome(
            Step::Methods {
                methods: vec!["publickey".into()],
                partial: true,
            },
            true,
            &mut rows,
        )
        .unwrap()
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Partial-success advertisement"][0], "true");
    assert_eq!(rows[1].status, "not_assessed");
    assert_eq!(
        rows[1].details["Precheck scheduling"][0],
        "Not sent: publickey was not advertised or the none-method result reported partial success"
    );

    // An advertised list without publickey suppresses the precheck too.
    let mut rows = vec![row(false), row(true)];
    assert!(
        !none_outcome(
            Step::Methods {
                methods: vec!["password".into(), "keyboard-interactive".into()],
                partial: false,
            },
            true,
            &mut rows,
        )
        .unwrap()
    );
    assert_eq!(
        rows[0].details["Remaining method advertisements"],
        vec!["password".to_string(), "keyboard-interactive".to_string()]
    );
    assert!(rows[1].details.contains_key("Precheck scheduling"));

    // Only a complete advertisement that includes publickey requests the
    // single unsigned precheck.
    let mut rows = vec![row(false), row(true)];
    assert!(
        none_outcome(
            Step::Methods {
                methods: vec!["publickey".into(), "password".into()],
                partial: false,
            },
            true,
            &mut rows,
        )
        .unwrap()
    );
    assert!(!rows[1].details.contains_key("Precheck scheduling"));

    // No supplied key means no precheck row and nothing to schedule.
    let mut rows = vec![row(false)];
    assert!(
        !none_outcome(
            Step::Methods {
                methods: vec!["publickey".into()],
                partial: false,
            },
            false,
            &mut rows,
        )
        .unwrap()
    );
    assert_eq!(rows.len(), 1);
}
#[test]
fn publickey_outcomes_report_echo_failure_and_unexpected_success_distinctly() {
    let mut rows = vec![row(false), row(true)];
    public_outcome(Step::PublicKeyOk, &mut rows);
    assert_eq!(rows[1].status, "observed");
    assert_eq!(
        rows[1].details["Unsigned precheck outcome"][0],
        "Exact algorithm/key echoed in PK_OK; signed authentication and account existence remain unproved"
    );

    let mut rows = vec![row(false), row(true)];
    public_outcome(
        Step::Methods {
            methods: vec!["publickey".into()],
            partial: true,
        },
        &mut rows,
    );
    assert_eq!(rows[1].status, "observed");
    assert_eq!(
        rows[1].details["Unsigned precheck outcome"][0],
        "Failure response; partial-success advertisement true; no key/signature retry or account-existence inference"
    );

    let mut rows = vec![row(false), row(true)];
    public_outcome(Step::Success, &mut rows);
    assert_eq!(rows[1].status, "risk_indicator");
    assert_eq!(rows[1].severity, "low");
    assert_eq!(
        rows[1].details["Unsigned precheck outcome"][0],
        "Unexpected USERAUTH_SUCCESS for an unsigned precheck; no channel requested; effective access untested"
    );
}
#[test]
fn malformed_method_lists_and_pk_ok_replies_are_rejected() {
    for methods in [
        "publickey,,password",
        "publickey,",
        "püblickey",
        "public key",
    ] {
        let mut reply = vec![51];
        native_ssh::encode_string(methods.as_bytes(), &mut reply);
        reply.push(0);
        assert!(answer(&reply, None).is_err(), "accepted {methods:?}");
    }
    let too_many = (0..33)
        .map(|index| format!("method{index}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut reply = vec![51];
    native_ssh::encode_string(too_many.as_bytes(), &mut reply);
    reply.push(0);
    assert!(answer(&reply, None).is_err());

    let at_limit = (0..32)
        .map(|index| format!("method{index}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut reply = vec![51];
    native_ssh::encode_string(at_limit.as_bytes(), &mut reply);
    reply.push(0);
    assert!(matches!(
        answer(&reply, None).unwrap(),
        Step::Methods { .. }
    ));

    let mut flag = vec![51];
    native_ssh::encode_string(b"publickey", &mut flag);
    flag.push(2);
    assert!(answer(&flag, None).is_err());

    let public = public();
    let mut wrong_algorithm = vec![60];
    native_ssh::encode_string(b"ssh-rsa", &mut wrong_algorithm);
    native_ssh::encode_string(&public, &mut wrong_algorithm);
    assert!(answer(&wrong_algorithm, Some(&public)).is_err());

    let mut trailing = public_key_ok(&public);
    trailing.push(0);
    assert!(answer(&trailing, Some(&public)).is_err());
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
fn protected_reply_branches_complete_or_stop_without_sending_extra_requests() {
    // none-method SUCCESS: one request only, reported as a low-risk advertisement.
    let mut rows = vec![row(false)];
    let mut fake = Fake::new(vec![service_accept(), vec![52]]);
    authenticate(&mut fake, "selected-user", None, &mut rows).unwrap();
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(fake.sent.len(), 2);
    assert!(rows[0].details["None-method outcome"][0].contains("no channel requested"));

    // The same SUCCESS must not schedule the supplied key's precheck.
    let supplied = public();
    let mut rows = vec![row(false), row(true)];
    let mut fake = Fake::new(vec![service_accept(), vec![52]]);
    authenticate(&mut fake, "selected-user", Some(&supplied), &mut rows).unwrap();
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(rows[1].status, "not_assessed");
    assert!(!rows[1].details.contains_key("Public-key fingerprint"));
    assert_eq!(fake.sent.len(), 2);

    // Exact unsigned PK_OK echoes the supplied key and triggers no signed retry.
    let public = public();
    let mut rows = vec![row(false), row(true)];
    let mut fake = Fake::new(vec![
        service_accept(),
        method_list("publickey", false),
        public_key_ok(&public),
    ]);
    authenticate(&mut fake, "selected-user", Some(&public), &mut rows).unwrap();
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[1].status, "observed");
    assert_eq!(fake.sent.len(), 3);
    assert_eq!(
        rows[1].details["Unsigned precheck outcome"][0],
        "Exact algorithm/key echoed in PK_OK; signed authentication and account existence remain unproved"
    );
    let mut public_request = fake.sent[2].as_slice();
    assert_eq!(public_request[0], 50);
    public_request = &public_request[1..];
    native_ssh::string(&mut public_request).unwrap();
    native_ssh::string(&mut public_request).unwrap();
    assert_eq!(
        native_ssh::string(&mut public_request).unwrap(),
        b"publickey"
    );

    // AES-CTR-protected USERAUTH_SUCCESS to an unsigned precheck stays a risk
    // indicator and never leads to a channel request.
    let mut rows = vec![row(false), row(true)];
    let mut fake = Fake::new(vec![
        service_accept(),
        method_list("publickey", false),
        vec![52],
    ]);
    authenticate(&mut fake, "selected-user", Some(&public), &mut rows).unwrap();
    assert_eq!(rows[1].status, "risk_indicator");
    assert_eq!(fake.sent.len(), 3);

    // Partial success suppresses the precheck without a third message.
    let mut rows = vec![row(false), row(true)];
    let mut fake = Fake::new(vec![service_accept(), method_list("publickey", true)]);
    authenticate(&mut fake, "selected-user", Some(&public), &mut rows).unwrap();
    assert_eq!(rows[1].status, "not_assessed");
    assert_eq!(fake.sent.len(), 2);
    assert!(
        rows[1].details["Precheck scheduling"][0]
            .contains("Not sent: publickey was not advertised")
    );

    // A malformed service acceptance fails before any user request is sent.
    let mut rows = vec![row(false)];
    let mut fake = Fake::new(vec![vec![6]]);
    assert!(authenticate(&mut fake, "selected-user", None, &mut rows).is_err());
    assert_eq!(fake.sent.len(), 1);
}
const DAEMON_LOG_TIMEOUT: Duration = Duration::from_secs(15);
const WRONG_PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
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
/// Private loopback sshd with a trusted host key and the fixture public key
/// authorized for the current account.
struct Daemon {
    running: Running,
    _directory: Directory,
    address: std::net::SocketAddr,
    fingerprint: String,
    public: String,
    log: std::path::PathBuf,
}
impl Daemon {
    fn start() -> Self {
        use std::process::{Command, Stdio};
        let directory =
            Directory(std::env::temp_dir().join(crate::operations::id("cumo-ssh-methods")));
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
        let authorized_keys = directory.0.join("authorized_keys");
        let public = format!("ssh-ed25519 {}", crate::digest::base64_encode(&public()));
        std::fs::write(&authorized_keys, format!("{public}\n")).unwrap();
        std::fs::write(&config,format!("Port {}\nListenAddress 127.0.0.1\nHostKey {}\nPidFile {}\nPasswordAuthentication yes\nKbdInteractiveAuthentication no\nPubkeyAuthentication yes\nUsePAM no\nStrictModes no\nAuthorizedKeysFile {}\nLogLevel DEBUG2\nKexAlgorithms curve25519-sha256\nHostKeyAlgorithms ssh-ed25519\nCiphers aes128-ctr\nMACs hmac-sha2-256\nLoginGraceTime 5\n",address.port(),key.display(),directory.0.join("pid").display(),authorized_keys.display())).unwrap();
        let executable = if std::path::Path::new("/usr/sbin/sshd").exists() {
            "/usr/sbin/sshd"
        } else {
            "sshd"
        };
        let running = Running(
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
        let mut daemon = Self {
            running,
            _directory: directory,
            address,
            fingerprint,
            public,
            log,
        };
        daemon.wait_for_log("server listening", |text| text.contains("Server listening"));
        daemon
    }
    fn log_text(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
    fn wait_for_log(&mut self, description: &str, matches: impl Fn(&str) -> bool) -> String {
        let until = std::time::Instant::now() + DAEMON_LOG_TIMEOUT;
        loop {
            let text = self.log_text();
            if matches(&text) {
                return text;
            }
            assert!(
                std::time::Instant::now() < until,
                "sshd log did not show {description} within {DAEMON_LOG_TIMEOUT:?}: {text}"
            );
            assert!(
                self.running.0.try_wait().unwrap().is_none(),
                "sshd exited before {description}: {text}"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }
    fn stop(mut self) -> String {
        self.running.0.kill().unwrap();
        self.running.0.wait().unwrap();
        self.log_text()
    }
    fn endpoint(&self) -> Endpoint<'static> {
        Endpoint {
            address: self.address,
            host: "localhost",
            interface: "",
            tls: false,
        }
    }
}
#[test]
#[ignore = "requires sshd and private loopback sockets"]
fn wrong_host_key_pin_stops_before_any_user_authentication_message() {
    const USERNAME: &str = "cumo-unallocated-pin-fixture";
    let mut daemon = Daemon::start();
    let rows = run(
        daemon.endpoint(),
        USERNAME,
        &daemon.public,
        WRONG_PIN,
        Duration::from_secs(2),
        &mut || true,
    );
    assert_eq!(rows.len(), 2);
    assert!(
        rows.iter().all(|row| row.status == "not_assessed"),
        "{rows:?}"
    );
    for row in &rows {
        for detail in [
            "Remaining method advertisements",
            "Partial-success advertisement",
            "Precheck scheduling",
            "Public-key fingerprint",
            "Unsigned precheck outcome",
            "None-method outcome",
        ] {
            assert!(
                !row.details.contains_key(detail),
                "pin mismatch retained user-authentication data {detail}: {row:?}"
            );
        }
        let assessment = &row.details["Assessment"][0];
        assert!(assessment.contains("Host-key pin mismatch"), "{assessment}");
        assert!(
            !assessment.contains("SHA256:") && !assessment.contains(WRONG_PIN),
            "pin mismatch echoed key material: {assessment}"
        );
    }
    assert!(crate::protocol_checks::validate(&rows));
    // sshd writes DEBUG2 asynchronously to the configured log file, so wait for
    // any one of the terminal signals instead of assuming a fixed schedule.
    let text = daemon.wait_for_log("a closed connection after key exchange", |text| {
        text.contains("Connection closed")
            || text.contains("Connection reset")
            || text.contains("Disconnected from")
            || text.contains("connections without attempting authentication")
    });
    assert!(
        text.contains("kex:")
            || text.contains("SSH2_MSG_KEXINIT")
            || text.contains("expecting SSH2_MSG_NEWKEYS")
            || text.contains("list_hostkey_types"),
        "the host-key exchange was not observed: {text}"
    );
    for forbidden in [
        "userauth-request",
        "Postponed publickey",
        "Failed none for",
        USERNAME,
    ] {
        assert!(
            !text.contains(forbidden),
            "pin mismatch emitted {forbidden:?}: {text}"
        );
    }
    daemon.stop();
}
#[test]
#[ignore = "requires sshd, ssh-keygen and private loopback sockets"]
fn real_ssh_daemon_returns_fresh_methods_and_unsigned_public_key_decline_without_signed_login() {
    use std::process::Command;
    let daemon = Daemon::start();
    let rows = run(
        daemon.endpoint(),
        "cumo-unallocated-method-fixture",
        &daemon.public,
        &daemon.fingerprint,
        Duration::from_secs(2),
        &mut || true,
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "observed"), "{rows:?}");
    assert!(rows[0].details["Remaining method advertisements"].contains(&"publickey".into()));
    assert!(rows[1].details["Unsigned precheck outcome"][0].starts_with("Failure response"));
    assert!(crate::protocol_checks::validate(&rows));
    // The same encrypted precheck against an account whose authorized_keys holds
    // the supplied public key must produce PK_OK without a signature.
    let account = std::env::var("USER")
        .or_else(|_| std::env::var("LOGNAME"))
        .unwrap_or_else(|_| {
            String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout)
                .unwrap()
                .trim()
                .to_owned()
        });
    let authorized = run(
        daemon.endpoint(),
        &account,
        &daemon.public,
        &daemon.fingerprint,
        Duration::from_secs(2),
        &mut || true,
    );
    assert_eq!(authorized.len(), 2);
    assert_eq!(authorized[1].status, "observed");
    assert_eq!(
        authorized[1].details["Unsigned precheck outcome"][0],
        "Exact algorithm/key echoed in PK_OK; signed authentication and account existence remain unproved"
    );
    assert!(crate::protocol_checks::validate(&authorized));
    let text = daemon.stop();
    // "Accepted key ... found at" is expected for the unsigned PK_OK precheck; a
    // completed authentication or session would look different.
    for completed in [
        "Accepted publickey for",
        "Accepted password for",
        "Accepted none for",
        "Starting session",
        "subsystem request",
    ] {
        assert!(!text.contains(completed), "{completed} in: {text}");
    }
}
