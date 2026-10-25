// SPDX-License-Identifier: AGPL-3.0-only
use crate::{advanced, api, model::*, scan_policy, store::Store};
use serde_json::json;
use std::sync::{Arc, Mutex};
#[test]
fn readiness_preview_is_read_only_and_checks_path_scope() {
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-native-preview"));
    let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
    let before = serde_json::to_value(&store.lock().unwrap().workspace).unwrap();
    let result=api::dispatch(&store,"POST","/api/scan/preview",&serde_json::to_vec(&json!({"name":"Preview","targets":"2001:db8::1","ports":"443","nuclei":false,"advanced":{"trace_route":true,"trace_port":33434,"trace_hops":4}})).unwrap()).unwrap();
    assert_eq!(result["targets"], 1);
    assert_eq!(result["preflight"]["effective_mode"], "socket");
    assert_eq!(result["queued"], false);
    assert_eq!(
        serde_json::to_value(&store.lock().unwrap().workspace).unwrap(),
        before
    );
    let policy = scan_policy::Policy {
        enabled: true,
        allowed: "2001:db8::/32".into(),
        ports: "443".into(),
        ..Default::default()
    };
    let options = advanced::Options {
        trace_route: true,
        ..Default::default()
    };
    assert!(
        scan_policy::check(
            &policy,
            &["2001:db8::1".into()],
            &[443],
            &options,
            false,
            false,
            None
        )
        .is_err()
    );
    let options = advanced::Options {
        local_neighbor: true,
        ..Default::default()
    };
    assert!(
        scan_policy::check(
            &policy,
            &["2001:db8::1".into()],
            &[443],
            &options,
            false,
            false,
            None
        )
        .is_err()
    );
}
#[test]
fn legacy_options_and_new_evidence_round_trip_with_bounds() {
    let options: advanced::Options = serde_json::from_value(json!({"tcp":true})).unwrap();
    assert!(!options.trace_route && !options.local_neighbor && !options.extended_checks);
    assert_eq!(options.trace_port, 33434);
    let request:NewTask=serde_json::from_value(json!({"name":"Too broad","targets":"192.0.2.0/23","ports":"443","advanced":{"trace_route":true}})).unwrap();
    assert!(task_endpoints(&request).is_err());
    let stack = advanced::TcpStackObservation {
        ttl: 61,
        window_size: 5840,
        window_scale: Some(7),
        timestamp: true,
        ..Default::default()
    };
    let repeated = advanced::infer_os(&vec![stack.clone(); 100]).unwrap();
    let single = advanced::infer_os(&[stack]).unwrap();
    assert_eq!(repeated.candidates[0].score, single.candidates[0].score);
    assert_eq!(repeated.confidence, single.confidence);
    let mut conflicting = advanced::TcpStackObservation {
        ttl: 125,
        window_size: 64240,
        ..Default::default()
    };
    let linux = advanced::TcpStackObservation {
        ttl: 61,
        window_size: 5840,
        ..Default::default()
    };
    assert_eq!(
        advanced::infer_os(&[linux, conflicting.clone()])
            .unwrap()
            .confidence,
        "conflicting"
    );
    conflicting.ttl = 0;
    let fp = crate::fingerprint::Fingerprint {
        tcp_stack: Some(conflicting),
        ..Default::default()
    };
    assert!(crate::identification::validate_fingerprint(&fp).is_err());
}
#[test]
fn service_identification_metadata_is_additive_and_validated() {
    let legacy: crate::fingerprint::Fingerprint = serde_json::from_value(json!({})).unwrap();
    assert!(legacy.service_detection.is_none());
    let mut fingerprint = crate::fingerprint::Fingerprint {
        service_detection: Some(crate::service_probe::Detection {
            protocol: "Redis".into(),
            transport: "tls".into(),
            status: "confirmed".into(),
            attempts: 2,
            evidence: "Correlated native fixture".into(),
        }),
        ..Default::default()
    };
    assert!(crate::identification::validate_fingerprint(&fingerprint).is_ok());
    fingerprint.service_detection.as_mut().unwrap().attempts = 9;
    assert!(crate::identification::validate_fingerprint(&fingerprint).is_err());
}
#[test]
fn a_single_network_os_estimate_remains_unverified() {
    let mut fingerprint = crate::fingerprint::Fingerprint {
        tcp_stack: Some(advanced::TcpStackObservation {
            ttl: 61,
            window_size: 5840,
            window_scale: Some(7),
            timestamp: true,
            ..Default::default()
        }),
        ..Default::default()
    };
    crate::identification::fuse_identity(&mut fingerprint);
    assert_eq!(fingerprint.os_confidence, "unverified_hint");
    assert!(fingerprint.operating_system.unwrap().starts_with("Linux"));
}
#[test]
fn exhausted_detailed_coverage_reports_truncation() {
    let mut workspace = Workspace::default();
    workspace.assurance.coverage.insert(
        "fixture".into(),
        crate::coverage::Run {
            recorded: crate::coverage::MAX_RECORDS,
            ..Default::default()
        },
    );
    crate::coverage::record_probe(
        &mut workspace,
        "fixture",
        "192.0.2.1",
        "192.0.2.1",
        443,
        crate::scan_runtime::Probe {
            state: "no_response".into(),
            reason: "bounded_timeout".into(),
            attempts: 2,
            rtt_ms: None,
        },
    );
    assert!(workspace.assurance.coverage["fixture"].truncated);
    assert!(workspace.assurance.coverage["fixture"].hosts.is_empty());
}
#[test]
fn detailed_coverage_preserves_legacy_states_and_reason() {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
    let mut workspace = Workspace {
        version: 1,
        ..Default::default()
    };
    workspace.tasks = serde_json::from_value(fixture["tasks"].clone()).unwrap();
    let id = workspace.tasks[0].id.clone();
    let host = crate::targets::expand(&workspace.tasks[0].targets).unwrap()[0].clone();
    crate::coverage::begin(&mut workspace, &id);
    crate::coverage::record_probe(
        &mut workspace,
        &id,
        &host,
        "192.0.2.1",
        443,
        crate::scan_runtime::Probe {
            state: "filtered".into(),
            reason: "icmp_destination_unreachable_code_13".into(),
            attempts: 1,
            rtt_ms: None,
        },
    );
    assert_eq!(
        crate::coverage::outcome(&workspace, &workspace.tasks[0], &host, 443, "tcp").0,
        "no_response"
    );
    assert_eq!(
        workspace.assurance.coverage[&id].hosts[&host].reasons[&443].state,
        "filtered"
    );
    assert!(crate::coverage::validate(&workspace.assurance.coverage).is_ok());
}

#[test]
fn native_http_keeps_explicit_url_path_and_never_follows_redirects() {
    use std::{
        io::{Read, Write},
        net::TcpListener,
        time::{Duration, Instant},
    };
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut requests = Vec::new();
        while requests.len() < 2 && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    socket
                        .set_read_timeout(Some(Duration::from_millis(500)))
                        .unwrap();
                    let mut bytes = [0u8; 2048];
                    let n = socket.read(&mut bytes).unwrap();
                    requests.push(String::from_utf8_lossy(&bytes[..n]).to_string());
                    socket.write_all(b"HTTP/1.1 302 Found\r\nLocation: http://198.51.100.99/private\r\nAllow: GET, PUT\r\nServer: Origin/1\r\nServer: Proxy/2\r\nDate: Sun, 06 Nov 1994 08:49:37 GMT\r\nWWW-Authenticate: Digest realm=\"Basic, NTLM\", nonce=\"PRIVATE_NONCE\", qop=\"auth,auth-int\"\r\nWWW-Authenticate: Negotiate PRIVATE_AUTH_TOKEN\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(1))
                }
                Err(error) => panic!("{error}"),
            }
        }
        requests
    });
    let url = format!("http://fixture.invalid:{}/chosen", address.port());
    let rows = crate::native_http::run(
        address,
        &url,
        "http",
        "",
        Duration::from_millis(500),
        true,
        || true,
    );
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(
        requests
            .iter()
            .all(|r| r.lines().next().unwrap().contains(" /chosen HTTP/1.1"))
    );
    assert!(rows.iter().any(|r| r.id == "native-http-methods"));
    let clock = rows
        .iter()
        .find(|row| row.id == "native-http-date")
        .unwrap();
    assert_eq!(clock.details["Reported UTC"], ["1994-11-06 08:49:37"]);
    assert!(
        clock
            .details
            .contains_key("Difference from request start seconds")
    );
    let auth = rows
        .iter()
        .find(|row| row.id == "native-http-auth-schemes")
        .unwrap();
    assert_eq!(auth.status, "observed");
    assert_eq!(auth.details["Schemes"], ["Digest", "Negotiate"]);
    assert_eq!(auth.details["Realms"], ["Digest: Basic, NTLM"]);
    assert_eq!(
        auth.details["Quality of protection"],
        ["Digest: auth,auth-int"]
    );
    let server = rows
        .iter()
        .find(|row| row.id == "native-http-server-header")
        .unwrap();
    assert_eq!(
        server.details["Server advertisements"],
        ["Origin/1", "Proxy/2"]
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE_"));
    assert!(crate::protocol_checks::validate(&rows));
    assert!(requests.iter().all(|r| !r.contains("198.51.100.99")));
}
#[test]
#[ignore = "requires openssl, python3 and loopback sockets"]
fn tls_profiles_negotiate_only_the_requested_version() {
    use std::{
        io::BufRead,
        net::TcpStream,
        process::{Command, Stdio},
        time::Duration,
    };
    let dir = std::env::temp_dir().join(crate::operations::id("cumo-tls-profile"));
    std::fs::create_dir_all(&dir).unwrap();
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
        .current_dir(&dir)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let script = "import ssl,socket\nc=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.minimum_version=ssl.TLSVersion.TLSv1_2;c.maximum_version=ssl.TLSVersion.TLSv1_2;c.load_cert_chain('cert.pem','key.pem')\ns=socket.socket();s.bind(('127.0.0.1',0));s.listen(2);s.settimeout(5);print(s.getsockname()[1],flush=True)\nfor _ in range(2):\n x,_=s.accept()\n try:\n  with c.wrap_socket(x,server_side=True) as t: t.recv(1)\n except ssl.SSLError: x.close()\n";
    let mut child = Command::new("python3")
        .args(["-c", script])
        .current_dir(&dir)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let port = port.trim().parse::<u16>().unwrap();
    for (version, accepted) in [(0x0303, true), (0x0304, false)] {
        let socket = TcpStream::connect(("127.0.0.1", port)).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(
            crate::tls::TlsStream::wrap_socket_profile(socket, "localhost", version, None).is_ok(),
            accepted
        );
    }
    assert!(child.wait().unwrap().success());
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
#[ignore = "requires openssl, python3 and loopback sockets"]
fn starttls_and_tls_service_identification_use_real_handshakes() {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
        time::Duration,
    };
    let directory = std::env::temp_dir().join(crate::operations::id("cumo-starttls-fixture"));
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
c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain('cert.pem','key.pem')
s=socket.socket();s.bind(('127.0.0.1',0));s.listen(8);s.settimeout(8)
print(s.getsockname()[1],flush=True)
def line(x):
 b=b''
 while not b.endswith(b'\r\n'):
  q=x.recv(1)
  if not q: raise RuntimeError('truncated command')
  b+=q
  if len(b)>1024: raise RuntimeError('oversized command')
 return b
cases=[
(b'220 fixture ESMTP\r\n',b'EHLO cumo.invalid\r\n',b'250-fixture\r\n250 STARTTLS\r\n',b'STARTTLS\r\n',b'220 ready\r\n'),
(b'* OK IMAP fixture\r\n',b'c001 CAPABILITY\r\n',b'* CAPABILITY IMAP4rev1 STARTTLS\r\nc001 OK done\r\n',b'c002 STARTTLS\r\n',b'c002 OK ready\r\n'),
(b'+OK POP3 fixture\r\n',b'CAPA\r\n',b'+OK capabilities\r\nSTLS\r\n.\r\n',b'STLS\r\n',b'+OK ready\r\n'),
(b'220 FTP fixture\r\n',b'FEAT\r\n',b'211-Features\r\n AUTH TLS\r\n211 End\r\n',b'AUTH TLS\r\n',b'234 ready\r\n')]
for greeting,command,caps,upgrade,ack in cases:
 x,_=s.accept();x.settimeout(3);x.sendall(greeting)
 assert line(x)==command
 x.sendall(caps)
 assert line(x)==upgrade
 x.sendall(ack)
 with c.wrap_socket(x,server_side=True) as t:
  try: t.recv(1)
  except OSError: pass
# First identification attempt receives a passive greeting inside TLS.
x,_=s.accept();x.settimeout(3)
with c.wrap_socket(x,server_side=True) as t:
 t.sendall(b'SSH-2.0-OpenSSH_9.9\r\n')
 try: t.recv(1)
 except OSError: pass
"#;
    let mut server = Command::new("python3")
        .args(["-c", program])
        .current_dir(&directory)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    std::io::BufReader::new(server.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    for protocol in ["SMTP", "IMAP", "POP3", "FTP"] {
        let rows = crate::native_starttls::run(
            address,
            protocol,
            "localhost",
            "",
            Duration::from_millis(500),
            || true,
        );
        assert_eq!(
            rows[0].status, "observed",
            "{protocol}: {}",
            rows[0].evidence
        );
        assert!(rows[0].evidence.contains("completed an explicit upgrade"));
    }
    let detected = crate::service_probe::run(
        address,
        "localhost",
        "",
        Duration::from_millis(500),
        &Default::default(),
        || true,
    );
    assert_eq!(detected.service_name.as_deref(), Some("SSH"));
    assert_eq!(detected.certificate.as_ref().unwrap().sha256.len(), 64);
    let observation = detected.service_detection.unwrap();
    assert_eq!(observation.transport, "tls");
    assert_eq!(observation.attempts, 1);
    assert!(server.wait().unwrap().success());
    std::fs::remove_dir_all(directory).unwrap();
}
