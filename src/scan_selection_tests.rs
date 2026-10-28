// SPDX-License-Identifier: AGPL-3.0-only
//! Real loopback identification through both scanner analysis paths.
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::atomic::AtomicBool,
};

struct Peer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<usize>>,
}
impl Peer {
    fn new(protocol: &'static str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let finished = stop.clone();
        let worker = thread::spawn(move || {
            let deadline = std::time::Instant::now() + Duration::from_secs(15);
            let mut negotiations = 0;
            while !finished.load(Ordering::Acquire) && std::time::Instant::now() < deadline {
                let Ok((mut stream, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                stream
                    .set_read_timeout(Some(Duration::from_millis(80)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_millis(80)))
                    .unwrap();
                if protocol == "VNC" {
                    let _ = stream.write_all(b"RFB 003.008\n");
                    negotiations += 1;
                    continue;
                }
                let mut request = [0; 1024];
                let Ok(size) = stream.read(&mut request) else {
                    continue;
                };
                let request = &request[..size];
                if protocol == "HTTP" && request.starts_with(b"HEAD ") {
                    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
                    negotiations += 1;
                } else if protocol == "RDP" && request == crate::native_rdp::negotiation_request(3)
                {
                    stream
                        .write_all(&[3, 0, 0, 19, 14, 208, 0, 0, 0, 0, 0, 2, 0, 8, 0, 1, 0, 0, 0])
                        .unwrap();
                    negotiations += 1;
                }
            }
            negotiations
        });
        Self {
            address,
            stop,
            worker: Some(worker),
        }
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        assert!(self.worker.take().unwrap().join().unwrap() > 0);
    }
}

#[test]
fn mandatory_identification_runs_without_assessments_extended_checks_or_deep_analysis() {
    for protocol in ["HTTP", "RDP", "VNC"] {
        let peer = Peer::new(protocol);
        let service = probe(
            peer.address,
            "127.0.0.1",
            Duration::from_millis(500),
            "",
            "",
            &mut || true,
        )
        .unwrap()
        .unwrap();
        assert_eq!(service.name, protocol);
        assert_eq!(
            service.fingerprint.resolved_address.as_deref(),
            Some("127.0.0.1")
        );
        if protocol == "HTTP" {
            assert_eq!(service.web_pages.len(), 1);
            assert_eq!(service.web_pages[0].status_code, 200);
        } else {
            let detection = service.fingerprint.service_detection.as_ref().unwrap();
            assert_eq!(detection.protocol, protocol);
            assert_eq!(detection.status, "confirmed");
            assert!(crate::service_probe::valid(detection));
        }
        // Port hints do not participate in assertions: every peer uses an ephemeral port.
    }
}

#[test]
fn read_only_scans_also_record_required_web_and_remote_desktop_identification() {
    for protocol in ["HTTP", "RDP", "VNC"] {
        let peer = Peer::new(protocol);
        let directory =
            std::env::temp_dir().join(crate::operations::id("cumo-mandatory-detection"));
        let mut db = Store::open(&directory).unwrap();
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
        let mut task: Task = serde_json::from_value(fixture["tasks"][0].clone()).unwrap();
        task.targets = "127.0.0.1".into();
        task.ports = peer.address.port().to_string();
        task.assets.clear();
        task.findings.clear();
        task.status = "running".into();
        task.assessments = false;
        task.deep_analysis = false;
        task.audit = Default::default();
        task.nuclei = None;
        task.advanced = crate::advanced::Options {
            host_liveness: false,
            ..Default::default()
        };
        let config = crate::safe_scan::Config::default();
        task.safe_discovery = Some(config.clone());
        let id = task.id.clone();
        db.workspace.safe_scans.insert(id.clone(), config.clone());
        db.workspace.tasks.push(task.clone());
        let snapshot = db
            .nvd_mirror
            .snapshot(vec![], Default::default(), Default::default())
            .unwrap();
        let store = Arc::new(Mutex::new(db));
        let open = [OpenPort {
            host: "127.0.0.1".into(),
            ip: peer.address.ip(),
            port: peer.address.port(),
            tcp_stack: None,
        }];
        analyze_safe(&store, &id, &open, &[], &task, &config, &snapshot).unwrap();
        {
            let db = lock_store(&store).unwrap();
            let service = &db.workspace.tasks[0].assets[0].services[0];
            assert_eq!(service.name, protocol);
            assert!(service.fingerprint.safe_observation.is_some());
            if protocol == "HTTP" {
                assert_eq!(service.web_pages.len(), 1);
            } else {
                assert_eq!(
                    service
                        .fingerprint
                        .service_detection
                        .as_ref()
                        .unwrap()
                        .status,
                    "confirmed"
                );
            }
        }
        drop(store);
        let db = Store::open(&directory).unwrap();
        assert_eq!(db.workspace.tasks[0].assets[0].services[0].name, protocol);
        drop(db);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[test]
fn cancelled_required_detection_never_opens_a_connection_or_changes_evidence() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut service: Service = serde_json::from_value(serde_json::json!({"port":listener.local_addr().unwrap().port(),"protocol":"TCP","name":"Unknown","evidence":"fixture","basis":"unverified"})).unwrap();
    let before = serde_json::to_value(&service).unwrap();
    detect_required_services(
        &mut service,
        listener.local_addr().unwrap(),
        "127.0.0.1",
        Duration::from_millis(100),
        "",
        "",
        &mut || false,
    );
    assert_eq!(serde_json::to_value(service).unwrap(), before);
    assert!(matches!(listener.accept(),Err(error) if error.kind()==std::io::ErrorKind::WouldBlock));
}

#[test]
#[ignore = "requires openssl, python3 and loopback TLS sockets"]
fn mandatory_https_identification_uses_pinned_tls_and_preserves_explicit_url_scope() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    struct TlsFixture {
        directory: std::path::PathBuf,
        child: Option<std::process::Child>,
    }
    impl Drop for TlsFixture {
        fn drop(&mut self) {
            if let Some(child) = self.child.as_mut() {
                let _ = child.kill();
                let _ = child.wait();
            }
            let _ = std::fs::remove_dir_all(&self.directory);
        }
    }
    let mut fixture = TlsFixture {
        directory: std::env::temp_dir().join(crate::operations::id("cumo-required-https")),
        child: None,
    };
    std::fs::create_dir(&fixture.directory).unwrap();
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
            "/CN=localhost",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .current_dir(&fixture.directory)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let program = r#"
import socket,ssl
context=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain('cert.pem','key.pem')
with socket.socket() as listener:
 listener.bind(('127.0.0.1',0));listener.listen(4);listener.settimeout(5)
 print(listener.getsockname()[1],flush=True)
 paths=[]
 while len(paths)<2:
  raw,_=listener.accept()
  raw.settimeout(3)
  try: peer=context.wrap_socket(raw,server_side=True)
  except ssl.SSLError: raw.close();continue
  with peer:
   request=b''
   while b'\r\n\r\n' not in request:
    chunk=peer.recv(4096)
    assert chunk
    request+=chunk
   line=request.split(b'\r\n',1)[0]
   assert line in [b'HEAD / HTTP/1.1',b'HEAD /selected?fixture=1 HTTP/1.1']
   paths.append(line)
   peer.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 0\r\nConnection: close\r\n\r\n')
 assert paths==[b'HEAD / HTTP/1.1',b'HEAD /selected?fixture=1 HTTP/1.1']
"#;
    let mut child = Command::new("python3")
        .args(["-u", "-c", program])
        .current_dir(&fixture.directory)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    fixture.child = Some(child);
    let address: SocketAddr = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    for host in [
        "localhost".to_owned(),
        format!("https://localhost:{}/selected?fixture=1", address.port()),
    ] {
        let mut service:Service=serde_json::from_value(serde_json::json!({"port":address.port(),"protocol":"TCP","name":"Unknown","basis":"unverified","evidence":"fixture"})).unwrap();
        detect_required_services(
            &mut service,
            address,
            &host,
            Duration::from_secs(1),
            "",
            "",
            &mut || true,
        );
        assert_eq!(service.name, "HTTPS");
        assert_eq!(service.web_pages.len(), 1);
        assert_eq!(service.web_pages[0].scheme, "https");
        assert_eq!(service.web_pages[0].status_code, 200);
        assert!(
            service.web_pages[0]
                .url
                .ends_with(if host.starts_with("https:") {
                    "/selected?fixture=1"
                } else {
                    "/"
                })
        );
    }
    assert!(fixture.child.as_mut().unwrap().wait().unwrap().success());
}
