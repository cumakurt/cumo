// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
const INVENTORY_XML: &[u8] = b"<ConfigRoot><ConfigEntry id='PRIVATE_ID'><vmxCfgPath>/PRIVATE_VM/PRIVATE_NAME.vmx</vmxCfgPath></ConfigEntry></ConfigRoot>";
const RPC: &[u8] = b"<html><p>method=open service:6.0.2.8165\n<p>service_name=/\n<p>meta_info=\n<ul><li>PRIVATE_KEY<li>SR|PRIVATE_VALUE</ul></html>";
struct Server {
    address: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    fn new(respond: impl Fn(&str, &str) -> (u16, &'static str, Vec<u8>) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let thread = std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let (mut socket, _) = match listener.accept() {
                    Ok(p) => p,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut bytes = Vec::new();
                while !bytes.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    if socket.read_exact(&mut b).is_err() {
                        break;
                    }
                    bytes.push(b[0]);
                    assert!(bytes.len() < 8192);
                }
                let mut request = String::from_utf8(bytes).unwrap();
                let length = request
                    .lines()
                    .find_map(|line| {
                        line.to_ascii_lowercase()
                            .strip_prefix("content-length:")
                            .map(str::trim)
                            .and_then(|v| v.parse::<usize>().ok())
                    })
                    .unwrap_or(0);
                assert!(length < 256);
                let mut body = vec![0; length];
                socket.read_exact(&mut body).unwrap();
                request.push_str(std::str::from_utf8(&body).unwrap());
                assert!(!request.to_ascii_lowercase().contains("authorization:"));
                assert!(!request.to_ascii_lowercase().contains("cookie:"));
                let first = request.lines().next().unwrap();
                let parts: Vec<_> = first.split_ascii_whitespace().collect();
                let method = parts[0];
                let path = parts[1];
                let (status, mime, body) = respond(method, path);
                seen.lock().unwrap().push(request.clone());
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status} Fixture\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                if method != "HEAD" {
                    let _ = socket.write_all(&body);
                }
            }
        });
        Self {
            address,
            stop,
            requests,
            thread: Some(thread),
        }
    }
    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            address: self.address,
            host: "pinned.invalid",
            interface: "",
            tls: false,
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}
fn positive(method: &str, path: &str) -> (u16, &'static str, Vec<u8>) {
    match path {
        "/_vti_inf.html" => (
            200,
            "text/html",
            b"<!-- FPVersion=\"6.0.2.8165\" -->".to_vec(),
        ),
        AUTHOR => {
            assert_eq!(method, "POST");
            (200, "text/html", RPC.to_vec())
        }
        "/jmx-console/" => (if method == "GET" { 401 } else { 500 }, "text/html", vec![]),
        p if TRAVERSAL.contains(&p) => (200, "text/xml", INVENTORY_XML.to_vec()),
        _ => (404, "text/plain", b"missing".to_vec()),
    }
}
#[test]
fn legacy_workflows_use_pinned_bounded_transport_and_discard_values() {
    let server = Server::new(positive);
    let rows = run(server.endpoint(), &[], Duration::from_secs(2), &mut || true);
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|r| r.status == "risk_indicator"));
    let report = serde_json::to_string(&rows).unwrap();
    assert!(!report.contains("PRIVATE_"));
    assert!(!report.contains("6.0.2.8165"));
    let requests = server.requests.lock().unwrap();
    assert!(requests.len() <= 10);
    let post = requests.iter().find(|r| r.starts_with("POST ")).unwrap();
    assert!(post.starts_with("POST /_vti_bin/_vti_aut/author.dll HTTP/1.1\r\n"));
    let lower = post.to_ascii_lowercase();
    assert!(lower.contains("content-type: application/x-www-form-urlencoded\r\n"));
    assert!(lower.contains("x-vermeer-content-type: application/x-www-form-urlencoded\r\n"));
    assert!(post.ends_with("\r\n\r\nmethod=open+service%3A6.0.2.8165&service_name=%2F"));
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with(&format!("GET {} ", TRAVERSAL[0])))
    );
    assert!(!requests.iter().any(|r| r.contains("PRIVATE_")));
}
#[test]
fn wildcard_success_and_plain_200_rpc_are_not_risk_indicators() {
    let server = Server::new(|_, _| {
        (
            200,
            "text/html",
            b"<html>FPVersion=\"6.0.2.8165\" public fallback</html>".to_vec(),
        )
    });
    let rows = run(server.endpoint(), &[], Duration::from_secs(2), &mut || true);
    assert!(rows.iter().all(|r| r.status != "risk_indicator"));
    assert!(
        !server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| TRAVERSAL.iter().any(|p| r.contains(p)))
    );
}
#[test]
fn vmware_controls_and_malformed_xml_prevent_inventory_claim() {
    for direct_success in [false, true] {
        let server = Server::new(move |method, path| {
            if path == INVENTORY && direct_success {
                return (200, "text/xml", INVENTORY_XML.to_vec());
            }
            if TRAVERSAL.contains(&path) {
                return (
                    200,
                    "text/xml",
                    b"<ConfigRoot><ConfigEntry><vmxCfgPath>/PRIVATE.vmx</vmxCfgPath>".to_vec(),
                );
            }
            positive(method, path)
        });
        let rows = run(server.endpoint(), &[], Duration::from_secs(2), &mut || true);
        assert_ne!(rows[1].status, "risk_indicator");
    }
}
#[test]
fn encoded_traversal_fallback_is_sent_without_normalization() {
    let server = Server::new(|method, path| {
        if path == TRAVERSAL[0] {
            (404, "text/plain", vec![])
        } else {
            positive(method, path)
        }
    });
    let rows = run(server.endpoint(), &[], Duration::from_secs(2), &mut || true);
    assert_eq!(rows[1].status, "risk_indicator");
    assert!(
        server
            .requests
            .lock()
            .unwrap()
            .iter()
            .any(|r| r.starts_with(&format!("GET {} ", TRAVERSAL[1])))
    );
}
#[test]
fn cancellation_deadline_and_invalid_paths_send_no_requests() {
    let server = Server::new(positive);
    let rows = run(server.endpoint(), &[], Duration::from_secs(2), &mut || {
        false
    });
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    let rows = run(server.endpoint(), &[], Duration::ZERO, &mut || true);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    let rows = run(
        server.endpoint(),
        &["/../other".into()],
        Duration::from_secs(2),
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    assert!(server.requests.lock().unwrap().is_empty());
}
#[test]
fn only_safe_console_paths_are_compared_and_request_count_is_bounded() {
    let server = Server::new(|method, path| {
        if path.ends_with("/jmx-console/") {
            (if method == "GET" { 403 } else { 200 }, "text/html", vec![])
        } else {
            positive(method, path)
        }
    });
    let paths: Vec<_> = (0..8)
        .map(|i| format!("/selected{i}/jmx-console/"))
        .collect();
    let rows = run(
        server.endpoint(),
        &paths,
        Duration::from_secs(2),
        &mut || true,
    );
    assert_eq!(rows[2].status, "risk_indicator");
    assert!(server.requests.lock().unwrap().len() <= 24);
}
#[test]
fn author_rpc_helper_rejects_non_fixed_path_without_io() {
    let server = Server::new(positive);
    for path in [
        "/arbitrary",
        "//_vti_bin/_vti_aut/author.dll",
        "/_vti_bin/_vti_aut/author.dll?x=1",
    ] {
        assert!(
            crate::native_http::frontpage_open_service(
                server.endpoint(),
                path,
                Instant::now() + Duration::from_secs(1),
                &mut || true
            )
            .is_err()
        );
    }
    assert!(server.requests.lock().unwrap().is_empty());
}
#[test]
fn strict_metadata_parsers_reject_error_unbounded_and_unrelated_shapes() {
    assert_eq!(inventory_count(INVENTORY_XML), Some(1));
    assert_eq!(rpc_metadata(RPC), Some(1));
    assert!(inventory_count(b"<ConfigRoot><ConfigEntry><vmxCfgPath>relative.vmx</vmxCfgPath></ConfigEntry></ConfigRoot>").is_none());
    assert!(inventory_count(&vec![b'x'; 32769]).is_none());
    assert!(rpc_metadata(&[RPC, b"error"].concat()).is_none());
    let valid = std::str::from_utf8(RPC).unwrap();
    for invalid_version in [".", "6..2.8165", "6.0.2", "6.0.2.a", "6.0.2.816500"] {
        assert!(rpc_metadata(valid.replace("6.0.2.8165", invalid_version).as_bytes()).is_none());
    }
    for invalid_service in ["/other", "//", "/?value=other", "/prefix/"] {
        assert!(
            rpc_metadata(
                valid
                    .replace("service_name=/", &format!("service_name={invalid_service}"))
                    .as_bytes()
            )
            .is_none()
        );
    }
    assert!(
        rpc_metadata(b"method=open service:6.0\nservice_name=/\nmeta_info=<ul><li>one</ul>")
            .is_none()
    );
}
#[test]
fn aggregate_response_budget_stops_further_requests() {
    let server = Server::new(|method, path| {
        let (status, mime, _) = positive(method, path);
        if method == "POST" {
            return (status, mime, RPC.to_vec());
        }
        (status, mime, vec![b'x'; 32768])
    });
    let paths: Vec<_> = (0..8)
        .map(|i| format!("/selected{i}/jmx-console/"))
        .collect();
    let _ = run(
        server.endpoint(),
        &paths,
        Duration::from_secs(2),
        &mut || true,
    );
    assert!(server.requests.lock().unwrap().len() <= 10);
}
#[test]
fn jboss_same_method_policy_and_missing_head_catchall_are_not_candidates() {
    for head_catchall in [false, true] {
        let server = Server::new(move |method, path| {
            if path == MISSING && method == "HEAD" && head_catchall {
                return (200, "text/html", vec![]);
            }
            if path == "/jmx-console/" {
                return (401, "text/html", vec![]);
            }
            positive(method, path)
        });
        let rows = run(server.endpoint(), &[], Duration::from_secs(2), &mut || true);
        assert_ne!(rows[2].status, "risk_indicator");
    }
}
