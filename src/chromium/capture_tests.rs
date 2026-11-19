// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::fs;
use std::net::TcpListener;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
struct Lab {
    address: std::net::SocketAddr,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Lab {
    fn new(ip: &str, body: String, extra_headers: &str) -> Self {
        Self::with_status(ip, "200 OK", body, extra_headers)
    }

    fn with_status(ip: &str, status: &'static str, body: String, extra_headers: &str) -> Self {
        let listener = TcpListener::bind((ip, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let extra = extra_headers.to_string();
        let thread = thread::spawn(move || {
            while !done.load(Ordering::Acquire) {
                let Ok((mut socket, _)) = listener.accept() else {
                    thread::sleep(Duration::from_millis(2));
                    continue;
                };
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Vec::new();
                while bytes.len() < 32768 && !bytes.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if socket.read(&mut byte).unwrap_or(0) == 0 {
                        break;
                    }
                    bytes.extend(byte);
                }
                seen.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&bytes).into_owned());
                let response = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}",
                    body.len()
                );
                let _ = socket.write_all(response.as_bytes());
            }
        });
        Self {
            address,
            requests,
            stop,
            thread: Some(thread),
        }
    }
    fn url(&self) -> String {
        format!("http://{}/", self.address)
    }
    fn seen(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

#[test]
fn screenshot_renders_repeated_policy_headers_and_labels_empty_error_bodies() {
    let target = Lab::with_status(
        "127.0.0.1",
        "406 Not Acceptable",
        "<title>Observed device response</title><p>Device error page</p>".into(),
        "X-Frame-Options: SAMEORIGIN\r\nX-Frame-Options: SAMEORIGIN\r\nContent-Security-Policy: default-src 'none'\r\nContent-Security-Policy: frame-ancestors 'none'\r\n",
    );
    let empty = Lab::with_status("127.0.0.1", "404 Not Found", String::new(), "");
    let ambiguous = Lab::with_status(
        "127.0.0.1",
        "302 Found",
        String::new(),
        "Location: /one\r\nLocation: /two\r\n",
    );
    let mut browser = Browser::launch().unwrap();
    let output = std::env::temp_dir().join(crate::operations::id("capture-policy-headers"));
    let (title, error) = browser.capture(&target.url(), &output, None, None).unwrap();
    assert_eq!(error, None);
    assert_eq!(title, "Observed device response");
    assert!(fs::read(&output).unwrap().starts_with(PNG_SIGNATURE));
    fs::remove_file(&output).unwrap();
    let (_, error) = browser.capture(&empty.url(), &output, None, None).unwrap();
    assert_eq!(
        error.as_deref(),
        Some("HTTP 404 returned an empty response body")
    );
    assert!(!output.exists());
    let (_, error) = browser
        .capture(&ambiguous.url(), &output, None, None)
        .unwrap();
    assert_eq!(
        error.as_deref(),
        Some("Unsupported screenshot response framing")
    );
    assert!(!output.exists());
}
impl Drop for Lab {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap();
    }
}
#[test]
fn screenshot_shared_browser_retains_cookie_between_distinct_origins() {
    let target_a = Lab::new(
        "127.0.0.1",
        "<title>A</title>".into(),
        "Set-Cookie: audit_capture_cookie=CANARY; Path=/; HttpOnly\r\n",
    );
    let target_b = Lab::new("127.0.0.1", "<title>B</title>".into(), "");
    assert_ne!(target_a.address.port(), target_b.address.port());
    let mut browser = Browser::launch().unwrap();
    browser.set_strict_capture_origin(true);
    let output = std::env::temp_dir()
        .join(crate::operations::id("phase1-cookie"))
        .with_extension("png");
    assert!(
        browser
            .capture(&target_a.url(), &output, None, None)
            .unwrap()
            .1
            .is_none()
    );
    assert!(
        browser
            .capture(&target_b.url(), &output, None, None)
            .unwrap()
            .1
            .is_none()
    );
    let leak = target_b.seen().iter().any(|r| {
        r.to_ascii_lowercase()
            .contains("cookie: audit_capture_cookie=canary")
    });
    println!(
        "shared_browser=true distinct_origin_ports=true workspace_a_cookie_received_by_b={leak}"
    );
    assert!(!leak, "A cookie reached a different capture origin");
    let _ = fs::remove_file(output);
}

#[test]
fn screenshot_egress_is_blocked_across_protocols_and_child_targets() {
    for (strict, ip) in [(false, "127.0.0.2"), (true, "127.0.0.1")] {
        let outside = Lab::new(ip, "outside".into(), "");
        let udp = std::net::UdpSocket::bind((ip, 0)).unwrap();
        udp.set_nonblocking(true).unwrap();
        let remote = outside.address;
        let stun = udp.local_addr().unwrap();
        let body = format!(
            r#"<title>START</title><img src='/allowed.png'><img src='http://{remote}/outside-image'>
<script>
document.title='CAPTURE_SCRIPT_EXECUTED';
try {{new WebSocket('ws://{remote}/socket');}} catch(e){{}}
try {{new WebSocket('wss://{remote}/tls-socket');}} catch(e){{}}
try {{window.open('http://{remote}/popup');}} catch(e){{}}
try {{const w=new Worker(URL.createObjectURL(new Blob(["fetch('http://{remote}/worker'); new WebSocket('ws://{remote}/worker-socket')"],{{type:'application/javascript'}})));}} catch(e){{}}
try {{const pc=new RTCPeerConnection({{iceServers:[{{urls:'stun:{stun}'}}]}});pc.createDataChannel('canary');pc.createOffer().then(o=>pc.setLocalDescription(o));}} catch(e){{}}
</script><iframe src='http://{remote}/frame'></iframe>"#
        );
        let target = Lab::new(
            "127.0.0.1",
            body,
            "Set-Cookie: capture_live_control=CANARY; Path=/; HttpOnly\r\n",
        );
        let output = std::env::temp_dir()
            .join(crate::operations::id("capture-egress"))
            .with_extension("png");
        let mut browser = Browser::launch().unwrap();
        browser.set_strict_capture_origin(strict);
        let (title, error) = browser
            .capture(
                &target.url(),
                &output,
                Some("CANARY_USER"),
                Some("CANARY_PASS"),
            )
            .unwrap();
        assert!(error.is_none(), "{error:?}");
        assert_eq!(
            title, "CAPTURE_SCRIPT_EXECUTED",
            "JS execution positive control"
        );
        assert!(fs::read(&output).unwrap().starts_with(PNG_SIGNATURE));
        let requests = target.seen();
        let image = requests
            .iter()
            .find(|r| r.starts_with("GET /allowed.png "))
            .expect("same-origin HTTP must still work");
        assert!(
            image.contains("capture_live_control=CANARY"),
            "within-capture cookie positive control"
        );
        let basic = crate::digest::base64_encode(b"CANARY_USER:CANARY_PASS");
        assert!(
            requests.iter().any(|r| r.contains(&basic)),
            "explicit Basic auth positive control"
        );
        assert!(
            outside.seen().is_empty(),
            "foreign TCP request escaped the capture boundary"
        );
        assert!(
            udp.recv_from(&mut [0u8; 2048]).is_err(),
            "foreign STUN packet escaped the capture boundary"
        );
        let _ = fs::remove_file(output);
    }
}

#[test]
fn screenshot_broker_preserves_large_responses_and_disposes_failed_contexts() {
    let target = Lab::new(
        "127.0.0.1",
        format!("<title>LargeCapture</title><p>{}</p>", "x".repeat(200_000)),
        "",
    );
    let mut browser = Browser::launch().unwrap();
    let directory = std::env::temp_dir().join(crate::operations::id("capture-failure"));
    fs::create_dir(&directory).unwrap();
    assert!(
        browser
            .capture(&target.url(), &directory, None, None)
            .is_err(),
        "opening a directory as PNG must fail"
    );
    let contexts = browser
        .call(None, "Target.getBrowserContexts", json!({}))
        .unwrap();
    assert_eq!(
        contexts["browserContextIds"].as_array().unwrap().len(),
        0,
        "failed capture leaked its context"
    );
    let output = directory.join("large.png");
    let (title, error) = browser.capture(&target.url(), &output, None, None).unwrap();
    assert_eq!(title, "LargeCapture");
    assert!(error.is_none(), "{error:?}");
    assert!(fs::read(&output).unwrap().starts_with(PNG_SIGNATURE));
    let _ = fs::remove_dir_all(directory);
}
