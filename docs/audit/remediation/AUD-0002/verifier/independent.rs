// Audit-only wrapper: includes unchanged product source, adds local canary tests.
include!("/depo/cuma/projelerim/cumo/src/main.rs");

#[cfg(test)]
mod verifier_canaries {
    use super::*;
    use std::fs;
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
                        thread::sleep(Duration::from_millis(2)); continue;
                    };
                    socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    let mut bytes = Vec::new();
                    while bytes.len() < 32768 && !bytes.ends_with(b"\r\n\r\n") {
                        let mut byte = [0];
                        if socket.read(&mut byte).unwrap_or(0) == 0 {break;}
                        bytes.extend(byte);
                    }
                    seen.lock().unwrap().push(String::from_utf8_lossy(&bytes).into_owned());
                    let response = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len());
                    let _ = socket.write_all(response.as_bytes());
                }
            });
            Self {address, requests, stop, thread: Some(thread)}
        }
        fn url(&self) -> String {format!("http://{}/", self.address)}
        fn seen(&self) -> Vec<String> {self.requests.lock().unwrap().clone()}
    }
    impl Drop for Lab {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            self.thread.take().unwrap().join().unwrap();
        }
    }
    #[test]
    fn screenshot_cross_host_websocket_bypasses_strict_origin_filter() {
        let outside = Lab::new("127.0.0.2", "outside".into(), "");
        let body = format!("<html><title>scope-canary</title><img src='http://{0}/blocked-http'><script>new WebSocket('ws://{0}/ws-canary')</script></html>", outside.address);
        let target = Lab::new("127.0.0.1", body, "");
        let mut browser = chromium::Browser::launch().unwrap();
        browser.set_strict_capture_origin(true);
        let output = std::env::temp_dir().join(operations::id("phase1-scope")).with_extension("png");
        let result = browser.capture(&target.url(), &output, None, None).unwrap();
        assert_eq!(result.0, "scope-canary"); assert!(result.1.is_none(), "{result:?}");
        let seen = outside.seen();
        let ws = seen.iter().filter(|r| r.contains("GET /ws-canary ")).count();
        let image = seen.iter().filter(|r| r.contains("GET /blocked-http ")).count();
        println!("strict_origin=true outside_host_websocket_requests={ws} outside_host_image_requests={image} screenshot_ok=true");
        assert!(ws > 0, "Expected current vulnerable behavior");
        assert_eq!(image, 0, "HTTP positive control must remain blocked");
        let _ = fs::remove_file(output);
    }
    #[test]
    fn screenshot_shared_browser_retains_cookie_between_distinct_origins() {
        let target_a = Lab::new("127.0.0.1", "<title>A</title>".into(), "Set-Cookie: phase1_workspace_a=CANARY; Path=/; HttpOnly\r\n");
        let target_b = Lab::new("127.0.0.1", "<title>B</title>".into(), "");
        assert_ne!(target_a.address.port(), target_b.address.port());
        let mut browser = chromium::Browser::launch().unwrap();
        browser.set_strict_capture_origin(true);
        let output = std::env::temp_dir().join(operations::id("phase1-cookie")).with_extension("png");
        assert!(browser.capture(&target_a.url(), &output, None, None).unwrap().1.is_none());
        assert!(browser.capture(&target_b.url(), &output, None, None).unwrap().1.is_none());
        let leak = target_b.seen().iter().any(|r|r.to_ascii_lowercase().contains("cookie: phase1_workspace_a=canary"));
        println!("shared_browser=true distinct_origin_ports=true workspace_a_cookie_received_by_b={leak}");
        assert!(!leak, "A cookie reached a different capture origin");
        let _ = fs::remove_file(output);
    }
    #[test]
    fn proxy_userinfo_is_persisted_in_plaintext_but_export_is_redacted() {
        let root = std::env::temp_dir().join(operations::id("phase1-proxy"));
        let mut db = store::Store::open(&root).unwrap();
        db.workspace.settings.http_proxy = "http://audit:PHASE1_CANARY@127.0.0.1:9".into();
        db.save().unwrap();
        let bytes = fs::read_to_string(&db.path).unwrap();
        let persisted = bytes.contains("PHASE1_CANARY");
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&db.path).unwrap().permissions().mode() & 0o777;
        println!("proxy_userinfo_plaintext={persisted} snapshot_mode={mode:o}");
        assert!(persisted);
        assert_eq!(mode, 0o600);
        drop(db); fs::remove_dir_all(root).unwrap();
    }
    fn shot(browser: &mut chromium::Browser, url: &str) -> String {
        let output = std::env::temp_dir().join(operations::id("verify-capture")).with_extension("png");
        let (title,error) = browser.capture(url, &output, None, None).unwrap();
        assert!(error.is_none(), "capture did not execute: {error:?}");
        assert!(fs::read(&output).unwrap().starts_with(b"\x89PNG\r\n\x1a\n"));
        fs::remove_file(output).unwrap(); title
    }
    #[test]
    fn verifier_same_origin_repeat_and_within_capture_cookie_control() {
        let target = Lab::new("127.0.0.1", "<title>cookie-control</title><img src='/pixel'>".into(), "Set-Cookie: verifier_cookie=CANARY; Path=/; HttpOnly\r\n");
        let mut browser=chromium::Browser::launch().unwrap(); browser.set_strict_capture_origin(true);
        for round in 0..3 {
            assert_eq!(shot(&mut browser,&target.url()), "cookie-control");
            let requests=target.seen();
            let roots: Vec<_>=requests.iter().filter(|r|r.starts_with("GET / HTTP")).collect();
            assert_eq!(roots.len(), round+1);
            assert!(!roots.last().unwrap().to_ascii_lowercase().contains("cookie: verifier_cookie=canary"), "cookie leaked across captures at same origin");
            let pixels: Vec<_>=requests.iter().filter(|r|r.starts_with("GET /pixel HTTP")).collect();
            assert_eq!(pixels.len(),round+1);
            assert!(pixels.last().unwrap().to_ascii_lowercase().contains("cookie: verifier_cookie=canary"), "within-capture positive control did not run");
        }
        println!("same_origin_repeat=3 cross_capture_cookie=false within_capture_cookie=true PNG=true");
    }
    #[test]
    fn verifier_local_and_session_storage_do_not_survive_capture() {
        let body=r#"<title>not-executed</title><script>document.title=(localStorage.getItem('verifier')||sessionStorage.getItem('verifier'))?'LEAKED':'EMPTY';localStorage.setItem('verifier','CANARY');sessionStorage.setItem('verifier','CANARY');if(localStorage.getItem('verifier')!=='CANARY'||sessionStorage.getItem('verifier')!=='CANARY')document.title='WRITE-FAILED';</script>"#;
        let target=Lab::new("127.0.0.1",body.into(),"");
        let mut browser=chromium::Browser::launch().unwrap();browser.set_strict_capture_origin(true);
        for _ in 0..3 { assert_eq!(shot(&mut browser,&target.url()),"EMPTY"); }
        println!("same_origin_storage_repeat=3 localStorage_cross_capture=false sessionStorage_cross_capture=false script_write_control=true");
    }
    #[test]
    fn verifier_failed_capture_does_not_retain_cookie() {
        let target=Lab::new("127.0.0.1","<title>after-failure</title><img src='/pixel'>".into(),"Set-Cookie: verifier_failure=CANARY; Path=/\r\n");
        let mut browser=chromium::Browser::launch().unwrap(); browser.set_strict_capture_origin(true);
        let missing=std::env::temp_dir().join(operations::id("nonexistent-verifier-dir")).join("capture.png");
        assert!(browser.capture(&target.url(),&missing,None,None).is_err());
        assert_eq!(shot(&mut browser,&target.url()),"after-failure");
        let requests=target.seen();let roots:Vec<_>=requests.iter().filter(|r|r.starts_with("GET / HTTP")).collect();
        assert_eq!(roots.len(),2);
        assert!(!roots[1].to_ascii_lowercase().contains("cookie: verifier_failure=canary"));
        println!("failed_output_write=true next_capture_ok=true cookie_after_failure=false");
    }

}
