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
struct Server {
    address: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<String>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    fn new(
        respond: impl Fn(&str, &str, &str) -> (u16, &'static str, &'static str, Vec<u8>)
        + Send
        + 'static,
    ) -> Self {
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
                for line in request.lines() {
                    let lower = line.to_ascii_lowercase();
                    if lower.starts_with("cookie:") {
                        assert_eq!(line, "Cookie: C107373883=/cumo_misfortune_probe");
                    }
                }
                let first = request.lines().next().unwrap();
                let parts: Vec<_> = first.split_ascii_whitespace().collect();
                let method = parts[0];
                let path = parts[1];
                let (status, mime, server, mut body) = respond(method, path, &request);
                // A 302 carries a Location header; a body may prefix `LOC <url>\n` to pin the
                // target, otherwise the fixture defaults to an off-host landing page.
                let location = if status == 302 {
                    if let Some(rest) = body.strip_prefix(b"LOC ") {
                        let newline = rest.iter().position(|&b| b == b'\n').unwrap();
                        let url = String::from_utf8(rest[..newline].to_vec()).unwrap();
                        body = rest[newline + 1..].to_vec();
                        format!("Location: {url}\r\n")
                    } else {
                        "Location: http://cumo-malware.example/landing\r\n".to_string()
                    }
                } else {
                    String::new()
                };
                seen.lock().unwrap().push(request.clone());
                let _ = write!(
                    socket,
                    "HTTP/1.1 {status} Fixture\r\nServer: {server}\r\n{location}Content-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len() + usize::from(mime.ends_with("fixture-truncated")) * 100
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
const CONFIG: &[u8] = b"<wddxPacket version='1.0'><header/><data><struct><var name='requesttimeout'><number>30</number></var><var name='applicationtimeout'><string>PRIVATE_VALUE</string></var></struct></data></wddxPacket>";
fn range_header(request: &str) -> Option<&str> {
    request.lines().find_map(|line| {
        line.strip_prefix("Range:")
            .or_else(|| line.strip_prefix("range:"))
            .map(str::trim)
    })
}
fn cookie_header(request: &str) -> Option<&str> {
    request.lines().find_map(|line| {
        line.strip_prefix("Cookie:")
            .or_else(|| line.strip_prefix("cookie:"))
            .map(str::trim)
    })
}
fn positive(method: &str, path: &str, request: &str) -> (u16, &'static str, &'static str, Vec<u8>) {
    if path == "/cumo-missing-range-probe"
        || path == MALWARE_MISSING
        || path == PROXY_MISSING
        || path == IIS_WEBDAV_MISSING
        || path == iis_webdav_encoded(IIS_WEBDAV_MISSING).as_deref().unwrap()
    {
        return (404, "text/html", "fixture", b"missing".to_vec());
    }
    if method == "PROPFIND" && path == "/webdav" {
        return (401, "text/html", "Microsoft-IIS/6.0", b"auth".to_vec());
    }
    if method == "PROPFIND" && path == iis_webdav_encoded("/webdav").as_deref().unwrap() {
        return (
            207,
            "text/xml",
            "Microsoft-IIS/6.0",
            b"<multistatus/>PRIVATE_WEBDAV".to_vec(),
        );
    }
    if method == "PROPFIND" {
        return (404, "text/html", "fixture", b"missing".to_vec());
    }
    if path == MALWARE_PATH {
        return (302, "text/html", "fixture", b"infected".to_vec());
    }
    if PROXY_REWRITES.contains(&path) {
        return (200, "text/html", "fixture", b"loopback rewrite".to_vec());
    }
    if let Some(range) = range_header(request) {
        if method == "HEAD" && path == "/" && range == "bytes=0-100" {
            return (206, "text/html", "Apache", Vec::new());
        }
        if method == "HEAD"
            && path == "/"
            && range.starts_with("bytes=1-0,0-0,1-1")
            && range.matches(',').count() == 11
        {
            return (206, "text/html", "Apache", Vec::new());
        }
        if method == "GET" && path == "/" && range == "bytes=0-18446744073709551615" {
            return (
                416,
                "text/html",
                "Microsoft-IIS/8.5",
                b"Requested Range Not Satisfiable".to_vec(),
            );
        }
    }
    if method == "GET"
        && path == "/"
        && cookie_header(request) == Some("C107373883=/cumo_misfortune_probe")
    {
        return (
            200,
            "text/html",
            "RomPager/4.07",
            MISFORTUNE_PHRASE.as_bytes().to_vec(),
        );
    }
    let body = match path {
        CF_LOGIN => {
            b"<html>ColdFusion<form action=\"enter.cfm\"><input type=\"password\"></form></html>"
                .to_vec()
        }
        CF_DIRECT => return (404, "text/html", "fixture", b"missing".to_vec()),
        CF_MISSING => b"ColdFusion locale missing".to_vec(),
        CF_TRAVERSAL => CONFIG.to_vec(),
        "/" => b"<meta name=\"generator\" content=\"Joomla! - Open Source Content Management\" />"
            .to_vec(),
        FIELDS => b"<form id=\"adminForm\"><input value=\"com_fields\"></form>".to_vec(),
        p if p.contains("option=com_cumo_missing") => {
            return (404, "text/html", "fixture", b"missing".to_vec());
        }
        p if p.contains("updatexml") => {
            let start = p.find("(0x7e,(").unwrap() + "(0x7e,(".len();
            let arithmetic = p[start..].split(')').next().unwrap();
            let (a, b) = arithmetic.split_once("%2B").unwrap();
            let sum = a.parse::<u64>().unwrap() + b.parse::<u64>().unwrap();
            return (
                500,
                "text/html",
                "fixture",
                format!("XPATH syntax error: '~{sum}' PRIVATE_DATABASE_CONTEXT").into_bytes(),
            );
        }
        _ => b"normal ordering".to_vec(),
    };
    (200, "text/html", "fixture", body)
}
#[test]
fn readonly_vulnerability_probes_use_exact_targets_and_discard_contents() {
    let server = Server::new(positive);
    let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
    assert_eq!(rows.len(), 8);
    assert!(rows.iter().all(|row| row.status == "risk_indicator"));
    let report = serde_json::to_string(&rows).unwrap();
    assert!(!report.contains("PRIVATE_"));
    assert!(!report.contains(MISFORTUNE_PHRASE));
    let requests = server.requests.lock().unwrap();
    // CF4 + Joomla7 + Range3 + HTTP.sys2 + malware2 + proxy(missing+first rewrite)2 + misfortune2
    // + IIS WebDAV (missing + encoded-missing + /webdav 401 + encoded 207)
    assert_eq!(requests.len(), 26);
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with(&format!("GET {CF_TRAVERSAL} ")))
    );
    assert!(requests.iter().any(|r| r.contains("Range: bytes=0-100")));
    assert!(requests.iter().any(|r| r.contains("Range: bytes=1-0,0-0")));
    assert!(
        requests
            .iter()
            .any(|r| r.contains("Range: bytes=0-18446744073709551615"))
    );
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with(&format!("GET {MALWARE_PATH} ")))
    );
    assert!(requests.iter().any(|r| r.starts_with("GET /@localhost ")));
    assert!(
        requests
            .iter()
            .any(|r| r.contains("Cookie: C107373883=/cumo_misfortune_probe"))
    );
    assert!(requests.iter().any(|r| r.starts_with("PROPFIND /webdav ")));
    let encoded_webdav = iis_webdav_encoded("/webdav").unwrap();
    assert_eq!(encoded_webdav, "/w%c0%afebdav");
    assert!(
        requests
            .iter()
            .any(|r| r.starts_with(&format!("PROPFIND {encoded_webdav} ")))
    );
    assert!(!requests.iter().any(|r| r.contains("password.properties")
        || r.contains("user()")
        || r.contains("Authorization:")
        || r.contains("scanme.nmap.org")));
    let cookie_requests: Vec<_> = requests
        .iter()
        .filter(|r| r.to_ascii_lowercase().contains("cookie:"))
        .collect();
    assert_eq!(cookie_requests.len(), 1);
    let diagnostics: Vec<_> = requests
        .iter()
        .filter(|r| r.contains("option=com_fields") && r.contains("updatexml"))
        .collect();
    assert_eq!(diagnostics.len(), 2);
    assert_ne!(diagnostics[0], diagnostics[1]);
    for request in diagnostics {
        let body = positive(
            "GET",
            request
                .lines()
                .next()
                .unwrap()
                .split_ascii_whitespace()
                .nth(1)
                .unwrap(),
            request,
        )
        .3;
        let output = String::from_utf8(body).unwrap();
        let marker = output
            .split("'~")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap();
        assert!(!request.contains(marker));
        assert!(!report.contains(marker));
    }
}
#[test]
fn wrong_product_catchall_and_reflected_payloads_do_not_claim_vulnerability() {
    for mode in 0..4 {
        let server = Server::new(move |method, path, request| match mode {
            0 => (200, "text/html", "fixture", b"generic error".to_vec()),
            1 => (200, "text/html", "fixture", CONFIG.to_vec()),
            2 if path.contains("updatexml") => (
                500,
                "text/html",
                "fixture",
                format!("XPATH syntax error: '{path}'").into_bytes(),
            ),
            3 if path.contains("updatexml") => (
                500,
                "text/html",
                "fixture",
                b"XPATH syntax error: '~123456789'".to_vec(),
            ),
            _ => positive(method, path, request),
        });
        let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
        if mode <= 1 {
            assert!(rows[..2].iter().all(|r| r.status != "risk_indicator"));
        }
        assert_ne!(rows[1].status, "risk_indicator");
        assert!(server.requests.lock().unwrap().len() <= MAX_REQUESTS);
    }
}
#[test]
fn exposed_configuration_and_missing_component_diagnostics_fail_controls() {
    for mode in 0..3 {
        let server = Server::new(move |method, path, request| {
            if (mode == 0 && path == CF_DIRECT) || (mode == 1 && path == CF_MISSING) {
                return (200, "text/html", "fixture", CONFIG.to_vec());
            }
            if mode == 2 && path.contains("option=com_cumo_missing") {
                return positive(
                    method,
                    &path.replace("option=com_cumo_missing", "option=com_fields"),
                    request,
                );
            }
            positive(method, path, request)
        });
        let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
        if mode < 2 {
            assert_ne!(rows[0].status, "risk_indicator");
        } else {
            assert_ne!(rows[1].status, "risk_indicator");
        }
    }
}
#[test]
fn incomplete_xml_and_oversized_responses_are_not_positive_evidence() {
    for oversized in [false, true] {
        let server = Server::new(move |method, path, request| {
            if path == CF_TRAVERSAL || path.contains("updatexml") {
                let body = if oversized {
                    vec![b'x'; 70000]
                } else {
                    b"<wddxPacket><data><struct>".to_vec()
                };
                return (200, "text/html", "fixture", body);
            }
            positive(method, path, request)
        });
        let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
        assert!(rows[..2].iter().all(|r| r.status != "risk_indicator"));
    }
}
#[test]
fn cancelled_expired_and_request_budgets_prevent_requests() {
    let server = Server::new(positive);
    let rows = run(server.endpoint(), Duration::from_secs(1), &mut || false);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    let rows = run(server.endpoint(), Duration::ZERO, &mut || true);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    let mut active = || true;
    let mut probes = Probes {
        endpoint: server.endpoint(),
        deadline: Instant::now() + Duration::from_secs(1),
        requests: MAX_REQUESTS,
        bytes: 0,
        active: &mut active,
    };
    assert!(matches!(probes.get("/"), Err(Error::ByteLimit)));
    probes.requests = 0;
    probes.bytes = MAX_BYTES;
    assert!(matches!(probes.get("/"), Err(Error::ByteLimit)));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[test]
fn truncated_http_and_redirects_never_become_proof() {
    for redirect in [false, true] {
        let server = Server::new(move |method, path, request| {
            let (status, mime, server_name, body) = positive(method, path, request);
            if path == CF_TRAVERSAL || path.contains("updatexml") {
                return if redirect {
                    (302, mime, server_name, body)
                } else {
                    (status, "text/html; fixture-truncated", server_name, body)
                };
            }
            (status, mime, server_name, body)
        });
        let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
        assert!(rows[..2].iter().all(|r| r.status != "risk_indicator"));
        assert!(server.requests.lock().unwrap().len() <= MAX_REQUESTS);
    }
}

#[test]
fn denied_direct_path_with_identical_configuration_is_not_traversal_proof() {
    for status in [403, 404, 410] {
        let server = Server::new(move |method, path, request| {
            if path == CF_DIRECT {
                return (status, "text/xml", "fixture", CONFIG.to_vec());
            }
            positive(method, path, request)
        });
        let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
        assert_ne!(rows[0].status, "risk_indicator");
        assert!(
            !server
                .requests
                .lock()
                .unwrap()
                .iter()
                .any(|request| request.starts_with(&format!("GET {CF_TRAVERSAL} ")))
        );
    }
}

#[test]
fn range_controls_reject_catchall_and_patched_httpsys_shapes() {
    for mode in 0..3 {
        let server = Server::new(move |method, path, request| {
            if path == "/cumo-missing-range-probe" {
                return if mode == 0 {
                    (206, "text/html", "Apache", Vec::new())
                } else if mode == 1 {
                    (
                        416,
                        "text/html",
                        "Microsoft-IIS/8.5",
                        b"Requested Range Not Satisfiable".to_vec(),
                    )
                } else {
                    (404, "text/html", "fixture", b"missing".to_vec())
                };
            }
            if mode == 2
                && method == "GET"
                && range_header(request) == Some("bytes=0-18446744073709551615")
            {
                return (
                    400,
                    "text/html",
                    "Microsoft-HTTPAPI/2.0",
                    b"The request has an invalid header name".to_vec(),
                );
            }
            if mode == 2 {
                return positive(method, path, request);
            }
            (200, "text/html", "fixture", b"ok".to_vec())
        });
        let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
        match mode {
            0 => assert_ne!(rows[2].status, "risk_indicator"),
            1 => assert_ne!(rows[3].status, "risk_indicator"),
            _ => {
                assert_eq!(rows[2].status, "risk_indicator");
                assert_ne!(rows[3].status, "risk_indicator");
            }
        }
    }
}

#[test]
fn malware_proxy_and_misfortune_controls_reject_ambiguous_shapes() {
    for mode in 0..4 {
        let server = Server::new(move |method, path, request| match mode {
            0 if path == MALWARE_MISSING => (302, "text/html", "fixture", b"always".to_vec()),
            // A single-page-app catch-all answers the control and every rewrite with one body.
            1 if path == PROXY_MISSING || PROXY_REWRITES.contains(&path) => {
                (200, "text/html", "fixture", b"spa-catchall".to_vec())
            }
            2 if path == "/" && cookie_header(request).is_none() => (
                200,
                "text/html",
                "fixture",
                MISFORTUNE_PHRASE.as_bytes().to_vec(),
            ),
            3 if path == "/" && cookie_header(request).is_some() => {
                (200, "text/html", "fixture", b"RomPager generic".to_vec())
            }
            _ => positive(method, path, request),
        });
        let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
        match mode {
            0 => assert_ne!(rows[4].status, "risk_indicator"),
            1 => assert_ne!(rows[5].status, "risk_indicator"),
            _ => assert_ne!(rows[6].status, "risk_indicator"),
        }
        assert!(server.requests.lock().unwrap().len() <= MAX_REQUESTS);
    }
}

#[test]
fn malware_same_host_redirect_is_not_proof() {
    // A 302 whose Location stays on the target host (e.g. a login page) is normal routing.
    let server = Server::new(|method, path, request| {
        if path == MALWARE_PATH {
            return (
                302,
                "text/html",
                "fixture",
                b"LOC http://pinned.invalid/login\nredirect".to_vec(),
            );
        }
        positive(method, path, request)
    });
    let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
    assert_eq!(rows[4].id, "native-http-malware-host");
    assert_eq!(rows[4].status, "observed");
}

#[test]
fn proxy_catchall_with_matching_body_is_not_proof() {
    // The control and every rewrite return one identical body, so no proxy rewrite is indicated.
    let server = Server::new(|method, path, request| {
        if path == PROXY_MISSING || PROXY_REWRITES.contains(&path) {
            return (200, "text/html", "fixture", b"identical".to_vec());
        }
        positive(method, path, request)
    });
    let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
    assert_eq!(rows[5].id, "native-http-proxy-loopback-bypass");
    assert_eq!(rows[5].status, "observed");
}

#[test]
fn apache_range_requires_apache_server_header() {
    // A 206 on both ranges from a non-Apache server is not CVE-2011-3192.
    let server = Server::new(|method, path, request| {
        if let Some(range) = range_header(request) {
            if method == "HEAD" && path == "/" && range.starts_with("bytes=") {
                return (206, "text/html", "nginx", Vec::new());
            }
        }
        if path == "/cumo-missing-range-probe" {
            return (404, "text/html", "fixture", b"missing".to_vec());
        }
        positive(method, path, request)
    });
    let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
    assert_eq!(rows[2].id, "native-http-apache-range-filter");
    assert_eq!(rows[2].status, "observed");
}

#[test]
fn iis_webdav_controls_reject_catchall_and_unprotected_shapes() {
    let encoded_webdav = iis_webdav_encoded("/webdav").unwrap();
    let encoded_missing = iis_webdav_encoded(IIS_WEBDAV_MISSING).unwrap();
    for mode in 0..4 {
        let encoded_webdav = encoded_webdav.clone();
        let encoded_missing = encoded_missing.clone();
        let server = Server::new(move |method, path, request| match mode {
            0 if path == IIS_WEBDAV_MISSING || path == encoded_missing => {
                (207, "text/xml", "fixture", b"<multistatus/>".to_vec())
            }
            1 if method == "PROPFIND" && path == "/webdav" => {
                (200, "text/html", "fixture", b"open".to_vec())
            }
            2 if method == "PROPFIND" && path == encoded_webdav => {
                (401, "text/html", "fixture", b"still auth".to_vec())
            }
            3 if method == "PROPFIND" && path == "/webdav" => {
                (401, "text/html", "fixture", b"auth".to_vec())
            }
            3 if method == "PROPFIND" && path == encoded_webdav => {
                (404, "text/html", "fixture", b"no bypass".to_vec())
            }
            _ => positive(method, path, request),
        });
        let rows = run(server.endpoint(), Duration::from_secs(2), &mut || true);
        assert_eq!(rows[7].id, "native-http-iis-webdav-vuln");
        match mode {
            0 => assert_eq!(rows[7].status, "not_assessed"),
            1..=3 => {
                assert_eq!(rows[7].status, "observed");
                assert_ne!(rows[7].status, "risk_indicator");
            }
            _ => unreachable!(),
        }
        let report = serde_json::to_string(&rows[7]).unwrap();
        assert!(!report.contains("PRIVATE_WEBDAV"));
        assert!(server.requests.lock().unwrap().len() <= MAX_REQUESTS);
    }
}

#[test]
fn iis_webdav_encoding_inserts_overlong_slash_after_first_character() {
    assert_eq!(
        iis_webdav_encoded("/secret").as_deref(),
        Some("/s%c0%afecret")
    );
    assert_eq!(
        iis_webdav_encoded("/webdav").as_deref(),
        Some("/w%c0%afebdav")
    );
    assert_eq!(IIS_WEBDAV_FOLDERS.len(), 16);
    assert!(iis_webdav_encoded("/").is_none());
    assert!(iis_webdav_encoded("").is_none());
}
