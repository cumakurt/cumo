// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};
fn icon() -> Vec<u8> {
    let mut bytes = vec![
        0, 0, 1, 0, 1, 0, 1, 1, 0, 0, 1, 0, 32, 0, 1, 0, 0, 0, 22, 0, 0, 0,
    ];
    bytes.push(0);
    bytes
}
#[test]
fn persistence_cookies_decode_network_addresses_without_retaining_cookie_or_pool_secrets() {
    let row = cookies(&[
        "SESSION=PRIVATE_SESSION; Secure".into(),
        "BIGipServerPRIVATE_POOL=1677787402.36895.0000; HttpOnly".into(),
        "BIGipServerOTHER=1677787402.36895.0000".into(),
        "BIGipServerPROTECTED=viPRIVATE_ENCODING".into(),
    ])
    .unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Decoded advertisements"],
        ["Advertised backend: 10.1.1.100; port=8080"]
    );
    assert_eq!(row.details["Unsupported cookie encodings"], ["1"]);
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    for value in [
        "4294967296.80.0000",
        "1.65536.0000",
        "1.1.evil",
        "1.0.0000",
        "+1.1.0000",
        "1.1.0000.extra",
        "1..0000",
    ] {
        let row = cookies(&[format!("BIGipServerTEST={value}")]).unwrap();
        assert_eq!(row.status, "not_assessed");
        assert!(row.details["Decoded advertisements"].is_empty());
    }
    assert!(cookies(&["notBIGipServerTEST=1.1.0000".into()]).is_none());
}
#[test]
fn favicon_identifiers_require_complete_selected_image_metadata_and_bounded_directories() {
    let bytes = icon();
    let row = assess("/favicon.ico", 200, &bytes, Some("image/x-icon")).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["SHA-256 content identifier"][0].len(), 64);
    assert_eq!(row.details["MD5 content identifier"][0].len(), 32);
    assert!(crate::protocol_checks::validate(&[row]));
    for size in 0..bytes.len() {
        assert_eq!(
            assess("/favicon.ico", 200, &bytes[..size], Some("image/x-icon"))
                .unwrap()
                .status,
            "not_assessed"
        );
    }
    assert_eq!(
        assess("/favicon.ico", 200, &bytes, Some("text/html"))
            .unwrap()
            .status,
        "not_assessed"
    );
    let mut invalid = bytes.clone();
    invalid[18] = 255;
    assert_eq!(
        assess("/favicon.ico", 200, &invalid, Some("image/x-icon"))
            .unwrap()
            .status,
        "not_assessed"
    );
    assert_eq!(
        assess("/favicon.ico", 302, &bytes, Some("image/x-icon"))
            .unwrap()
            .status,
        "not_assessed"
    );
    assert!(assess("/unselected", 200, &bytes, Some("image/x-icon")).is_none());
}
#[test]
fn auto_status_keeps_typed_metrics_and_discards_unknown_runtime_details() {
    let body=b"ServerVersion: Apache/Synthetic\nServerMPM: event\nTotal Accesses: 25\nTotal kBytes: 4\nUptime: 100\nBusyWorkers: 2\nIdleWorkers: 8\nScoreboard: _W._\nClient: PRIVATE_CLIENT\nRequest: PRIVATE_REQUEST\n";
    let row = assess("/server-status?auto", 200, body, Some("text/plain")).unwrap();
    assert_eq!(row.status, "observed");
    assert!(row.details["Selected status advertisements"].contains(&"Uptime = 100".into()));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
    for body in [
        b"Total Accesses: 1\nUptime: -1\n".as_slice(),
        b"Total Accesses: 1\nUptime: 2\nUptime: 3\n",
        b"<html>not server status</html>",
        b"Total Accesses: 1\nUptime: 2\nScoreboard: <script>\n",
        b"ServerVersion: Apache\n",
    ] {
        assert_eq!(
            assess("/server-status?auto", 200, body, Some("text/plain"))
                .unwrap()
                .status,
            "not_assessed"
        );
    }
    for status in [401, 403, 404, 500] {
        let row = assess("/server-status?auto", status, body, Some("text/plain")).unwrap();
        assert_eq!(row.status, "not_assessed");
        assert!(!row.details.contains_key("Selected status advertisements"));
    }
}
#[test]
fn hostless_redirects_keep_only_distinct_private_literals_and_do_not_follow_locations() {
    let peer = "192.0.2.8".parse().unwrap();
    for (url, expected) in [
        (
            "http://10.1.2.3:8080/private?PRIVATE_TOKEN",
            Some("10.1.2.3"),
        ),
        ("https://[fd00::8]/", Some("fd00::8")),
        ("http://[::ffff:10.1.2.3]/", Some("10.1.2.3")),
        ("http://192.0.2.8/", None),
        ("http://203.0.113.6/", None),
        ("https://outside.invalid/PRIVATE_TOKEN", None),
        ("//10.1.2.3/", None),
        ("/relative", None),
        ("http://user:PRIVATE_PASSWORD@10.1.2.3/", None),
    ] {
        let row = hostless(302, &[("location".into(), url.into())], peer);
        assert_eq!(
            row.details
                .get("Private address advertisement")
                .and_then(|values| values.first())
                .map(String::as_str),
            expected
        );
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
    let row = hostless(
        302,
        &[
            ("location".into(), "http://10.1.2.3/".into()),
            ("Location".into(), "http://10.1.2.4/".into()),
        ],
        peer,
    );
    assert_eq!(row.status, "not_assessed");
}
#[test]
fn trace_requires_exact_fresh_reflection_instead_of_allow_or_status_advertisements() {
    let marker = "0123456789abcdef0123456789abcdef";
    let body = format!(
        "TRACE /selected HTTP/1.1\r\nHost: fixture.invalid\r\nX-Cumo-Trace: {marker}\r\n\r\n"
    );
    let row = trace(
        200,
        body.as_bytes(),
        Some("message/http"),
        "/selected",
        marker,
    );
    assert_eq!(row.status, "risk_indicator");
    assert!(!serde_json::to_string(&row).unwrap().contains(marker));
    for (status, mime, text) in [
        (405, Some("message/http"), body.clone()),
        (200, Some("text/html"), body.clone()),
        (
            200,
            Some("message/http"),
            body.replace("/selected", "/other"),
        ),
        (200, Some("message/http"), body.replace(marker, "stale")),
        (
            200,
            Some("message/http"),
            body.replace("\r\n\r\n", &format!("\r\nX-Cumo-Trace: {marker}\r\n\r\n")),
        ),
        (200, Some("message/http"), body.replace("\r\n\r\n", "\r\n")),
    ] {
        assert_eq!(
            trace(status, text.as_bytes(), mime, "/selected", marker).status,
            "observed"
        );
    }
}
#[test]
fn http_batch_exercises_real_wire_requests_and_persists_only_inert_selected_evidence() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut markers = Vec::new();
        let plan = [
            ("HEAD", "/"),
            ("OPTIONS", "/"),
            ("GET", "/.git/HEAD"),
            ("GET", "/crossdomain.xml"),
            ("GET", "/robots.txt"),
            ("GET", "/favicon.ico"),
            ("GET", "/server-status?auto"),
            ("GET", "/HNAP1"),
            ("GET", "/cgi-bin/authLogin.cgi"),
            ("GET", "/xmldata?item=all"),
            ("POST", "/sdk"),
            ("TRACE", "/"),
            ("GET", "/"),
            ("GET", "/images"),
            ("POST", "/RPC2"),
            ("GET", "/index"),
            ("GET", "/home"),
            ("GET", "/robots"),
            ("GET", "/blog"),
        ];
        for (index, (method, path)) in plan.into_iter().enumerate() {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                socket.read_line(&mut line).unwrap();
                assert!(!line.is_empty());
                lines.push(line.clone());
                if line == "\r\n" {
                    break;
                }
                assert!(lines.len() < 32);
            }
            if method == "POST" {
                let size = lines
                    .iter()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap()
                    .trim()
                    .parse::<usize>()
                    .unwrap();
                let mut body = vec![0; size];
                socket.read_exact(&mut body).unwrap();
                let root = crate::native_xml::parse(&body).unwrap();
                if path == "/sdk" {
                    let soap = root.child(&root.uri, "Body").unwrap();
                    assert_eq!(soap.children.len(), 1);
                    assert_eq!(soap.children[0].name, "RetrieveServiceContent");
                } else {
                    assert_eq!(root.name, "methodCall");
                    assert_eq!(
                        root.child("", "methodName").unwrap().scalar(),
                        Some("system.listMethods")
                    );
                }
            }
            let version = if (12..14).contains(&index) {
                "1.0"
            } else {
                "1.1"
            };
            assert_eq!(lines[0], format!("{method} {path} HTTP/{version}\r\n"));
            if (12..14).contains(&index) {
                assert!(
                    !lines
                        .iter()
                        .any(|line| line.to_ascii_lowercase().starts_with("host:"))
                );
            }
            assert!(!lines.iter().any(
                |line| line.to_ascii_lowercase().starts_with("authorization:")
                    || line.to_ascii_lowercase().starts_with("cookie:")
            ));
            let (status, mime, body, extra) = match index {
                0 => (
                    200,
                    "text/plain",
                    Vec::new(),
                    "Set-Cookie: BIGipServerPRIVATE_POOL=1677787402.36895.0000; HttpOnly\r\n",
                ),
                1 => (
                    200,
                    "text/plain",
                    Vec::new(),
                    "Allow: HEAD, GET, OPTIONS, TRACE\r\n",
                ),
                5 => (200, "image/x-icon", icon(), ""),
                6 => (
                    200,
                    "text/plain",
                    b"Total Accesses: 9\nUptime: 20\nClient: PRIVATE_CLIENT\n".to_vec(),
                    "",
                ),
                11 => {
                    let marker = lines
                        .iter()
                        .find_map(|line| line.strip_prefix("X-Cumo-Trace: "))
                        .unwrap()
                        .trim()
                        .to_owned();
                    assert_eq!(marker.len(), 32);
                    markers.push(marker);
                    (200, "message/http", lines.concat().into_bytes(), "")
                }
                12 => (
                    302,
                    "text/plain",
                    Vec::new(),
                    "Location: http://outside.invalid/PRIVATE_TOKEN\r\n",
                ),
                13 => (
                    302,
                    "text/plain",
                    Vec::new(),
                    "Location: http://10.2.3.4/private?PRIVATE_TOKEN\r\n",
                ),
                _ => (404, "text/plain", Vec::new(), ""),
            };
            socket.get_mut().write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n",body.len()).as_bytes()).unwrap();
            socket.get_mut().write_all(&body).unwrap();
            socket
                .get_mut()
                .shutdown(std::net::Shutdown::Write)
                .unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        }
        markers
    });
    let rows = crate::native_http::run(
        address,
        "fixture.invalid",
        "http",
        "",
        Duration::from_millis(400),
        true,
        || true,
    );
    let markers = server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    for id in [
        "native-http-bigip-cookie",
        "native-http-favicon",
        "native-http-apache-status",
        "native-http-internal-address",
    ] {
        assert_eq!(
            rows.iter().find(|row| row.id == id).unwrap().status,
            "observed",
            "{id}"
        );
    }
    assert_eq!(
        rows.iter()
            .find(|row| row.id == "native-http-trace")
            .unwrap()
            .status,
        "risk_indicator"
    );
    assert_eq!(
        rows.iter()
            .find(|row| row.id == "native-http-internal-address")
            .unwrap()
            .details["Private address advertisement"],
        ["10.2.3.4"]
    );
    let serialized = serde_json::to_string(&rows).unwrap();
    assert!(!serialized.contains("PRIVATE"));
    assert!(markers.iter().all(|marker| !serialized.contains(marker)));
}
