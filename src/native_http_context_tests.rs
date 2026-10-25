// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn explicit_framework_and_release_ads_do_not_infer_installed_products_or_patch_state() {
    let rows = headers(
        200,
        &[
            ("X-Powered-By".into(), "Express".into()),
            ("X-AspNet-Version".into(), "4.0.30319".into()),
        ],
        &BTreeSet::new(),
    );
    assert!(
        rows.iter()
            .any(|r| r.id == "native-http-framework-ads" && r.status == "observed")
    );
    assert!(crate::protocol_checks::validate(&rows));
    let rows = headers(
        200,
        &[("X-Powered-By".into(), "CakePHP/4.5.0".into())],
        &BTreeSet::new(),
    );
    assert_eq!(
        rows.iter()
            .find(|r| r.id == "native-http-cakephp-release")
            .unwrap()
            .details["Release advertisement"],
        ["4.5.0"]
    );
    assert!(
        headers(
            200,
            &[
                ("X-Powered-By".into(), "CakePHP/4.5.0".into()),
                ("X-Powered-By".into(), "CakePHP/5.0.0".into())
            ],
            &BTreeSet::new()
        )
        .is_empty()
    );
    let bad = headers(
        200,
        &[("X-Powered-By".into(), "CakePHP/private".into())],
        &BTreeSet::new(),
    );
    assert_eq!(bad[0].status, "not_assessed");
    let row = generator("<meta name=generator content='CakePHP v5.1.2'>").unwrap();
    assert_eq!(row.details["Release advertisement"], ["5.1.2"]);
    assert!(generator("<!-- <meta name=generator content='CakePHP 5.1.2'> -->").is_none());
    assert!(generator("<meta name=generator content='PHP 8.3.0'>").is_none());
}
#[test]
fn challenge_scope_keeps_origin_proxy_and_failure_separate_without_parameters() {
    let rows = headers(
        407,
        &[
            (
                "WWW-Authenticate".into(),
                "Basic realm=\"PRIVATE_ORIGIN\"".into(),
            ),
            (
                "Proxy-Authenticate".into(),
                "Digest realm=\"PRIVATE_PROXY\", nonce=\"PRIVATE_NONCE\"".into(),
            ),
        ],
        &BTreeSet::new(),
    );
    let row = rows
        .iter()
        .find(|r| r.id == "native-http-auth-scope")
        .unwrap();
    assert_eq!(row.details["Origin challenge schemes"], ["Basic"]);
    assert_eq!(row.details["Proxy challenge schemes"], ["Digest"]);
    assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
    let malformed = headers(
        401,
        &[("WWW-Authenticate".into(), "Basic realm=\"PRIVATE".into())],
        &BTreeSet::new(),
    );
    assert_eq!(malformed[0].status, "not_assessed");
    assert!(headers(401, &[], &BTreeSet::new()).is_empty());
}
#[test]
fn selected_link_map_and_project_ads_reject_foreign_queries_traversal_and_inert_markup() {
    let body = "<table class='project_list'><tr><td><a href='?p=repo.git;a=summary'>private author</a><a href='https://outside.invalid/?p=FOREIGN.git;a=summary'>ignore</a><a href='file?token=PRIVATE'>File</a><a href='/safe#PRIVATE'>Safe</a><a href='../escape'>Parent</a><a href='bad%zz'>Bad</a></td></tr></table><script>const x=\"<a href='/PRIVATE'>ignore</a>\";</script>";
    let rows = html("/scope/index", "selected.invalid", 80, "http", body);
    let projects = rows
        .iter()
        .find(|r| r.id == "native-http-gitweb-projects")
        .unwrap();
    assert_eq!(projects.details["Advertised project names"], ["repo.git"]);
    let map = rows
        .iter()
        .find(|r| r.id == "native-http-selected-link-map")
        .unwrap();
    assert_eq!(
        map.details["Advertised same-origin paths"],
        ["/safe", "/scope/file"]
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("FOREIGN"));
    assert!(crate::protocol_checks::validate(&rows));
    assert!(
        html(
            "/",
            "selected.invalid",
            80,
            "http",
            "<base href='https://outside.invalid/'><a href='file'>File</a>"
        )
        .is_empty()
    );
    assert!(
        html(
            "/",
            "selected.invalid",
            80,
            "http",
            "<template><a href='/private'>Private</a></template>"
        )
        .is_empty()
    );
    assert!(
        html(
            "/",
            "selected.invalid",
            80,
            "http",
            "<a href='one' href='two'>Ambiguous</a>"
        )
        .is_empty()
    );
}
#[test]
fn jsonp_is_inert_complete_selected_callback_metadata_and_rejects_executable_suffixes() {
    let path = "/api?callback=chosen&token=PRIVATE";
    let row = jsonp(path, b"chosen({\"secret\":\"PRIVATE\"});").unwrap();
    assert_eq!(row.details["Payload root type"], ["object"]);
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
    for body in [
        b"other({})".as_slice(),
        b"chosen({});alert(1)",
        b"chosen({\"duplicate\":1,\"duplicate\":2})",
        b"chosen(function(){})",
        b"chosen(1)",
        b"chosen({}",
        b"chosen({});;",
    ] {
        assert!(jsonp(path, body).is_none());
    }
    assert!(jsonp("/api?callback=chosen&callback=chosen", b"chosen({})").is_none());
    assert!(jsonp("/api?callback=object.method", b"object.method({})").is_none());
    for (mime, expected) in [
        ("application/javascript", true),
        ("text/javascript", true),
        ("text/html", false),
    ] {
        let bytes = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: 10\r\n\r\nchosen({{}})"
        );
        assert_eq!(
            crate::native_http::jsonp_check(path, bytes.as_bytes(), true).is_some(),
            expected
        );
    }
}
#[test]
fn metadata_display_limits_do_not_erase_total_advertisement_counts() {
    let links = (0..64)
        .map(|i| format!("<a href='/path{i}'>Path</a>"))
        .collect::<String>();
    let rows = html("/", "selected.invalid", 80, "http", &links);
    let row = &rows[0];
    assert_eq!(row.details["Advertised same-origin paths"].len(), 32);
    assert!(row.details["Scope and limits"][0].starts_with("64 distinct"));
    assert!(crate::protocol_checks::validate(&rows));
    assert!(
        html(
            "/",
            "selected.invalid",
            80,
            "http",
            &"<a href='/path'>Path</a>".repeat(129)
        )
        .is_empty()
    );
}
#[test]
fn vary_gates_fixed_same_resource_head_comparisons_without_body_or_credential() {
    use std::io::{Read, Write};
    use std::time::Duration;
    for advertised in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for index in 0..if advertised { 5 } else { 2 } {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                while !request.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    assert_eq!(socket.read(&mut byte).unwrap(), 1);
                    request.push(byte[0]);
                    assert!(request.len() < 4096);
                }
                let request = String::from_utf8(request).unwrap();
                assert!(request.starts_with(if index == 1 {
                    "OPTIONS /selected?private=1 HTTP/1.1"
                } else {
                    "HEAD /selected?private=1 HTTP/1.1"
                }));
                assert!(!request.contains("Authorization:") && !request.contains("Cookie:"));
                if index != 1 {
                    assert!(request.contains("Origin: https://cumo.invalid\r\n"));
                }
                if index == 2 {
                    assert!(request.contains("Referer: https://cumo-referrer.invalid/"));
                }
                if index == 3 {
                    assert!(request.contains("User-Agent: Cumo-Compatibility/0.1"));
                }
                if index == 4 {
                    assert!(request.contains(crate::native_mobile::AGENT));
                }
                let vary = if advertised && index == 0 {
                    "Vary: Referer, User-Agent\r\n"
                } else {
                    ""
                };
                let status = if index == 2 { 403 } else { 200 };
                socket.write_all(format!("HTTP/1.1 {status} Fixture\r\n{vary}Content-Length: 1234\r\nConnection: close\r\n\r\n").as_bytes()).unwrap();
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_http::run(
            address,
            "http://selected.invalid/selected?private=1",
            "http",
            "",
            Duration::from_millis(200),
            false,
            || true,
        );
        server.join().unwrap();
        for id in [
            "native-http-agent-context",
            "native-http-referrer-context",
            "native-http-mobile-context",
        ] {
            assert_eq!(
                rows.iter()
                    .any(|row| row.id == id && row.status == "observed"),
                advertised
            );
        }
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!serde_json::to_string(&rows).unwrap().contains("private=1"));
    }
}
