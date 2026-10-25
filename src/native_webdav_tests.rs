// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};
fn scope() -> Scope<'static> {
    Scope {
        host: "selected.invalid",
        scheme: "http",
        port: 80,
        path: "/repo?token=PRIVATE",
    }
}
fn resource(href: &str, kind: &str) -> String {
    format!(
        "<D:response><D:href>{href}</D:href><D:propstat><D:prop><D:resourcetype>{kind}</D:resourcetype><D:owner>PRIVATE</D:owner></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>"
    )
}
fn document(responses: &str) -> String {
    format!("<D:multistatus xmlns:D=\"DAV:\">{responses}</D:multistatus>")
}
fn body() -> String {
    document(
        &[
            resource("/repo", "<D:collection/>"),
            resource("/repo/public?token=PRIVATE", ""),
            resource("http://192.0.2.99/PRIVATE", ""),
            resource("/repo/deeper/nestedPRIVATE", ""),
        ]
        .concat(),
    )
}
#[test]
fn selected_resource_and_immediate_children_keep_typed_metadata_and_discard_queries_and_foreign_resources()
 {
    assert_eq!(
        classes(["1, 2", "3, <urn:vendor:PRIVATE>"]),
        ["1", "2", "3"]
    );
    for value in ["11,12,13", "2,3", "<1>", "class1", "1-spoof"] {
        assert!(classes([value]).is_empty());
    }
    let row = assess(
        207,
        Some("application/xml; charset=UTF-8"),
        body().as_bytes(),
        scope(),
    );
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Selected-scope advertised URI count"], ["2"]);
    assert_eq!(row.details["Discarded out-of-scope response count"], ["2"]);
    assert!(
        row.details["Selected resource and immediate-child advertisements"][0]
            .contains("Collection advertisement")
    );
    assert!(
        row.details["Selected resource and immediate-child advertisements"][1]
            .starts_with("/repo/public:")
    );
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
    let absolute = body().replacen("<D:href>/repo", "<D:href>http://selected.invalid/repo", 1);
    assert!(decode(absolute.as_bytes(), &scope()).is_ok());
    for end in 0..absolute.len() {
        assert!(decode(&absolute.as_bytes()[..end], &scope()).is_err());
    }
}
#[test]
fn scope_and_property_framing_reject_ambiguous_shapes_without_following_any_returned_path() {
    for href in [
        "/repo/../other",
        "/repo/%2e%2e",
        "/repo/a%2fb",
        "/repo/%5c",
        "/repo/%25",
        "/repo/%00",
        "//other.invalid/repo",
        "relative",
        "/repo/%broken",
    ] {
        assert!(local_path(href, &scope()).is_err(), "{href}");
    }
    for href in [
        "/repo2/child",
        "/repo/child/grandchild",
        "http://other.invalid/repo",
        "https://selected.invalid/repo",
        "http://selected.invalid:81/repo",
    ] {
        assert!(local_path(href, &scope()).unwrap().is_none());
    }
    assert_eq!(
        local_path("/repo/%70ublic/", &scope()).unwrap().as_deref(),
        Some("/repo/%70ublic/")
    );
    for value in [
        document(&resource("/different", "")),
        document(&resource("/repo", "<D:collection/><D:collection/>")),
        document(&resource("/repo", "PRIVATE")),
        body().replace("HTTP/1.1 200 OK", "HTTP/1.1 2000 PRIVATE"),
        body().replace("xmlns:D=\"DAV:\"", "xmlns:D=\"urn:wrong\""),
        body().replace("</D:prop>", "<D:resourcetype/></D:prop>"),
        format!(
            "<!DOCTYPE x [<!ENTITY p SYSTEM 'file:///PRIVATE'>]>{}",
            body()
        ),
    ] {
        assert!(decode(value.as_bytes(), &scope()).is_err());
    }
    for (status, mime) in [
        (200, Some("application/xml")),
        (401, Some("application/xml")),
        (302, Some("application/xml")),
        (207, Some("text/html")),
        (207, None),
    ] {
        assert_eq!(
            assess(status, mime, body().as_bytes(), scope()).status,
            "not_assessed"
        );
    }
}
#[test]
fn later_unsupported_or_excessive_response_keeps_completed_selected_scope_with_explicit_coverage() {
    for responses in [
        [resource("/repo", ""), resource("/repo/", "")].concat(),
        [
            resource("/repo", "<D:collection/>"),
            resource("/repo/child", "<D:unknown/>"),
        ]
        .concat(),
        [
            resource("/repo", "<D:collection/>"),
            (0..64)
                .map(|index| resource(&format!("/repo/child{index}"), ""))
                .collect::<String>(),
        ]
        .concat(),
    ] {
        let row = assess(
            207,
            Some("text/xml"),
            document(&responses).as_bytes(),
            scope(),
        );
        assert_eq!(row.status, "observed");
        assert!(row.details["Coverage"][0].starts_with("Incomplete"));
        assert!(row.details.contains_key("Remaining response assessment"));
        assert!(row.details["Selected resource and immediate-child advertisements"].len() <= 16);
        assert!(crate::protocol_checks::validate(&[row]));
    }
    let denied = document(
        "<D:response><D:href>/repo</D:href><D:status>HTTP/1.1 403 Forbidden</D:status></D:response>",
    );
    let row = assess(207, Some("text/xml"), denied.as_bytes(), scope());
    assert_eq!(row.status, "observed");
    assert!(row.details["Selected resource and immediate-child advertisements"][0].contains("403"));
    let unavailable =
        document(&resource("/repo", "")).replace("HTTP/1.1 200 OK", "HTTP/1.1 404 Not Found");
    let row = assess(207, Some("text/xml"), unavailable.as_bytes(), scope());
    assert!(
        row.details["Selected resource and immediate-child advertisements"][0]
            .contains("not assessed")
    );
}
#[test]
fn options_advertisement_gates_one_selected_depth_one_query_without_content_or_write_requests() {
    for mode in 0..4 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let methods = if mode == 0 || mode == 3 {
                vec!["HEAD", "OPTIONS", "PROPFIND"]
            } else {
                vec!["HEAD", "OPTIONS"]
            };
            for method in methods {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = BufReader::new(socket);
                let mut line = String::new();
                input.read_line(&mut line).unwrap();
                assert_eq!(line, format!("{method} /repo?token=PRIVATE HTTP/1.1\r\n"));
                let mut length = 0;
                let mut depth = None;
                loop {
                    line.clear();
                    assert!(input.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    assert!(!line.to_ascii_lowercase().starts_with("authorization:"));
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        length = value.trim().parse::<usize>().unwrap();
                        assert!(length < 4096);
                    }
                    if let Some(value) = line.strip_prefix("Depth: ") {
                        depth = Some(value.trim().to_owned());
                    }
                }
                let mut request = vec![0; length];
                input.read_exact(&mut request).unwrap();
                let body = if method == "PROPFIND" {
                    assert_eq!(request, BODY.as_bytes());
                    assert_eq!(depth.as_deref(), Some("1"));
                    body()
                } else {
                    assert!(request.is_empty());
                    String::new()
                };
                let code = if method == "OPTIONS" && mode == 2 {
                    403
                } else if method == "PROPFIND" {
                    if mode == 3 { 302 } else { 207 }
                } else {
                    200
                };
                let dav = if mode == 1 { "11,12" } else { "1, 2" };
                let mut socket = input.into_inner();
                socket.write_all(format!("HTTP/1.1 {code} Fixture\r\nDAV: {dav}\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\nLocation: http://192.0.2.44/PRIVATE\r\n\r\n{body}", body.len()).as_bytes()).unwrap();
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_http::run(
            address,
            "http://selected.invalid/repo?token=PRIVATE",
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        worker.join().unwrap();
        assert!(crate::protocol_checks::validate(&rows));
        let result = rows.iter().find(|row| row.id == "native-http-webdav-info");
        if mode == 0 || mode == 3 {
            let result = result.unwrap();
            assert_eq!(
                result.status,
                if mode == 0 {
                    "observed"
                } else {
                    "not_assessed"
                }
            );
            assert_eq!(
                result.details["Compliance class advertisements"],
                ["1", "2"]
            );
            assert_eq!(
                result.details["Request"],
                ["PROPFIND /repo (query omitted)"]
            );
            assert!(!serde_json::to_string(result).unwrap().contains("PRIVATE"));
        } else {
            assert!(result.is_none());
        }
        assert!(!rows.iter().any(|row| row.id == "native-http-svn-info"));
    }
}
