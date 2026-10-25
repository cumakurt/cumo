// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};
const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const XML: &str = "<D:multistatus xmlns:D=\"DAV:\" xmlns:S=\"http://subversion.tigris.org/xmlns/dav/\"><D:response><D:href>/repo</D:href><D:propstat><D:prop><S:repository-uuid>00112233-4455-6677-8899-aabbccddeeff</S:repository-uuid><D:version-name>42</D:version-name><D:resourcetype><D:collection/></D:resourcetype><D:getlastmodified>Sun, 06 Nov 1994 08:49:37 GMT</D:getlastmodified><D:creator-displayname>PRIVATE-author</D:creator-displayname><D:checked-in><D:href>http://192.0.2.44/PRIVATE!svn/ver</D:href></D:checked-in><S:baseline-relative-path>PRIVATE/repo</S:baseline-relative-path></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response></D:multistatus>";
fn scope() -> Scope<'static> {
    Scope {
        host: "selected.invalid",
        scheme: "http",
        port: 80,
        path: "/repo?token=PRIVATE",
        time: 1_700_000_000,
    }
}
#[test]
fn selected_properties_validate_identity_revision_type_date_and_discard_unrequested_values() {
    let result = assess(
        207,
        Some("text/xml; charset=UTF-8"),
        XML.as_bytes(),
        scope(),
    );
    assert_eq!(result.status, "observed");
    assert_eq!(
        result.details["Selected resource revision advertisement"],
        ["42"]
    );
    assert_eq!(
        result.details["Selected resource type advertisement"],
        ["Collection advertisement"]
    );
    assert_eq!(
        result.details["Selected resource modification advertisement"],
        ["1994-11-06 08:49:37 UTC"]
    );
    assert_eq!(result.details["Unreturned requested property count"], ["0"]);
    let json = serde_json::to_string(&result).unwrap();
    assert!(!json.contains("PRIVATE"));
    assert!(!json.contains(UUID));
    assert!(crate::protocol_checks::validate(&[result]));
    let empty_type = XML.replace("<D:collection/>", "");
    assert_eq!(
        assess(207, Some("application/xml"), empty_type.as_bytes(), scope()).details["Selected resource type advertisement"],
        ["Non-collection resource; file kind not inferred"]
    );
    let absolute = XML.replacen("<D:href>/repo", "<D:href>http://selected.invalid/repo", 1);
    assert_eq!(
        assess(207, Some("application/xml"), absolute.as_bytes(), scope()).status,
        "observed"
    );
    for end in 0..XML.len() {
        assert!(decode(&XML.as_bytes()[..end], &scope()).is_err());
    }
}
#[test]
fn denied_or_invalid_individual_properties_remain_unassessed_without_erasing_valid_properties() {
    for replace in [
        "<D:version-name>bad PRIVATE</D:version-name>",
        "<D:version-name>9223372036854775808</D:version-name>",
    ] {
        let body = XML.replace("<D:version-name>42</D:version-name>", replace);
        let result = assess(207, Some("text/xml"), body.as_bytes(), scope());
        assert_eq!(result.status, "observed");
        assert!(
            result.details["Selected resource revision advertisement"][0]
                .starts_with("Not assessed:")
        );
        assert_eq!(
            result.details["Selected resource type advertisement"],
            ["Collection advertisement"]
        );
        assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
    }
    let denied = XML.replace("<D:version-name>42</D:version-name>", "").replace("</D:response>", "<D:propstat><D:prop><D:version-name>PRIVATE</D:version-name></D:prop><D:status>HTTP/1.1 403 Forbidden</D:status></D:propstat></D:response>");
    let result = assess(207, Some("text/xml"), denied.as_bytes(), scope());
    assert_eq!(result.status, "observed");
    assert!(result.details["Selected resource revision advertisement"][0].contains("403"));
    assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
    for body in [
        XML.replace(UUID, "PRIVATE"),
        XML.replace("HTTP/1.1 200 OK", "HTTP/1.1 403 Forbidden"),
        XML.replace(SVN, "urn:other"),
    ] {
        assert_eq!(
            assess(207, Some("text/xml"), body.as_bytes(), scope()).status,
            "not_assessed"
        );
    }
}
#[test]
fn wrong_resource_origin_namespace_duplicate_fields_and_non_xml_responses_are_not_inventory() {
    for body in [
        XML.replacen("<D:href>/repo", "<D:href>/different", 1),
        XML.replacen("<D:href>/repo", "<D:href>http://other.invalid/repo", 1),
        XML.replacen("<D:href>/repo", "<D:href>https://selected.invalid/repo", 1),
        XML.replacen(
            "<D:href>/repo",
            "<D:href>http://selected.invalid:8080/repo",
            1,
        ),
        XML.replace("xmlns:D=\"DAV:\"", "xmlns:D=\"urn:wrong\""),
        XML.replace("</D:prop>", "<D:version-name>43</D:version-name></D:prop>"),
        XML.replace("</D:response>", "<D:href>/repo</D:href></D:response>"),
        XML.replace("HTTP/1.1 200 OK", "HTTP/1.1 2000 PRIVATE"),
        format!("<!DOCTYPE x [<!ENTITY t SYSTEM 'file:///PRIVATE'>]>{XML}"),
    ] {
        assert_eq!(
            assess(207, Some("text/xml"), body.as_bytes(), scope()).status,
            "not_assessed"
        );
    }
    for (status, mime) in [
        (401, Some("text/xml")),
        (403, Some("text/xml")),
        (302, Some("text/xml")),
        (200, Some("text/xml")),
        (207, Some("text/html")),
        (207, None),
    ] {
        assert_eq!(
            assess(status, mime, XML.as_bytes(), scope()).status,
            "not_assessed"
        );
    }
    assert!(advertised(
        "dav",
        "1, 2, <http://subversion.tigris.org/xmlns/dav/svn/depth>"
    ));
    assert!(advertised("server", "Apache/2.4 SVN/1.14.5"));
    assert!(advertised("svn-repository-uuid", UUID));
    for (name, value) in [
        ("server", "NotSVN/1.2"),
        ("server", "SVN/not-a-version"),
        ("dav", "version-control, 1"),
        (
            "dav",
            "http://subversion.tigris.org/xmlns/dav/svn/depth-spoof",
        ),
        ("svn-repository-uuid", "PRIVATE"),
    ] {
        assert!(!advertised(name, value));
    }
}
fn read_request(socket: std::net::TcpStream) -> (std::net::TcpStream, String, String, Vec<String>) {
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut input = BufReader::new(socket);
    let mut line = String::new();
    input.read_line(&mut line).unwrap();
    let first = line.trim_end().to_owned();
    let mut headers = Vec::new();
    let mut length = 0;
    loop {
        line.clear();
        assert!(input.read_line(&mut line).unwrap() > 0);
        if line == "\r\n" {
            break;
        }
        assert!(!line.to_ascii_lowercase().starts_with("authorization:"));
        if let Some(value) = line.strip_prefix("Content-Length: ") {
            length = value.trim().parse().unwrap();
            assert!(length < 4096);
        }
        headers.push(line.trim_end().to_owned());
    }
    let mut body = vec![0; length];
    input.read_exact(&mut body).unwrap();
    (
        input.into_inner(),
        first,
        String::from_utf8(body).unwrap(),
        headers,
    )
}
fn reply(socket: &mut std::net::TcpStream, code: u16, extra: &str, body: &str) {
    socket.write_all(format!("HTTP/1.1 {code} Fixture\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n{extra}\r\n{body}", body.len()).as_bytes()).unwrap();
}
#[test]
fn native_http_queries_only_the_selected_resource_after_current_headers_and_redacts_storage_identities()
 {
    for advertisement_stage in [0, 1, 2, 3] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let methods = match advertisement_stage {
                0 => vec!["HEAD", "PROPFIND", "PROPFIND", "OPTIONS"],
                1 => vec!["HEAD", "OPTIONS", "PROPFIND", "PROPFIND"],
                _ => vec!["HEAD", "OPTIONS"],
            };
            let mut properties = 0;
            for method in methods {
                let (socket, _) = listener.accept().unwrap();
                let (mut socket, first, body, headers) = read_request(socket);
                assert_eq!(first, format!("{method} /repo?token=PRIVATE HTTP/1.1"));
                if method == "PROPFIND" {
                    let collection = properties > 0;
                    properties += 1;
                    assert!(
                        headers
                            .iter()
                            .any(|h| h == if collection { "Depth: 1" } else { "Depth: 0" })
                    );
                    assert_eq!(
                        body,
                        if collection {
                            crate::native_webdav::BODY
                        } else {
                            BODY
                        }
                    );
                    assert!(!body.contains("allprop"));
                    assert!(!body.contains("creator-displayname"));
                    reply(&mut socket, 207, "", XML);
                } else {
                    assert!(body.is_empty());
                    let advertised = (advertisement_stage == 0 && method == "HEAD")
                        || (advertisement_stage == 1 && method == "OPTIONS")
                        || advertisement_stage == 3;
                    let extra = if advertised {
                        format!(
                            "SVN-Repository-UUID: {UUID}\r\nSVN-Repository-Root: http://192.0.2.44/PRIVATE\r\n"
                        )
                    } else {
                        String::new()
                    };
                    reply(
                        &mut socket,
                        if advertisement_stage == 3 { 403 } else { 200 },
                        &extra,
                        "",
                    );
                }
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
        assert!(!serde_json::to_string(&rows).unwrap().contains(UUID));
        assert!(!serde_json::to_string(&rows).unwrap().contains("192.0.2.44"));
        let finding = rows.iter().find(|r| r.id == "native-http-svn-info");
        if advertisement_stage < 2 {
            let finding = finding.unwrap();
            assert_eq!(finding.status, "observed");
            assert_eq!(
                rows.iter()
                    .find(|r| r.id == "native-http-svn-enum")
                    .unwrap()
                    .status,
                "observed"
            );
            assert_eq!(
                finding.details["Request"],
                ["PROPFIND /repo (query omitted)"]
            );
            assert!(!serde_json::to_string(finding).unwrap().contains("PRIVATE"));
        } else {
            assert!(finding.is_none());
        }
    }
}
#[test]
fn cancelled_http_batch_never_opens_a_property_query() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = crate::native_http::run(
        listener.local_addr().unwrap(),
        "http://selected.invalid/repo",
        "http",
        "",
        Duration::from_secs(1),
        false,
        || false,
    );
    assert!(rows.is_empty());
    assert!(listener.accept().is_err());
}
