// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
    time::Duration,
};
fn tlv(tag: &[u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    out.extend((body.len() as u32).to_be_bytes());
    out.extend(body);
    out
}
fn library() -> Vec<u8> {
    let mut item = tlv(b"minm", b"Fixture library");
    item.extend(tlv(b"mper", b"PRIVATE_ID"));
    let mut fields = tlv(b"mstt", &200u32.to_be_bytes());
    fields.extend(tlv(b"mrco", &1u32.to_be_bytes()));
    fields.extend(tlv(b"mlcl", &tlv(b"mlit", &item)));
    tlv(b"avdb", &fields)
}
#[test]
fn daap_lengths_status_types_and_duplicate_tags_are_checked_without_retaining_track_data() {
    let body = library();
    let result = daap("/databases", 200, Some("application/x-dmap-tagged"), &body);
    assert_eq!(result.status, "observed");
    assert_eq!(
        result.details["Library name advertisements"],
        ["Fixture library"]
    );
    assert!(
        !serde_json::to_string(&result)
            .unwrap()
            .contains("PRIVATE_ID")
    );
    for end in 0..body.len() {
        assert_eq!(
            daap(
                "/databases",
                200,
                Some("application/x-dmap-tagged"),
                &body[..end]
            )
            .status,
            "not_assessed"
        );
    }
    let mut fields = tlv(b"mstt", &200u32.to_be_bytes());
    fields.extend(tlv(b"minm", b"server"));
    fields.extend(tlv(b"minm", b"ambiguous"));
    assert_eq!(
        daap(
            "/server-info",
            200,
            Some("application/x-dmap-tagged"),
            &tlv(b"msrv", &fields)
        )
        .status,
        "not_assessed"
    );
    assert_eq!(
        daap("/databases", 401, Some("application/x-dmap-tagged"), &body).status,
        "not_assessed"
    );
}
#[test]
fn browse_profile_requires_explicit_exact_query_and_redacts_full_paths_and_errors() {
    let path = "/secure?command=browse&dir=%2Fselected";
    let result = vlc(
        path,
        200,
        Some("application/json"),
        br#"{"files":[{"path":"/private/selected/entry","isDirectory":true}]}"#,
    );
    assert_eq!(result.status, "observed");
    let serialized = serde_json::to_string(&result).unwrap();
    assert!(!serialized.contains("/private"));
    assert!(serialized.contains("entry: directory"));
    for path in [
        "/secure",
        "/secure?command=browse",
        "/secure?command=browse&dir=x&dir=y",
        "/secure?command=play&dir=x",
    ] {
        assert!(!vlc_selected(path));
    }
    for body in [
        br#"{"errorMessage":"PRIVATE","files":[]}"#.as_slice(),
        br#"{"files":[],"files":[]}"#,
        br#"{"files":[{"path":".."}]}"#,
    ] {
        let row = vlc(path, 200, Some("application/json"), body);
        assert_eq!(row.status, "not_assessed");
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn selected_media_http_requests_exact_uri_once_without_fetching_returned_names() {
    for (path, mime, body, id) in [
        (
            "/databases",
            "application/x-dmap-tagged",
            library(),
            "native-daap-library",
        ),
        (
            "/secure?command=browse&dir=%2Fselected",
            "application/json",
            br#"{"files":[{"path":"/private/entry"}]}"#.to_vec(),
            "native-http-vlc-browse",
        ),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for method in ["HEAD", "OPTIONS", "GET"] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut first = String::new();
                reader.read_line(&mut first).unwrap();
                assert_eq!(first.trim_end(), format!("{method} {path} HTTP/1.1"));
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    assert!(!line.to_ascii_lowercase().starts_with("authorization:"));
                    if line == "\r\n" {
                        break;
                    }
                }
                let payload = if method == "GET" {
                    body.as_slice()
                } else {
                    &[]
                };
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",payload.len()).as_bytes()).unwrap();
                socket.write_all(payload).unwrap();
            }
        });
        let rows = crate::native_http::run(
            address,
            &format!("http://selected.invalid{path}"),
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        server.join().unwrap();
        let row = rows.iter().find(|r| r.id == id).unwrap();
        assert_eq!(row.status, "observed");
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!serde_json::to_string(row).unwrap().contains("%2Fselected"));
    }
}
