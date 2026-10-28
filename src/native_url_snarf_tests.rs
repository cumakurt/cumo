// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

#[test]
fn fixture_dump_classifies_http_request_urls_without_enqueue() {
    let dump = b"GET http://192.0.2.8/admin HTTP/1.1\r\nHost: 192.0.2.8\r\n\r\nPOST /api/login HTTP/1.1\r\n";
    let capture = parse_capture_dump(dump).unwrap();
    assert!(capture.urls.contains(&"http://192.0.2.8/admin".to_string()));
    assert!(capture.urls.contains(&"/api/login".to_string()));
    let rows = rows_from_capture(&capture);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
    assert!(rows[0].evidence.contains("no task enqueue"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn bad_dumps_are_rejected() {
    assert!(parse_capture_dump(b"").is_err());
    assert!(parse_capture_dump(b"not an http request line").is_err());
    assert!(parse_capture_dump(&[0xff, 0xfe]).is_err());
    assert!(parse_capture_dump(b"GET HTTP/1.1\r\n").is_err());
}

#[test]
fn discover_stays_honest_and_documents_no_enqueue() {
    let mut active = || true;
    let mut scope = crate::native_broadcast_scope::Scope {
        interface: "lo",
        window: std::time::Duration::from_millis(10),
        active: &mut active,
    };
    let rows = discover(&mut scope);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("NEVER enqueued as scan targets"));
    assert!(rows[0].evidence.contains("no task enqueue"));
}
