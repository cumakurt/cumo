// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn response(id: u32, count: usize, code: u16) -> Vec<u8> {
    let mut bytes = vec![1, 1];
    bytes.extend(code.to_be_bytes());
    bytes.extend(id.to_be_bytes());
    bytes.push(1);
    attribute(&mut bytes, 0x47, "attributes-charset", b"utf-8");
    attribute(&mut bytes, 0x48, "attributes-natural-language", b"en");
    attribute(&mut bytes, 0x41, "status-message", b"PRIVATE status");
    for index in 0..count {
        bytes.push(4);
        attribute(
            &mut bytes,
            0x42,
            "printer-name",
            format!("Fixture-{index}").as_bytes(),
        );
        attribute(&mut bytes, 0x41, "printer-make-and-model", b"Fixture model");
        attribute(&mut bytes, 0x23, "printer-state", &3u32.to_be_bytes());
        attribute(&mut bytes, 0x22, "printer-is-accepting-jobs", &[1]);
        attribute(&mut bytes, 0x21, "queued-job-count", &2u32.to_be_bytes());
        attribute(
            &mut bytes,
            0x49,
            "document-format-supported",
            b"application/pdf",
        );
        attribute(&mut bytes, 0x49, "", b"image/png");
        attribute(
            &mut bytes,
            0x45,
            "printer-uri-supported",
            b"ipp://outside.invalid/PRIVATE",
        );
        attribute(&mut bytes, 0x41, "printer-location", b"PRIVATE location");
        attribute(&mut bytes, 0x42, "requested-user-name", b"PRIVATE user");
    }
    bytes.push(3);
    bytes
}
#[test]
fn real_world_sized_mime_lists_remain_bounded_without_discarding_valid_printer_inventory() {
    for count in [78, 128, 129] {
        let mut bytes = vec![1, 1, 0, 0, 0, 0, 0, 19, 1];
        attribute(&mut bytes, 0x47, "attributes-charset", b"utf-8");
        attribute(&mut bytes, 0x48, "attributes-natural-language", b"en");
        bytes.push(4);
        attribute(&mut bytes, 0x42, "printer-name", b"Fixture");
        for index in 0..count {
            attribute(
                &mut bytes,
                0x49,
                if index == 0 {
                    "document-format-supported"
                } else {
                    ""
                },
                format!("application/x-fixture-{index}").as_bytes(),
            );
        }
        bytes.push(3);
        let result = inventory(&bytes, 19);
        if count <= 128 {
            assert_eq!(result.unwrap().1["Document format advertisements"].len(), 8);
        } else {
            assert!(matches!(result, Err(Error::InvalidResponse)));
        }
    }
}
#[test]
fn typed_printer_groups_preserve_associations_omit_private_values_and_bound_saved_inventory() {
    for count in [0, 1, 16, 32] {
        let row = assess(
            200,
            Some("application/ipp"),
            &response(19, count, 0),
            Some(19),
        );
        assert_eq!(row.status, "observed");
        assert_eq!(
            row.details["Printer name advertisements"].len(),
            count.min(16)
        );
        assert!(
            row.details["Inventory coverage"][0].starts_with(&format!("{count} printer groups"))
        );
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
    let row = assess(
        200,
        Some("Application/IPP; charset=utf-8"),
        &response(19, 1, 1),
        Some(19),
    );
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Document format advertisements"],
        ["1: application/pdf", "1: image/png"]
    );
    let denied = assess(
        200,
        Some("application/ipp"),
        &response(19, 1, 0x0401),
        Some(19),
    );
    assert_eq!(denied.status, "not_assessed");
    assert!(!denied.details.contains_key("Printer name advertisements"));
    assert!(!serde_json::to_string(&denied).unwrap().contains("PRIVATE"));
}
#[test]
fn ipp_requires_complete_correlated_typed_groups_without_duplicate_or_collection_ambiguity() {
    let valid = response(19, 1, 0);
    for length in 0..valid.len() {
        assert_eq!(
            assess(200, Some("application/ipp"), &valid[..length], Some(19)).status,
            "not_assessed"
        );
    }
    for (status, mime, id) in [
        (200, Some("application/json"), Some(19)),
        (401, Some("application/ipp"), Some(19)),
        (200, None, Some(19)),
        (200, Some("application/ipp"), Some(20)),
        (200, Some("application/ipp"), None),
    ] {
        assert_eq!(assess(status, mime, &valid, id).status, "not_assessed");
    }
    let mut duplicate = valid.clone();
    duplicate.pop();
    attribute(&mut duplicate, 0x42, "printer-name", b"duplicate");
    duplicate.push(3);
    assert!(inventory(&duplicate, 19).is_err());
    let mut collection = valid.clone();
    collection.pop();
    attribute(&mut collection, 0x34, "unrequested-collection", b"");
    collection.push(3);
    assert!(inventory(&collection, 19).is_err());
    let mut wrong = valid.clone();
    let at = wrong
        .windows(b"printer-state".len())
        .position(|w| w == b"printer-state")
        .unwrap();
    wrong[at - 3] = 0x21;
    assert!(inventory(&wrong, 19).is_err());
    let mut trailer = valid.clone();
    trailer.push(0);
    assert!(inventory(&trailer, 19).is_err());
    assert!(inventory(&response(19, 33, 0), 19).is_err());
    assert!(inventory(&response(0, 1, 0), 0).is_err());
    for header in ["NOTCUPS/2.4", "CUPS/", "CUPS/wrong"] {
        assert!(!advertised(header));
    }
    assert!(advertised("CUPS/2.4.10 IPP/2.1"));
}
#[test]
fn root_ipp_query_uses_binary_length_and_fresh_correlated_id_and_obeys_scope_and_printer_policy() {
    use std::{
        io::{BufRead, BufReader, Read, Write},
        time::Duration,
    };
    for (path, enabled, expected) in [
        ("/", true, vec!["HEAD", "IPP", "JOBS", "OPTIONS"]),
        ("/", false, vec!["HEAD", "OPTIONS", "XML"]),
        ("/selected", true, vec!["HEAD", "OPTIONS"]),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for method in expected {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut socket = BufReader::new(socket);
                let mut headers = Vec::new();
                loop {
                    let mut line = String::new();
                    socket.read_line(&mut line).unwrap();
                    assert!(!line.is_empty());
                    headers.push(line.clone());
                    if line == "\r\n" {
                        break;
                    }
                }
                assert_eq!(
                    headers[0],
                    format!(
                        "{} {path} HTTP/1.1\r\n",
                        if matches!(method, "IPP" | "JOBS" | "XML") {
                            "POST"
                        } else {
                            method
                        }
                    )
                );
                assert!(
                    !headers
                        .iter()
                        .any(|h| h.starts_with("Authorization:") || h.starts_with("Cookie:"))
                );
                let size = headers
                    .iter()
                    .find_map(|h| h.strip_prefix("Content-Length: "))
                    .map(|h| h.trim().parse::<usize>().unwrap())
                    .unwrap_or(0);
                let mut body = vec![0; size];
                socket.read_exact(&mut body).unwrap();
                let response = if method == "IPP" {
                    assert!(
                        headers
                            .iter()
                            .any(|h| h == "Content-Type: application/ipp\r\n")
                    );
                    assert_eq!(&body[..4], &[1, 1, 0x40, 2]);
                    let prefix = b"\x01\x47\0\x12attributes-charset\0\x05utf-8";
                    assert_eq!(&body[8..8 + prefix.len()], prefix);
                    let limit = b"\x21\0\x05limit\0\x04\0\0\0\x20";
                    assert!(body.windows(limit.len()).any(|w| w == limit));
                    let id = u32::from_be_bytes(body[4..8].try_into().unwrap());
                    assert!(id > 0 && id <= i32::MAX as u32);
                    assert_eq!(body.last(), Some(&3));
                    assert!(!body.windows(6).any(|w| w == b"device" || w == b"Get-Jo"));
                    response(id, 1, 0)
                } else if method == "JOBS" {
                    assert_eq!(&body[..4], &[1, 1, 0, 10]);
                    let id = u32::from_be_bytes(body[4..8].try_into().unwrap());
                    response(id, 0, 0x0501)
                } else {
                    Vec::new()
                };
                write!(socket.get_mut(),"HTTP/1.1 200 OK\r\nServer: CUPS/2.4.10 IPP/2.1\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",if matches!(method,"IPP"|"JOBS"){"application/ipp"}else{"text/plain"},response.len()).unwrap();
                socket.get_mut().write_all(&response).unwrap();
                crate::native_transport_fixture::finish(socket.into_inner());
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_http::run(
            address,
            &format!("http://selected.invalid:{}{path}", address.port()),
            "http",
            "",
            Duration::from_secs(1),
            enabled,
            || true,
        );
        server.join().unwrap();
        let ipp = rows.iter().find(|row| row.id == "native-cups-info");
        if enabled && path == "/" {
            assert_eq!(ipp.unwrap().status, "observed");
        } else {
            assert!(ipp.is_none());
        }
        assert!(crate::protocol_checks::validate(&rows));
    }
}
