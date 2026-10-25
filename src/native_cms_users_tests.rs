// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
#[test]
fn wordpress_author_slugs_discard_profile_fields_identifiers_credentials_and_links() {
    let row=assess("/wp-json/wp/v2/users?per_page=10&private=SECRET",200,Some("application/json"),br#"[{"id":37,"slug":"editor-one","name":"PRIVATE_NAME","email":"private@example.test","password":"SECRET","link":"https://foreign.invalid/private"}]"#).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Returned name/slug advertisements"],
        ["editor-one"]
    );
    let serialized = serde_json::to_string(&row).unwrap();
    for secret in [
        "PRIVATE_NAME",
        "private@example.test",
        "SECRET",
        "foreign.invalid",
    ] {
        assert!(!serialized.contains(secret));
    }
    assert!(crate::protocol_checks::validate(&[row]));
}
#[test]
fn drupal_typed_resource_names_discard_uuid_mail_relationships_and_hashes() {
    let row=assess("/jsonapi/user/user?page[limit]=10",200,Some("application/vnd.api+json"),br#"{"data":[{"type":"user--user","id":"00112233-4455-6677-8899-aabbccddeeff","attributes":{"name":"editor","mail":"private@example.test","pass":"SECRET"},"relationships":{"private":"SECRET"}}],"links":{"next":"https://foreign.invalid/next"}}"#).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Returned name/slug advertisements"], ["editor"]);
    let serialized = serde_json::to_string(&row).unwrap();
    for secret in [
        "00112233",
        "private@example.test",
        "SECRET",
        "foreign.invalid",
    ] {
        assert!(!serialized.contains(secret));
    }
}
#[test]
fn incomplete_ambiguous_duplicate_denied_and_wrong_types_never_imply_no_accounts() {
    for body in [
        br#"[{"id":1,"slug":"one"},{"id":1,"slug":"two"}]"#.as_slice(),
        br#"[{"id":1,"slug":"one","slug":"two"}]"#,
        br#"[{"id":1,"slug":"../private"}]"#,
        br#"[{"id":"one","slug":"one"}]"#,
        br#"[{"id":1,"slug":"one"}"#,
    ] {
        assert_eq!(
            assess("/wp-json/wp/v2/users", 200, Some("application/json"), body)
                .unwrap()
                .status,
            "not_assessed"
        );
    }
    assert_eq!(
        assess("/wp-json/wp/v2/users", 403, Some("application/json"), b"[]")
            .unwrap()
            .status,
        "not_assessed"
    );
    assert_eq!(assess("/jsonapi/user/user",200,Some("application/json"),br#"{"data":[{"type":"node--article","id":"00112233-4455-6677-8899-aabbccddeeff","attributes":{"name":"x"}}]}"#).unwrap().status,"not_assessed");
    assert!(assess("/login", 200, Some("application/json"), b"[]").is_none());
}
#[test]
fn selected_collections_receive_one_exact_get_and_never_paginate_or_contact_advertised_resources() {
    use std::{
        io::{BufRead, BufReader, Write},
        time::Duration,
    };
    for (path, mime, body, id) in [
        (
            "/wp-json/wp/v2/users?per_page=10&private=SECRET",
            "application/json",
            r#"[{"id":1,"slug":"editor","link":"https://foreign.invalid/private"}]"#,
            "native-http-wordpress-users",
        ),
        (
            "/jsonapi/user/user?page[limit]=10",
            "application/vnd.api+json",
            r#"{"data":[{"type":"user--user","id":"00112233-4455-6677-8899-aabbccddeeff","attributes":{"name":"editor"}}],"links":{"next":"https://foreign.invalid/next"}}"#,
            "native-http-drupal-users",
        ),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for method in ["HEAD", "OPTIONS", "GET"] {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut input = BufReader::new(&mut socket);
                let mut line = String::new();
                input.read_line(&mut line).unwrap();
                assert_eq!(line.trim_end(), format!("{method} {path} HTTP/1.1"));
                loop {
                    let mut line = String::new();
                    input.read_line(&mut line).unwrap();
                    assert!(!line.to_ascii_lowercase().starts_with("authorization:"));
                    if line == "\r\n" {
                        break;
                    }
                }
                let payload = if method == "GET" { body } else { "" };
                socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",payload.len()).as_bytes()).unwrap();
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
        assert!(!serde_json::to_string(row).unwrap().contains("SECRET"));
        assert!(crate::protocol_checks::validate(&rows));
    }
}
