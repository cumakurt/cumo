// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
const BASE: &str = "CN=DC1,OU=Lab,DC=example,DC=test";
fn object(dn: &str, attributes: &[(&str, &str)]) -> Vec<u8> {
    let mut body = tlv(4, dn.as_bytes());
    let mut fields = Vec::new();
    for (name, value) in attributes {
        let mut field = tlv(4, name.as_bytes());
        field.extend(tlv(0x31, &tlv(4, value.as_bytes())));
        fields.extend(tlv(0x30, &field));
    }
    body.extend(tlv(0x30, &fields));
    body
}
fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![2, 1, 1];
    bytes.extend(tlv(tag, body));
    tlv(0x30, &bytes)
}
fn result(code: u8) -> Vec<u8> {
    let mut body = vec![0x0a, 1, code];
    body.extend(tlv(4, b""));
    body.extend(tlv(4, b"private diagnostic"));
    message(0x65, &body)
}
fn execute(reply: Vec<u8>) -> ResultRow {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let expected = request(BASE);
        let mut received = vec![0; expected.len()];
        peer.read_exact(&mut received).unwrap();
        assert_eq!(received, expected);
        peer.write_all(&reply).unwrap();
        crate::native_transport_fixture::finish(peer);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        BASE,
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    row
}
#[test]
fn selected_dn_query_is_base_scoped_and_contains_only_fixed_attributes_with_no_bind() {
    let bytes = request(BASE);
    let (tag, body) = operation(&bytes).unwrap();
    assert_eq!(tag, 0x63);
    let mut cursor = Ber { bytes: body, at: 0 };
    assert_eq!(cursor.expected(4).unwrap(), BASE.as_bytes());
    assert_eq!(cursor.expected(0x0a).unwrap(), [0]);
    assert_eq!(cursor.expected(0x0a).unwrap(), [0]);
    assert_eq!(cursor.expected(2).unwrap(), [1]);
    assert_eq!(cursor.expected(2).unwrap(), [2]);
    assert_eq!(cursor.expected(1).unwrap(), [0]);
    assert_eq!(cursor.expected(0x87).unwrap(), b"objectClass");
    let mut attributes = Ber {
        bytes: cursor.expected(0x30).unwrap(),
        at: 0,
    };
    for name in ATTRIBUTES {
        assert_eq!(attributes.expected(4).unwrap(), name.as_bytes());
    }
    attributes.finished().unwrap();
    cursor.finished().unwrap();
}
#[test]
fn selected_entry_retains_only_requested_text_and_rejects_mismatched_dn_duplicates_and_truncation()
{
    let body = object(
        BASE,
        &[
            ("name", "DC1"),
            ("objectClass", "computer"),
            ("unicodePwd", "PRIVATE-HASH"),
            ("dNSHostName", "dc1.example.test"),
        ],
    );
    let projected = entry(&body, BASE).unwrap();
    assert_eq!(projected["name"], ["DC1"]);
    assert!(!projected.contains_key("unicodepwd"));
    for cut in 0..body.len() {
        assert!(entry(&body[..cut], BASE).is_err(), "cut {cut}");
    }
    assert!(entry(&body, "CN=Other,DC=example,DC=test").is_err());
    assert!(entry(&object(BASE, &[("name", "DC1"), ("NAME", "DC2")]), BASE).is_err());
    assert!(entry(&object(BASE, &[("distinguishedName", "CN=Other")]), BASE).is_err());
    assert!(entry(&object(BASE, &[("name", "bad\0value")]), BASE).is_err());
    assert!(entry(&object(BASE, &[("name", &"x".repeat(513))]), BASE).is_err());
}
#[test]
fn complete_selected_object_is_observed_but_denied_partial_and_referral_results_are_unassessed() {
    let object = message(
        0x64,
        &object(BASE, &[("name", "DC1"), ("objectClass", "computer")]),
    );
    let mut reply = object.clone();
    reply.extend(result(0));
    let row = execute(reply);
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Configured object DN"], [BASE]);
    for code in [3, 4, 10, 32, 50] {
        let mut reply = object.clone();
        reply.extend(result(code));
        let row = execute(reply);
        assert_eq!(row.status, "not_assessed");
        assert!(!row.details.contains_key("name"));
        assert!(
            !serde_json::to_string(&row)
                .unwrap()
                .contains("private diagnostic")
        );
    }
    let row = execute(message(0x73, &tlv(4, b"ldap://192.0.2.9/private")));
    assert_eq!(row.status, "not_assessed");
    assert!(!serde_json::to_string(&row).unwrap().contains("192.0.2.9"));
}
#[test]
fn invalid_disabled_scope_and_cancelled_queries_never_start_a_directory_request() {
    for base in [
        "ldap://example.test/DC=x",
        "not-a-dn",
        "CN=x\nDC=test",
        &"x".repeat(513),
    ] {
        assert!(validate_base(base).is_err());
    }
    assert!(validate_base("").is_ok());
    assert!(validate_base(BASE).is_ok());
    let row = run(
        Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        BASE,
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(row.status, "not_assessed");
    let options = crate::advanced::Options {
        ldap_search_base: BASE.into(),
        extended_checks: false,
        ..Default::default()
    };
    assert!(crate::advanced::validate(&options).is_err());
    let mut options = crate::advanced::Options {
        extended_checks: true,
        ..options
    };
    assert!(crate::advanced::validate(&options).is_ok());
    options.tcp = false;
    assert!(crate::advanced::validate(&options).is_err());
}
