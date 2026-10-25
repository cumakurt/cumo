// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![2, 1, 1];
    bytes.extend(tlv(tag, body));
    tlv(0x30, &bytes)
}
fn entry(attributes: &[(&str, Vec<Vec<u8>>)]) -> Vec<u8> {
    let attributes = attributes
        .iter()
        .flat_map(|(name, values)| {
            let mut attribute = tlv(4, name.as_bytes());
            attribute.extend(tlv(
                0x31,
                &values
                    .iter()
                    .flat_map(|value| tlv(4, value))
                    .collect::<Vec<_>>(),
            ));
            tlv(0x30, &attribute)
        })
        .collect::<Vec<_>>();
    let mut body = tlv(4, b"");
    body.extend(tlv(0x30, &attributes));
    body
}
fn done(code: u8) -> Vec<u8> {
    let mut body = vec![0x0a, 1, code];
    body.extend(tlv(4, b""));
    body.extend(tlv(4, b"private diagnostic"));
    body
}
#[test]
fn root_request_is_base_scoped_limited_and_has_no_bind_or_search_continuation() {
    let bytes = request();
    let (tag, body) = operation(&bytes).unwrap();
    assert_eq!(tag, 0x63);
    let mut search = Ber { bytes: body, at: 0 };
    assert_eq!(search.expected(4).unwrap(), b"");
    assert_eq!(search.expected(0x0a).unwrap(), [0]);
    assert_eq!(search.expected(0x0a).unwrap(), [0]);
    assert_eq!(search.expected(2).unwrap(), [1]);
    assert_eq!(search.expected(2).unwrap(), [2]);
    assert_eq!(search.expected(1).unwrap(), [0]);
    assert_eq!(search.expected(0x87).unwrap(), b"objectClass");
    let mut selected = Ber {
        bytes: search.expected(0x30).unwrap(),
        at: 0,
    };
    let mut count = 0;
    while selected.at < selected.bytes.len() {
        let name = std::str::from_utf8(selected.expected(4).unwrap()).unwrap();
        assert!(ATTRIBUTES.contains(&name));
        count += 1;
    }
    assert_eq!(count, 15);
    search.finished().unwrap();
}
#[test]
fn complete_root_attributes_are_selected_and_unrequested_or_binary_values_are_discarded() {
    let body = entry(&[
        ("vendorName", vec![b"Fixture Directory".to_vec()]),
        ("supportedControl", vec![b"1.2.3".to_vec()]),
        ("namingContexts", vec![b"dc=fixture,dc=invalid".to_vec()]),
        ("privateAttribute", vec![b"secret-value".to_vec()]),
        ("vendorVersion", vec![vec![0xff], vec![b'x'; 513]]),
    ]);
    let mut inventory = Inventory::default();
    inventory.entry(&body).unwrap();
    let result = inventory.done(&done(0)).unwrap();
    assert_eq!(result.status, "observed");
    assert_eq!(result.details["vendorname"], ["Fixture Directory"]);
    let encoded = serde_json::to_string(&result).unwrap();
    assert!(!encoded.contains("secret-value"));
    assert!(!encoded.contains("private diagnostic"));
    assert!(result.details["Assessment"][0].contains("values: 2"));
    assert!(crate::protocol_checks::validate(&[result]));
    for end in 0..body.len() {
        assert!(Inventory::default().entry(&body[..end]).is_err());
    }
    let duplicate = entry(&[
        ("vendorName", vec![b"one".to_vec()]),
        ("VendorName", vec![b"two".to_vec()]),
    ]);
    assert!(Inventory::default().entry(&duplicate).is_err());
    let mut inventory = Inventory::default();
    inventory.entry(&body).unwrap();
    assert!(inventory.entry(&body).is_err());
    let result = Inventory::default().done(&done(0)).unwrap();
    assert_eq!(result.status, "not_assessed");
}
#[test]
fn display_limits_are_explicit_and_error_or_referral_discards_partial_inventory() {
    let values = (0..130)
        .map(|number| format!("1.2.{number}").into_bytes())
        .collect::<Vec<_>>();
    let mut inventory = Inventory::default();
    inventory
        .entry(&entry(&[("supportedControl", values)]))
        .unwrap();
    let result = inventory.done(&done(0)).unwrap();
    assert_eq!(result.details["supportedcontrol"].len(), 128);
    assert!(result.details["Assessment"][0].contains("values: 2"));
    assert!(crate::protocol_checks::validate(&[result]));
    for code in [0, 10, 50] {
        let mut inventory = Inventory::default();
        inventory
            .entry(&entry(&[("vendorName", vec![b"private partial".to_vec()])]))
            .unwrap();
        let mut response = done(code);
        if code == 0 {
            response.extend(tlv(0xa3, &tlv(4, b"ldap://external.invalid/private")));
        }
        let result = inventory.done(&response).unwrap();
        assert_eq!(result.status, "not_assessed");
        assert!(!serde_json::to_string(&result).unwrap().contains("private"));
    }
}
#[test]
fn ldap_wrappers_require_full_bounded_messages_and_matching_transaction() {
    let bytes = message(0x65, &done(0));
    for end in 0..bytes.len() {
        assert!(operation(&bytes[..end]).is_err());
    }
    let mut wrong = bytes.clone();
    wrong[4] = 2;
    assert!(operation(&wrong).is_err());
    let mut trailing = bytes;
    trailing.push(0);
    assert!(operation(&trailing).is_err());
    assert!(
        Ber {
            bytes: &[0x30, 0x80, 0, 0],
            at: 0
        }
        .take()
        .is_err()
    );
}
#[test]
fn native_ldap_uses_one_pinned_root_search_and_never_follows_referrals() {
    for referral in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let expected = request();
            let mut bytes = vec![0; expected.len()];
            socket.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, expected);
            if referral {
                socket
                    .write_all(&message(0x73, &tlv(4, b"ldap://external.invalid/context")))
                    .unwrap();
            } else {
                socket
                    .write_all(&message(
                        0x64,
                        &entry(&[("vendorName", vec![b"Fixture Directory".to_vec()])]),
                    ))
                    .unwrap();
            }
            socket.write_all(&message(0x65, &done(0))).unwrap();
            assert_eq!(socket.read(&mut [0; 4]).unwrap(), 0);
        });
        let result = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "LDAP",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, "native-ldap-rootdse");
        assert_eq!(
            result[0].status,
            if referral { "not_assessed" } else { "observed" }
        );
        assert!(crate::protocol_checks::validate(&result));
    }
}
#[test]
fn ldap_cancellation_sends_no_search() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(
        run(
            Endpoint {
                address: listener.local_addr().unwrap(),
                host: "localhost",
                interface: "",
                tls: false
            },
            Duration::from_millis(1),
            &mut || false
        )
        .is_err()
    );
    assert!(listener.accept().is_err());
}

#[test]
fn large_root_metadata_remains_reloadable_and_oversized_network_frames_fail_closed() {
    let mut inventory = Inventory::default();
    inventory
        .entry(&entry(&[("supportedControl", vec![vec![b'1'; 400]; 90])]))
        .unwrap();
    let result = inventory.done(&done(0)).unwrap();
    assert!(result.details["supportedcontrol"].len() < 90);
    assert!(!result.details["Assessment"][0].contains("values: 0"));
    assert!(crate::protocol_checks::validate(&[result]));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut bytes = vec![0; request().len()];
        socket.read_exact(&mut bytes).unwrap();
        socket
            .write_all(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff])
            .unwrap();
        assert_eq!(socket.read(&mut [0; 4]).unwrap(), 0);
    });
    let result = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(100),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(result.unwrap_err(), Error::ByteLimit);
}
#[test]
#[ignore = "requires an explicitly configured authorized LDAP lab endpoint"]
fn authorized_lab_rootdse_is_complete_and_compatible_with_analysis_storage() {
    let address = std::env::var("CUMO_LDAP_LAB_ADDRESS")
        .expect("Set CUMO_LDAP_LAB_ADDRESS to an authorized IP:port")
        .parse::<std::net::SocketAddr>()
        .unwrap();
    let host = address.ip().to_string();
    let result = run(
        Endpoint {
            address,
            host: &host,
            interface: "",
            tls: matches!(address.port(), 636 | 3269),
        },
        Duration::from_millis(500),
        &mut || true,
    )
    .unwrap();
    assert_eq!(
        result.status,
        "observed",
        "{}",
        result
            .details
            .get("Assessment")
            .map(|values| values.join("; "))
            .unwrap_or_default()
    );
    assert!(result.details.keys().any(|key| key != "Assessment"));
    assert!(crate::protocol_checks::validate(&[result]));
}
