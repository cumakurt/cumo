// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::Write;
fn net(bytes: &[u8]) -> Vec<u8> {
    let mut out = format!("{}:", bytes.len()).into_bytes();
    out.extend(bytes);
    out.push(b',');
    out
}
fn dictionary(pairs: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = vec![b'd'];
    for (key, value) in pairs {
        out.extend(net(format!("s{key}").as_bytes()));
        out.extend(net(value));
    }
    out
}
fn body() -> Vec<u8> {
    dictionary(&[
        ("method", b"shello".to_vec()),
        (
            "options",
            dictionary(&[
                ("version", b"s2.7".to_vec()),
                ("sync_port", b"i5850".to_vec()),
                ("http_port", b"i5851".to_vec()),
                ("name", b"tExample node".to_vec()),
                ("timestamp", b"f1700000000.125".to_vec()),
                ("your_address", {
                    let mut bytes = vec![b'a'];
                    bytes.extend(net(b"sPRIVATE.invalid"));
                    bytes.extend(net(b"i1234"));
                    bytes
                }),
                ("private", b"sPRIVATE\x00\xff".to_vec()),
                ("unknown_bool", b"b1".to_vec()),
                ("unknown_null", b"z".to_vec()),
            ]),
        ),
    ])
}
#[test]
fn complete_netstring_nson_metadata_preserves_types_and_discards_binary_unknowns_and_client_identity()
 {
    let frame = net(&body());
    assert!(recognizes(&frame));
    let details = decode(&body()).unwrap();
    assert_eq!(details["Advertised version"], ["2.7"]);
    assert_eq!(
        details["Advertised timestamp (Unix seconds)"],
        ["1700000000.125"]
    );
    assert_eq!(details["Unknown option count"], ["3"]);
    assert!(!serde_json::to_string(&details).unwrap().contains("PRIVATE"));
    for length in 0..frame.len() {
        assert!(!recognizes(&frame[..length]));
    }
    let mut extra = frame.clone();
    extra.push(b'\n');
    assert!(!recognizes(&extra));
    for invalid in [
        b"01:x,".as_slice(),
        b"-1:x,",
        b"1:x;",
        b"1:x",
        b"0:,",
        b"99999:x,",
        b"2:ds,",
        b"2:b2,",
        b"5:fNaN,",
        b"6:f1e309,",
    ] {
        assert!(!recognizes(invalid));
    }
    for invalid in [
        dictionary(&[
            ("method", b"shello".to_vec()),
            ("method", b"shello".to_vec()),
        ]),
        dictionary(&[("method", b"sbye".to_vec()), ("options", dictionary(&[]))]),
        dictionary(&[
            ("method", b"shello".to_vec()),
            (
                "options",
                dictionary(&[
                    ("version", b"s2.7".to_vec()),
                    ("sync_port", b"i0".to_vec()),
                    ("http_port", b"i5851".to_vec()),
                ]),
            ),
        ]),
    ] {
        assert!(decode(&invalid).is_err());
    }
    let mut nesting = b"svalue".to_vec();
    for _ in 0..6 {
        let mut parent = vec![b'a'];
        parent.extend(net(&nesting));
        nesting = parent;
    }
    assert!(value(&nesting, 0, &mut 256).is_err());
}
#[test]
fn passive_fragmented_greeting_refines_custom_port_identity_without_any_application_request() {
    let frame = net(&body());
    assert_eq!(crate::native_passive::identify(&frame), Some("OpenLookup"));
    let fingerprint = crate::service_probe::response(&frame);
    assert_eq!(fingerprint.service_name.as_deref(), Some("OpenLookup"));
    assert!(
        !serde_json::to_string(&fingerprint)
            .unwrap()
            .contains("PRIVATE")
    );
    let rows = crate::native_transport_fixture::run("OpenLookup", move |mut stream| {
        for chunk in frame.chunks(3) {
            stream.write_all(chunk).unwrap();
        }
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("OpenLookup")
    );
    assert!(crate::protocol_checks::validate(&rows));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
}
#[test]
fn missing_terminator_overflow_and_cancelled_banner_never_send_queries_or_infer_secure_configuration()
 {
    for bytes in [
        b"16385:".to_vec(),
        b"00001:x,".to_vec(),
        {
            let mut frame = net(&body());
            frame.pop();
            frame
        },
        b"7:shello;".to_vec(),
    ] {
        let rows = crate::native_transport_fixture::run("OpenLookup", move |mut stream| {
            stream.write_all(&bytes).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            crate::native_transport_fixture::finish(stream);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(
        run(
            Endpoint {
                address: listener.local_addr().unwrap(),
                host: "selected.invalid",
                interface: "",
                tls: false
            },
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
    assert!(listener.accept().is_err());
}
