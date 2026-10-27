// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn document(namespace: &str) -> String {
    format!(
        r#"<obj xmlns="{namespace}"><str name="vendorName" val="Trane"/><str name="productName" val="Tracer SC+"/><str name="productVersion" val="v5.80.1 (release)"/><str name="obixVersion" val="1.1"/><str name="serverName" val="PRIVATE_SERVER"/><str name="hardwareSerialNumber" val="PRIVATE_SERIAL"/><abstime name="serverTime" val="PRIVATE_CLOCK"/><uri name="vendorUrl" val="http://unselected.example/private"/><op name="write" href="/never-invoke"/></obj>"#
    )
}
#[test]
fn about_projection_uses_only_standard_scalar_fields_and_does_not_retain_names_serials_or_links() {
    for namespace in [MODERN, LEGACY, ""] {
        let about = parse(document(namespace).as_bytes()).unwrap();
        assert!(about.trane_pair);
        assert_eq!(about.unqualified, namespace.is_empty());
        assert_eq!(about.fields["productName"], "Tracer SC+");
        assert_eq!(about.fields["obixVersion"], "1.1");
        assert_eq!(about.fields.len(), 4);
        let projected = format!("{about:?}");
        assert!(!projected.contains("PRIVATE"));
        assert!(!projected.contains("unselected.example"));
        assert!(!projected.contains("never-invoke"));
    }
    let generic = document(MODERN).replace("Trane", "Other Vendor");
    assert!(!parse(generic.as_bytes()).unwrap().trane_pair);
    let encoded = document(MODERN).replace("Tracer SC+", "Tracer SC&#x2b;");
    assert!(parse(encoded.as_bytes()).unwrap().trane_pair);
}
#[test]
fn duplicate_fields_wrong_types_namespaces_nulls_and_external_xml_features_are_unassessed() {
    let good = document(MODERN);
    for text in [
        good.replace("</obj>", "<str name=\"vendorName\" val=\"Other\"/></obj>"),
        good.replace("<str name=\"productName\"", "<uri name=\"productName\""),
        good.replace(
            "<str name=\"productVersion\"",
            "<str null=\"true\" name=\"productVersion\"",
        ),
        good.replace(
            "<str name=\"productVersion\"",
            "<str xmlns=\"urn:foreign\" name=\"productVersion\"",
        ),
        good.replace("v5.80.1 (release)", ""),
        good.replace("val=\"1.1\"", "val=\"latest\""),
        good.replace(MODERN, "urn:unrecognized"),
        good.replace("<obj ", "<list ").replace("</obj>", "</list>"),
        format!("<!DOCTYPE obj [<!ENTITY remote SYSTEM 'http://unselected.example'>]>{good}"),
        good.replace(
            "<str name=\"productVersion\" val=\"v5.80.1 (release)\"/>",
            "<str name=\"productVersion\" val=\"v5\"><str name=\"nested\" val=\"private\"/></str>",
        ),
    ] {
        assert!(parse(text.as_bytes()).is_none(), "{text}");
    }
    for cut in 0..good.len() {
        assert!(parse(&good.as_bytes()[..cut]).is_none());
    }
    assert!(parse(&vec![b'x'; 16385]).is_none());
    assert!(selected("/operator/about"));
    assert!(selected("/operator/about/"));
    assert!(selected("/operator/about.xml"));
    assert!(!selected("/operator/about.bak"));
    assert!(!selected("/operator/equipment/installedSummary"));
}
#[test]
fn private_wire_peer_receives_only_explicit_about_head_get_and_no_equipment_or_returned_target_request()
 {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let peer = std::thread::spawn(move || {
        for method in ["HEAD", "GET"] {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 4096);
            }
            let request = String::from_utf8(head).unwrap();
            assert!(request.starts_with(&format!("{method} /selected/about HTTP/1.1\r\n")));
            assert!(!request.contains("Authorization:"));
            assert!(!request.contains("Cookie:"));
            let body = if method == "GET" {
                document(LEGACY)
            } else {
                String::new()
            };
            write!(socket,"HTTP/1.1 200 Fixture\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nLocation: http://unselected.example/never-fetch\r\nConnection: close\r\n\r\n{body}",body.len()).unwrap();
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &[
            "/selected/about".into(),
            "/selected/equipment/installedSummary".into(),
        ],
        Duration::from_secs(1),
        &mut || true,
    );
    peer.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    let serialized = serde_json::to_string(&rows).unwrap();
    assert!(!serialized.contains("PRIVATE"));
    assert!(!serialized.contains("unselected.example"));
    assert!(serialized.contains("Trane / Tracer SC"));
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn cancelled_or_unsupported_scope_never_claims_an_installed_controller() {
    let endpoint = Endpoint {
        address: "127.0.0.1:9".parse().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(
        run(
            endpoint,
            &["/other".into()],
            Duration::from_secs(1),
            &mut || panic!("unselected resource")
        )
        .is_empty()
    );
    let rows = run(
        endpoint,
        &["/../about".into()],
        Duration::from_secs(1),
        &mut || panic!("invalid scope"),
    );
    assert_eq!(rows[0].status, "not_assessed");
    let rows = run(
        endpoint,
        &["/selected/about".into()],
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(
        !rows[0]
            .details
            .contains_key("Standard metadata advertisements")
    );
}

#[test]
fn controller_inventory_requires_trane_pair_and_filters_hardware_identifiers() {
    let about = document(MODERN).replace(
        "</obj>",
        "<str name='hardwareType' val='HW12'/><str name='kernelVersion' val='2.6'/></obj>",
    );
    let (profile, metadata, identifiers) = controller(about.as_bytes()).unwrap();
    assert!(profile.trane_pair);
    assert_eq!(metadata["hardwareType"], "HW12");
    assert_eq!(identifiers, 2);
    assert!(!format!("{metadata:?}").contains("PRIVATE"));
    assert!(controller(about.replace("Trane", "Other vendor").as_bytes()).is_none());
}
#[test]
fn equipment_inventory_has_coherent_typed_records_without_retaining_names_or_returned_uris() {
    let good=b"<list><obj><uri name='equipmentUri' val='/equipment/PRIVATE_PATH'/><str name='equipmentFamily' val='AirHandler'/><str name='displayName' val='PRIVATE_NAME'/><bool name='isOffline' val='true'/></obj></list>";
    let result = equipment(good).unwrap();
    assert_eq!(result.0, 1);
    assert_eq!(result.1, 1);
    assert_eq!(result.2["AirHandler"], 1);
    assert!(!format!("{result:?}").contains("PRIVATE"));
    let text = std::str::from_utf8(good).unwrap();
    for bad in [
        text.replace("val='true'", "val='unknown'"),
        text.replace(
            "/equipment/PRIVATE_PATH",
            "http://other.invalid/equipment/1",
        ),
        text.replace(
            "<bool name='isOffline' val='true'/>",
            "<bool name='isOffline' val='true'/><bool name='isOffline' val='false'/>",
        ),
        text.replace(
            "<str name='equipmentFamily'",
            "<str xmlns='urn:foreign' name='equipmentFamily'",
        ),
    ] {
        assert!(equipment(bad.as_bytes()).is_none(), "{bad}");
    }
    for cut in 0..good.len() {
        assert!(equipment(&good[..cut]).is_none(), "cut {cut}");
    }
}

#[test]
fn equipment_empty_inventory_requires_an_explicit_coherent_list_not_an_error_object() {
    for valid in [
        b"<list/>".as_slice(),
        b"<obj><list name='installedEquipment'/></obj>",
    ] {
        let result = equipment(valid).unwrap();
        assert_eq!(result.0, 0);
        assert_eq!(result.1, 0);
        assert!(result.2.is_empty());
    }
    for invalid in [
        b"<obj/>".as_slice(),
        b"<obj><str name='error' val='Denied'/></obj>",
        b"<list><str name='error' val='Denied'/></list>",
        b"<obj><str name='error' val='Denied'/><list/></obj>",
        b"<obj><list/><list/></obj>",
        b"<obj><list xmlns='urn:foreign'/></obj>",
        b"<list null='true'/>",
        b"<list>error</list>",
    ] {
        assert!(
            equipment(invalid).is_none(),
            "{:?}",
            std::str::from_utf8(invalid)
        );
    }
}
