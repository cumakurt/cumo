// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::Write;
fn packet(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(((body.len() + 8) as u16).to_be_bytes());
    bytes.extend([0, 0, kind, 0, 0, 0]);
    bytes.extend(body);
    bytes
}
fn refuse(text: &str) -> Vec<u8> {
    let mut bytes = vec![4, 0];
    bytes.extend((text.len() as u16).to_be_bytes());
    bytes.extend(text.as_bytes());
    packet(4, &bytes)
}
fn inquiry(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let header = crate::native_transport_fixture::bytes(stream, 8);
    assert_eq!(&header[2..], &[0, 0, 1, 0, 0, 0]);
    let length = u16::from_be_bytes([header[0], header[1]]) as usize;
    let body = crate::native_transport_fixture::bytes(stream, length - 8);
    assert_eq!(&body[..4], &[1, 63, 1, 44]);
    assert_eq!(u16::from_be_bytes(body[18..20].try_into().unwrap()), 74);
    assert_eq!(
        u16::from_be_bytes(body[16..18].try_into().unwrap()) as usize,
        length - 74
    );
    assert_eq!(&body[66..], b"(CONNECT_DATA=(COMMAND=version))");
    [header, body].concat()
}
#[test]
fn listener_version_survives_fragmentation_and_single_explicit_resend_without_database_operations()
{
    let rows = crate::native_transport_fixture::run("Oracle-TNS", |mut stream| {
        let first = inquiry(&mut stream);
        stream.write_all(&packet(11, &[])).unwrap();
        assert_eq!(inquiry(&mut stream), first);
        let response = refuse(
            "(DESCRIPTION=(VSNNUM=318767104)(ERR=1189)(ALIAS=PRIVATE-listener)(PATH=PRIVATE-path))",
        );
        for chunk in response.chunks(2) {
            stream.write_all(chunk).unwrap();
        }
        crate::native_transport_fixture::finish(stream);
    });
    let row = &rows[0];
    assert_eq!(row.id, "native-oracle-tns-version");
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Listener version advertisement"],
        ["19.0.0.0.0"]
    );
    assert_eq!(row.details["Listener error-code advertisements"], ["1189"]);
    assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("Oracle TNS")
    );
}
#[test]
fn data_descriptor_requires_explicit_complete_response_and_preserves_only_selected_fields() {
    let rows = crate::native_transport_fixture::run("TNS", |mut stream| {
        inquiry(&mut stream);
        let text = b"(DESCRIPTION=(VSNNUM=202375680)(ERR=0))";
        let mut first = vec![0, 0];
        first.extend(&text[..13]);
        stream.write_all(&packet(6, &first)).unwrap();
        let mut last = vec![0, 0x40];
        last.extend(&text[13..]);
        stream.write_all(&packet(6, &last)).unwrap();
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(
        rows[0].details["Listener version advertisement"],
        ["12.1.0.2.0"]
    );
}
#[test]
fn descriptor_grammar_rejects_conflicting_and_truncated_versions_without_substring_matches() {
    for (number, expected) in [
        (135290880, "8.1.6.0.0"),
        (153092352, "9.2.0.1.0"),
        (169869568, "10.2.0.1.0"),
        (185599488, "11.1.0.6.0"),
        (301989888, "18.0.0.0.0"),
        (352321536, "21.0.0.0.0"),
    ] {
        assert_eq!(version(number), expected);
    }
    let text = b"(DESCRIPTION=(VSNNUM=318767104)(ERR=0))";
    for length in 0..text.len() {
        assert!(descriptor(&text[..length]).is_err());
    }
    for invalid in [
        "(VSNNUM=318767104)(VSNNUM=318767104)",
        "(A=(VSNNUM=1))",
        "(VSNNUM=+318767104)",
        "(VSNNUM=4294967296)",
        "(VSNNUM=(VALUE=318767104))",
        "(VSNNUM=318767104)garbage",
        "(ERR=0)(ERR=-1)",
        "(VSNNUM=318767104\0)",
    ] {
        assert!(descriptor(invalid.as_bytes()).is_err(), "{invalid}");
    }
    assert!(
        descriptor(b"(NOTE=VSNNUM=318767104)")
            .unwrap()
            .version
            .is_none()
    );
    let nested = format!("{}(VSNNUM=318767104){}", "(A=".repeat(18), ")".repeat(18));
    assert!(descriptor(nested.as_bytes()).is_err());
}
#[test]
fn redirects_accept_only_and_repeated_resends_stop_before_application_or_returned_target_requests()
{
    let redirect = b"(ADDRESS=(PROTOCOL=TCP)(HOST=PRIVATE.invalid)(PORT=1521))";
    let mut body = (redirect.len() as u16).to_be_bytes().to_vec();
    body.extend(redirect);
    let mut accept = vec![0; 16];
    accept[..2].copy_from_slice(&315u16.to_be_bytes());
    for response in [
        packet(5, &body),
        packet(2, &accept),
        [packet(11, &[]), packet(11, &[])].concat(),
    ] {
        let repeated = response[4] == 11;
        let rows = crate::native_transport_fixture::run("TNS", move |mut stream| {
            inquiry(&mut stream);
            stream.write_all(&response).unwrap();
            if repeated {
                inquiry(&mut stream);
            }
            crate::native_transport_fixture::finish(stream);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
        assert!(crate::native_inventory::confirmed_protocol(&rows).is_none());
    }
}
