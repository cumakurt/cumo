// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn ip(ip: Option<IpAddr>) -> Vec<u8> {
    let mut bytes = vec![0; 128];
    match ip {
        Some(IpAddr::V4(address)) => {
            bytes[..2].copy_from_slice(&2u16.to_be_bytes());
            bytes[4..8].copy_from_slice(&address.octets());
        }
        Some(IpAddr::V6(address)) => {
            bytes[..2].copy_from_slice(&23u16.to_be_bytes());
            bytes[8..24].copy_from_slice(&address.octets());
            bytes[24..28].copy_from_slice(&7u32.to_be_bytes());
        }
        None => {}
    }
    bytes
}
fn inventory(count: usize) -> Vec<u8> {
    let mut body = Vec::new();
    for index in 0..count {
        let name = if index == 1 {
            r"\Device\NPF_{PRIVATE-ID}".to_string()
        } else {
            format!("eth{index}")
        };
        let description = "Example network interface";
        body.extend((name.len() as u16).to_be_bytes());
        body.extend((description.len() as u16).to_be_bytes());
        body.extend(3u32.to_be_bytes());
        body.extend(1u16.to_be_bytes());
        body.extend(0u16.to_be_bytes());
        body.extend(name.as_bytes());
        body.extend(description.as_bytes());
        let address: IpAddr = if index == 1 {
            "2001:db8::9"
        } else {
            "192.0.2.9"
        }
        .parse()
        .unwrap();
        let mask: IpAddr = if index == 1 {
            "ffff:ffff:ffff:ffff::"
        } else {
            "255.255.255.0"
        }
        .parse()
        .unwrap();
        body.extend(ip(Some(address)));
        body.extend(ip(Some(mask)));
        body.extend(ip(None));
        body.extend(ip(None));
    }
    body
}
fn frame(kind: u8, value: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0, kind];
    bytes.extend(value.to_be_bytes());
    bytes.extend((body.len() as u32).to_be_bytes());
    bytes.extend(body);
    bytes
}
#[test]
fn complete_typed_interface_tables_and_netmasks_remain_bounded_private_and_non_executable() {
    for count in [0, 1, 2, 16, 32] {
        let details = interfaces(count as u16, &inventory(count)).unwrap();
        assert_eq!(details["Advertised interface count"], [count.to_string()]);
        assert_eq!(
            details["Advertised interface metadata"].len(),
            count.min(16)
        );
        let serialized = serde_json::to_string(&details).unwrap();
        assert!(!serialized.contains("PRIVATE"));
        if count > 0 {
            assert!(serialized.contains("192.0.2.9/24"));
        }
        if count > 1 {
            assert!(serialized.contains("2001:db8::9/64"));
        }
    }
    assert_eq!(
        prefix("::1".parse().unwrap(), "::".parse().unwrap()),
        Some(0)
    );
    assert_eq!(
        prefix(
            "::1".parse().unwrap(),
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap()
        ),
        Some(128)
    );
    assert_eq!(
        prefix("192.0.2.1".parse().unwrap(), "255.0.255.0".parse().unwrap()),
        None
    );
    assert_eq!(
        prefix("::1".parse().unwrap(), "255.255.0.0".parse().unwrap()),
        None
    );
    let original = inventory(1);
    for end in 0..original.len() {
        assert!(interfaces(1, &original[..end]).is_err());
    }
    let mut extra = original.clone();
    extra.push(0);
    assert!(interfaces(1, &extra).is_err());
    let duplicate = [original.as_slice(), original.as_slice()].concat();
    assert!(interfaces(2, &duplicate).is_err());
    assert!(interfaces(65, &[]).is_err());
    assert!(interfaces(64, &vec![0; 32769]).is_err());
    let mut reserved = original;
    reserved[11] = 1;
    assert!(interfaces(1, &reserved).is_err());
    let mut bad = ip(Some("192.0.2.1".parse().unwrap()));
    bad[100] = 1;
    assert!(address(&bad).is_err());
    let mut unknown = vec![0; 128];
    unknown[..2].copy_from_slice(&999u16.to_be_bytes());
    unknown[2..9].copy_from_slice(b"PRIVATE");
    assert_eq!(address(&unknown).unwrap(), (None, true));
    for bytes in [
        &[][..],
        &[0, 0],
        &[0, 1],
        &[0, 0, 0, 0, 0xa1, 0xb2, 0xc3, 0xd4],
        &[0, 1, 0, 0, 0xd4, 0xc3, 0xb2, 0xa1],
    ] {
        assert!(auth(bytes).is_ok());
    }
    for bytes in [
        &[1, 0][..],
        &[0],
        &[0, 0, 1, 0, 0xa1, 0xb2, 0xc3, 0xd4],
        &[0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        assert!(auth(bytes).is_err());
    }
}
#[test]
fn selected_rpcap_connection_uses_null_profile_and_interface_list_only_never_open_or_capture() {
    for profile in [vec![], vec![0, 0], vec![0, 0, 0, 0, 0xd4, 0xc3, 0xb2, 0xa1]] {
        let rows = crate::native_transport_fixture::run("RPCAP", move |mut stream| {
            let mut request = [0; 16];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, AUTH);
            stream.write_all(&frame(0x88, 0, &profile)).unwrap();
            let mut request = [0; 8];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(&request, INTERFACES);
            for chunk in frame(0x82, 2, &inventory(2)).chunks(7) {
                stream.write_all(chunk).unwrap();
            }
            crate::native_transport_fixture::finish(stream);
        });
        let row = &rows[0];
        assert_eq!(row.status, "observed");
        assert_eq!(row.details["Advertised interface count"], ["2"]);
        assert!(crate::protocol_checks::validate(&rows));
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("RPCAP")
        );
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn null_denial_and_unsupported_protocol_or_capture_headers_never_trigger_credential_fallback_or_payload_allocation()
 {
    for mode in 0..5 {
        let rows = crate::native_transport_fixture::run("RPCAP", move |mut stream| {
            let mut request = [0; 16];
            stream.read_exact(&mut request).unwrap();
            match mode {
                0 => stream.write_all(&frame(1, 18, b"PRIVATE denied")).unwrap(),
                1 => stream.write_all(&frame(0x88, 0, &[1, 2])).unwrap(),
                2 => {
                    let mut packet = frame(7, 0, &[]);
                    packet[4..8].copy_from_slice(&u32::MAX.to_be_bytes());
                    stream.write_all(&packet).unwrap();
                }
                _ => {
                    stream.write_all(&frame(0x88, 0, &[])).unwrap();
                    let mut request = [0; 8];
                    stream.read_exact(&mut request).unwrap();
                    assert_eq!(&request, INTERFACES);
                    if mode == 3 {
                        stream
                            .write_all(&frame(1, 19, b"PRIVATE list denied"))
                            .unwrap();
                    } else {
                        let mut body = inventory(1);
                        body.pop();
                        stream.write_all(&frame(0x82, 1, &body)).unwrap();
                    }
                }
            }
            crate::native_transport_fixture::finish(stream);
        });
        let row = &rows[0];
        assert_eq!(row.status, "not_assessed");
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
        assert!(!row.details.contains_key("Advertised interface count"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(&rows));
        if mode >= 3 {
            assert!(row.details.contains_key("Null profile"));
        }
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
