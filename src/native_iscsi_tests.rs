// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
const TARGETS:&[u8]=b"TargetName=iqn.2020-01.invalid.cumo:disk0\0TargetAddress=192.0.2.5:3260,1\0TargetAddress=[2001:db8::5]:3260,2\0TargetName=eui.0011223344556677\0";
fn frame(opcode: u8, flags: u8, tag: u32, stat: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 48];
    bytes[0] = opcode;
    bytes[1] = flags;
    let length = (body.len() as u32).to_be_bytes();
    bytes[5..8].copy_from_slice(&length[1..]);
    bytes[16..20].copy_from_slice(&tag.to_be_bytes());
    bytes[24..28].copy_from_slice(&stat.to_be_bytes());
    bytes[28..32].copy_from_slice(&1u32.to_be_bytes());
    bytes[32..36].copy_from_slice(&42u32.to_be_bytes());
    bytes.extend(body);
    bytes.resize((bytes.len() + 3) & !3, 0);
    bytes
}
fn request(
    stream: &mut std::net::TcpStream,
    opcode: u8,
    tag: Option<u32>,
    stat: u32,
) -> (Vec<u8>, Vec<u8>) {
    let mut header = vec![0; 48];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[0], opcode);
    assert_eq!(header[4], 0);
    if let Some(tag) = tag {
        assert_eq!(word(&header, 16).unwrap(), tag);
    }
    assert_eq!(word(&header, 24).unwrap(), 1);
    assert_eq!(word(&header, 28).unwrap(), stat);
    let length = u32::from_be_bytes([0, header[5], header[6], header[7]]) as usize;
    assert!(length <= 8192);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    let mut padding = vec![0; (4 - length % 4) % 4];
    stream.read_exact(&mut padding).unwrap();
    assert!(padding.iter().all(|byte| *byte == 0));
    (header, body)
}
fn login_response(request: &[u8], flags: u8, stat: u32, handle: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = frame(0x23, flags, word(request, 16).unwrap(), stat, body);
    bytes[8..14].copy_from_slice(&request[8..14]);
    bytes[14..16].copy_from_slice(&handle.to_be_bytes());
    bytes
}
#[test]
fn target_tables_preserve_associations_without_inferring_default_portals_or_normal_access() {
    let details = targets(TARGETS).unwrap();
    assert_eq!(details["Advertised target count"], ["2"]);
    assert_eq!(details["Advertised target addresses"].len(), 3);
    assert!(details["Advertised target addresses"][0].starts_with("#1 "));
    assert!(details["Advertised target addresses"][2].starts_with("#2 no address supplied"));
    assert_eq!(targets(&[]).unwrap()["Advertised target count"], ["0"]);
    for invalid in [
        b"TargetAddress=192.0.2.1:3260,1\0".as_slice(),
        b"TargetName=PRIVATE\0",
        b"TargetName=iqn.2020-01.invalid.cumo:a\0TargetName=iqn.2020-01.invalid.cumo:a\0",
        b"TargetName=iqn.2020-01.invalid.cumo:a\0TargetAddress=http://PRIVATE/\0",
        b"SendTargets=Reject\0",
        b"TargetName=iqn.2020-01.invalid.cumo:a",
    ] {
        assert!(targets(invalid).is_err());
    }
    for invalid in [
        "iqn.2020-00.invalid.cumo:x",
        "iqn.2020-13.invalid.cumo:x",
        "iqn.2020-01.invalid.cumo:UPPER",
        "eui.0",
        "naa.xxxxxxxxxxxxxxxx",
    ] {
        assert!(!valid_name(invalid));
    }
    let many = (0..32)
        .map(|i| format!("TargetName=iqn.2020-01.invalid.cumo:volume{i}\0"))
        .collect::<String>();
    let details = targets(many.as_bytes()).unwrap();
    assert_eq!(details["Advertised target count"], ["32"]);
    assert_eq!(details["Advertised target names"].len(), 16);
    assert!(matches!(
        targets(format!("{many}TargetName=iqn.2020-01.invalid.cumo:last\0").as_bytes()),
        Err(Error::ByteLimit)
    ));
    assert!(parameters(b"HeaderDigest=None\0HeaderDigest=None\0").is_err());
    assert!(parameters(b"key=PRIVATE\nvalue\0").is_err());
    assert!(address("[2001:db8::1]:3260,0").is_ok());
    assert!(address("storage.invalid:3260,1").is_ok());
    assert!(address("user@PRIVATE:3260,1").is_err());
}
#[test]
fn discovery_login_text_and_logout_use_one_socket_without_scsi_or_normal_target_login() {
    for mode in 0..9 {
        let rows = crate::native_transport_fixture::run("iSCSI", move |mut stream| {
            let (first, security) = request(&mut stream, 0x43, None, 0);
            let tag = word(&first, 16).unwrap();
            assert_eq!(first[1], 0x81);
            assert_eq!(first[2..4], [0; 2]);
            assert_eq!(first[8] >> 6, 2);
            assert_eq!(&first[14..16], &[0; 2]);
            assert_eq!(&first[20..24], &[0; 4]);
            let fields = parameters(&security).unwrap();
            assert_eq!(fields.get("SessionType"), Some(&"Discovery"));
            assert_eq!(fields.get("AuthMethod"), Some(&"None"));
            assert_eq!(fields.len(), 3);
            assert!(fields["InitiatorName"].starts_with("iqn.2026-10.invalid.cumo:discovery-"));
            let mut reply = login_response(
                &first,
                0x81,
                100,
                0,
                if mode == 2 {
                    b"AuthMethod=CHAP\0CHAP_C=PRIVATE\0"
                } else {
                    b"AuthMethod=None\0TargetAlias=PRIVATE\0"
                },
            );
            if mode == 1 {
                reply[36] = 2;
                reply[37] = 5;
                reply[3] = 1;
            }
            stream.write_all(&reply).unwrap();
            if mode == 1 || mode == 2 {
                crate::native_transport_fixture::finish(stream);
                return;
            }
            let (second, operational) = request(&mut stream, 0x43, Some(tag), 101);
            assert_eq!(second[1], 0x87);
            assert_eq!(&second[8..14], &first[8..14]);
            assert_eq!(&second[14..16], &[0; 2]);
            let fields = parameters(&operational).unwrap();
            assert_eq!(fields.get("HeaderDigest"), Some(&"None"));
            assert_eq!(fields.get("DataDigest"), Some(&"None"));
            assert_eq!(fields.get("MaxRecvDataSegmentLength"), Some(&"8192"));
            let mut reply = login_response(
                &first,
                0x87,
                101,
                25,
                if mode == 8 {
                    b"HeaderDigest=CRC32C\0DataDigest=None\0"
                } else {
                    b"HeaderDigest=None\0DataDigest=None\0"
                },
            );
            if mode == 3 {
                reply[36] = 3;
                reply[37] = 0;
            }
            stream.write_all(&reply).unwrap();
            if mode == 3 || mode == 8 {
                crate::native_transport_fixture::finish(stream);
                return;
            }
            let (text, body) = request(&mut stream, 0x44, Some(tag.wrapping_add(1)), 102);
            assert_eq!(text[1], 0x80);
            assert_eq!(&text[8..16], &[0; 8]);
            assert_eq!(&text[20..24], &[255; 4]);
            assert_eq!(body, b"SendTargets=All\0");
            let mut reply = frame(
                0x24,
                0x80,
                tag.wrapping_add(1),
                102,
                if mode == 5 {
                    b"TargetName=iqn.2020-01.invalid.cumo:a\0TargetAddress=PRIVATE\0"
                } else {
                    TARGETS
                },
            );
            reply[20..24].copy_from_slice(&0x12345678u32.to_be_bytes());
            if mode == 4 {
                reply[16] ^= 1;
            }
            if mode == 6 {
                reply[1] = 0xc0;
            }
            stream.write_all(&reply).unwrap();
            let (logout, body) = request(
                &mut stream,
                0x46,
                Some(tag.wrapping_add(2)),
                if mode == 4 || mode == 6 { 102 } else { 103 },
            );
            assert_eq!(logout[1], 0x80);
            assert_eq!(&logout[8..16], &[0; 8]);
            assert!(body.is_empty());
            let mut reply = frame(
                0x26,
                0x80,
                tag.wrapping_add(2),
                if mode == 6 { 102 } else { 103 },
                &[],
            );
            reply[40..42].copy_from_slice(&2u16.to_be_bytes());
            if mode == 7 {
                reply[16] ^= 1;
            }
            stream.write_all(&reply).unwrap();
            crate::native_transport_fixture::finish(stream);
        });
        let row = &rows[0];
        assert_eq!(row.id, "native-iscsi-discovery");
        assert_eq!(
            row.status,
            if mode == 0 || mode == 7 {
                "observed"
            } else {
                "not_assessed"
            }
        );
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
        if mode == 0 || mode == 7 {
            assert_eq!(row.details["Advertised target count"], ["2"]);
        } else {
            assert!(!row.details.contains_key("Advertised target count"));
        }
        if mode == 1 {
            assert!(row.details["Security-stage status"][0].contains("0x0205"));
        }
        if matches!(mode, 4 | 7) {
            assert!(row.details["Cleanup"][0].starts_with("Logout not assessed:"));
        }
        if matches!(mode, 0 | 5 | 6) {
            assert!(row.details["Cleanup"][0].contains("acknowledged"));
        }
    }
}
#[test]
fn login_echo_status_sequences_and_command_windows_are_correlated_before_profile_transition() {
    let mut state = State {
        isid: [0x80, 1, 2, 3, 4, 5],
        tag: 9,
        stat: None,
        version: None,
    };
    let request = state.login(0x81, b"AuthMethod=None\0");
    let bytes = login_response(&request, 0x81, u32::MAX, 0, b"AuthMethod=None\0");
    let response = Response {
        header: bytes[..48].to_vec(),
        body: bytes[48..].to_vec(),
    };
    assert_eq!(state.login_reply(&response, 0x81, false).unwrap(), 0);
    assert_eq!(state.stat, Some(0));
    for at in [3usize, 8, 16, 20, 38] {
        let mut state = State {
            isid: [0x80, 1, 2, 3, 4, 5],
            tag: 9,
            stat: None,
            version: None,
        };
        let mut h = response.header.clone();
        h[at] ^= 1;
        assert!(
            state
                .login_reply(
                    &Response {
                        header: h,
                        body: vec![]
                    },
                    0x81,
                    false
                )
                .is_err()
        );
    }
    let mut h = response.header.clone();
    h[28..32].copy_from_slice(&2u32.to_be_bytes());
    assert!(window(&h).is_err());
    h[28..32].copy_from_slice(&1u32.to_be_bytes());
    h[32..36].copy_from_slice(&0u32.to_be_bytes());
    window(&h).unwrap();
    h[32..36].copy_from_slice(&0x80000001u32.to_be_bytes());
    assert!(window(&h).is_err());
}
#[test]
fn oversized_or_unexpected_pdus_and_cancellation_never_request_data_or_infer_an_empty_inventory() {
    for mode in 0..3 {
        let rows = crate::native_transport_fixture::run("iSCSI", move |mut stream| {
            let (first, _) = request(&mut stream, 0x43, None, 0);
            let mut reply = login_response(&first, 0x81, 0, 0, &[]);
            match mode {
                0 => reply[4] = 1,
                1 => reply[5..8].fill(255),
                _ => reply[0] = 0x25,
            };
            stream.write_all(&reply[..48]).unwrap();
            crate::native_transport_fixture::finish(stream);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert!(!rows[0].details.contains_key("Advertised target count"));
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

#[test]
fn login_and_sendtargets_continuations_assemble_partial_keys_before_interpreting_them() {
    for partial in [false, true] {
        let rows = crate::native_transport_fixture::run("iSCSI", move |mut stream| {
            let (first, _) = request(&mut stream, 0x43, None, 0);
            let tag = word(&first, 16).unwrap();
            // Security text is split in the middle of a value; C=1 carries no transition.
            stream
                .write_all(&login_response(&first, 0x40, 10, 0, b"AuthMethod=No"))
                .unwrap();
            let (ack, body) = request(&mut stream, 0x43, Some(tag), 11);
            assert_eq!(ack[1], 0);
            assert!(body.is_empty());
            stream
                .write_all(&login_response(&first, 0, 11, 0, b"ne\0"))
                .unwrap();
            let (transition, body) = request(&mut stream, 0x43, Some(tag), 12);
            assert_eq!(transition[1], 0x81);
            assert!(body.is_empty());
            stream
                .write_all(&login_response(&first, 0x81, 12, 0, &[]))
                .unwrap();
            let (operational, body) = request(&mut stream, 0x43, Some(tag), 13);
            assert_eq!(operational[1], 0x87);
            assert_eq!(parameters(&body).unwrap()["HeaderDigest"], "None");
            stream
                .write_all(&login_response(
                    &first,
                    0x44,
                    13,
                    0,
                    b"HeaderDigest=None\0DataDig",
                ))
                .unwrap();
            let (ack, body) = request(&mut stream, 0x43, Some(tag), 14);
            assert_eq!(ack[1], 4);
            assert!(body.is_empty());
            stream
                .write_all(&login_response(&first, 0x87, 14, 7, b"est=None\0"))
                .unwrap();
            let (_, body) = request(&mut stream, 0x44, Some(tag + 1), 15);
            assert_eq!(body, b"SendTargets=All\0");
            let split = if partial {
                13
            } else {
                TARGETS.iter().position(|b| *b == 0).unwrap() + 1
            };
            let mut reply = frame(
                0x24,
                if partial { 0x40 } else { 0 },
                tag + 1,
                15,
                &TARGETS[..split],
            );
            reply[20..24].copy_from_slice(&17u32.to_be_bytes());
            stream.write_all(&reply).unwrap();
            let (ack, body) = request(&mut stream, 0x44, Some(tag + 1), 16);
            assert_eq!(ack[1], 0x80);
            assert_eq!(word(&ack, 20).unwrap(), 17);
            assert!(body.is_empty());
            let mut reply = frame(0x24, 0x80, tag + 1, 16, &TARGETS[split..]);
            reply[20..24].fill(255);
            stream.write_all(&reply).unwrap();
            let (_, body) = request(&mut stream, 0x46, Some(tag + 2), 17);
            assert!(body.is_empty());
            stream
                .write_all(&frame(0x26, 0x80, tag + 2, 17, &[]))
                .unwrap();
            crate::native_transport_fixture::finish(stream);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[0].details["Advertised target count"], ["2"]);
        assert!(rows[0].details["Cleanup"][0].contains("acknowledged"));
    }
}

#[test]
fn login_continuation_bounds_and_illegal_flag_transitions_do_not_advance_to_discovery() {
    for mode in 0..4 {
        let rows = crate::native_transport_fixture::run("iSCSI", move |mut stream| {
            let (first, _) = request(&mut stream, 0x43, None, 0);
            let tag = word(&first, 16).unwrap();
            if mode < 3 {
                let flags = [0xc1, 0x44, 0x82][mode];
                stream
                    .write_all(&login_response(&first, flags, 0, 0, b"AuthMethod=None\0"))
                    .unwrap();
            } else {
                for index in 0..8 {
                    stream
                        .write_all(&login_response(&first, 0x40, index, 0, b"x"))
                        .unwrap();
                    if index < 7 {
                        let (ack, body) = request(&mut stream, 0x43, Some(tag), index + 1);
                        assert_eq!(ack[1], 0);
                        assert!(body.is_empty());
                    }
                }
            }
            crate::native_transport_fixture::finish(stream);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert!(!rows[0].details.contains_key("Discovery login"));
    }
}
