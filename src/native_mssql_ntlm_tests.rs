// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::{io::Write, net::TcpStream};
const SERVER: &[u8] = &[0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 15, 0, 16, 0, 0, 0, 2];
fn receive(socket: &mut TcpStream, kind: u8) -> Vec<u8> {
    let header = bytes(socket, 8);
    assert_eq!(header[0], kind);
    assert_eq!(header[1], 1);
    assert_eq!(&header[4..], &[0, 0, 1, 0]);
    let size = usize::from(u16::from_be_bytes([header[2], header[3]]));
    assert!((8..=4096).contains(&size));
    bytes(socket, size - 8)
}
fn response(socket: &mut TcpStream, body: &[u8], segmented: bool) {
    if segmented {
        let at = body.len() / 2;
        let mut first = frame(4, &body[..at]);
        first[1] = 0;
        first[4..6].copy_from_slice(&47u16.to_be_bytes());
        first[6] = 255;
        first[7] = 17;
        socket.write_all(&first).unwrap();
        let mut last = frame(4, &body[at..]);
        last[4..6].copy_from_slice(&47u16.to_be_bytes());
        last[6] = 0;
        socket.write_all(&last).unwrap();
    } else {
        socket.write_all(&frame(4, body)).unwrap();
    }
}
fn negotiate(socket: &mut TcpStream) {
    let body = receive(socket, 0x10);
    assert_eq!(body.len(), 126);
    assert_eq!(&body[..4], &126u32.to_le_bytes());
    assert_eq!(&body[4..8], &[4, 0, 0, 0x74]);
    assert_eq!(&body[8..12], &4096u32.to_le_bytes());
    assert_eq!(&body[12..24], &[0; 12]);
    assert_eq!(&body[24..28], &[0x10, 0x80, 0, 0]);
    assert_eq!(&body[28..36], &[0; 8]);
    for at in [36, 40, 44, 48, 52, 60, 64, 68, 82, 86] {
        assert_eq!(u16::from_le_bytes(body[at..at + 2].try_into().unwrap()), 94);
        assert_eq!(&body[at + 2..at + 4], &[0, 0]);
    }
    assert_eq!(&body[56..60], &[0; 4]);
    assert_eq!(&body[72..78], &[0; 6]);
    assert_eq!(&body[78..82], &[94, 0, 32, 0]);
    assert_eq!(&body[90..94], &[0; 4]);
    assert_eq!(&body[94..102], b"NTLMSSP\0");
    assert_eq!(&body[102..106], &1u32.to_le_bytes());
    let flags = u32::from_le_bytes(body[106..110].try_into().unwrap());
    assert_eq!(flags & 0x02003000, 0); // No OS Version, domain or workstation supplied.
    assert_eq!(&body[110..118], &[0, 0, 0, 0, 32, 0, 0, 0]);
    assert_eq!(&body[118..126], &[0, 0, 0, 0, 32, 0, 0, 0]);
}
fn token() -> Vec<u8> {
    let value = crate::native_ntlm::fixture();
    let mut bytes = vec![0xed];
    bytes.extend((value.len() as u16).to_le_bytes());
    bytes.extend(value);
    bytes
}
fn rejection() -> Vec<u8> {
    let mut value = 18456u32.to_le_bytes().to_vec();
    value.extend([1, 14]);
    for (index, text) in [
        "PRIVATE failed login",
        "PRIVATE server",
        "PRIVATE procedure",
    ]
    .into_iter()
    .enumerate()
    {
        let chars = text.encode_utf16().collect::<Vec<_>>();
        if index == 0 {
            value.extend((chars.len() as u16).to_le_bytes());
        } else {
            value.push(chars.len() as u8);
        }
        value.extend(chars.into_iter().flat_map(u16::to_le_bytes));
    }
    value.extend(1u32.to_le_bytes());
    let mut bytes = vec![0xaa];
    bytes.extend((value.len() as u16).to_le_bytes());
    bytes.extend(value);
    bytes.extend([0xfd, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    bytes
}
#[test]
fn same_socket_prelogin_and_one_type1_return_metadata_without_a_type3_or_sql_request() {
    for mode in 0..5 {
        let rows = fixture("MSSQL", move |mut socket| {
            let first = receive(&mut socket, 0x12);
            assert_eq!(
                first,
                [0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 1, 0, 0, 0, 0, 0, 2]
            );
            let mut server = SERVER.to_vec();
            if mode == 1 {
                server[17] = 3;
            }
            response(&mut socket, &server, true);
            if mode == 1 {
                finish(socket);
                return;
            }
            negotiate(&mut socket);
            if mode == 2 {
                response(&mut socket, &rejection(), true);
            } else if mode == 3 {
                let mut invalid = token();
                invalid.push(0);
                response(&mut socket, &invalid, false);
            } else if mode == 4 {
                let mut header = frame(4, &[0; 8]);
                header[1] = 2;
                socket.write_all(&header[..8]).unwrap();
            } else {
                response(&mut socket, &token(), true);
            }
            finish(socket);
        });
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.id, "native-mssql-ntlm-info");
        assert_eq!(
            row.status,
            if mode == 0 {
                "observed"
            } else {
                "not_assessed"
            }
        );
        assert!(row.details["Pre-login version advertisement"][0].starts_with("15.0.4096"));
        if mode == 0 {
            assert_eq!(row.details["NetBIOS computer name"], ["DC01"]);
            assert_eq!(
                crate::native_inventory::confirmed_protocol(&rows),
                Some("MSSQL")
            );
        }
        if mode == 2 {
            assert_eq!(row.details["LOGIN7 error number advertisement"], ["18456"]);
        }
        let json = serde_json::to_string(row).unwrap();
        assert!(!json.contains("SECRET12"));
        assert!(!json.contains("PRIVATE"));
    }
}
#[test]
fn prelogin_option_tables_reject_overlap_duplicates_wrong_lengths_and_unoffered_profiles() {
    assert!(prelogin(SERVER).unwrap().1);
    for end in 0..SERVER.len() {
        assert!(prelogin(&SERVER[..end]).is_err());
    }
    for (at, value) in [(0, 1), (5, 0), (2, 0), (7, 11), (9, 2), (10, 0), (17, 4)] {
        let mut body = SERVER.to_vec();
        body[at] = value;
        assert!(prelogin(&body).is_err(), "bad byte {at}");
    }
    for encryption in 0..=3 {
        let mut body = SERVER.to_vec();
        body[17] = encryption;
        assert_eq!(prelogin(&body).unwrap().1, encryption == 2);
    }
    // Unsolicited mandatory federated authentication never triggers an SSPI fallback.
    let federated = [
        0, 0, 16, 0, 6, 1, 0, 22, 0, 1, 6, 0, 23, 0, 1, 255, 15, 0, 0, 1, 0, 0, 2, 1,
    ];
    assert!(!prelogin(&federated).unwrap().1);
}
#[test]
fn challenge_frames_require_complete_sspi_and_error_text_is_never_retained() {
    let valid = token();
    assert!(matches!(challenge(&valid), Ok(Reply::Challenge(_))));
    for end in 0..valid.len() {
        assert!(challenge(&valid[..end]).is_err());
    }
    let denied = rejection();
    assert!(matches!(challenge(&denied), Ok(Reply::Rejection(18456))));
    let declared = u16::from_le_bytes(denied[1..3].try_into().unwrap()) as usize;
    for end in 0..denied.len() {
        if end != 3 + declared {
            assert!(challenge(&denied[..end]).is_err());
        }
    }
    let mut bad = denied.clone();
    bad[3 + 8..3 + 10].copy_from_slice(&0xd800u16.to_le_bytes());
    assert!(challenge(&bad).is_err());
    let mut wrong_type = valid;
    wrong_type[0] = 0xe3;
    assert!(challenge(&wrong_type).is_err());
}
#[test]
fn unsupported_message_headers_and_assembly_limits_stop_before_large_or_unexpected_reads() {
    for mode in 0..4 {
        let rows = fixture("TDS", move |mut socket| {
            receive(&mut socket, 0x12);
            if mode == 3 {
                for _ in 0..8 {
                    socket.write_all(&[4, 0, 0, 8, 0, 0, 1, 0]).unwrap();
                }
            } else {
                let header = match mode {
                    0 => [0x12, 1, 0, 8, 0, 0, 1, 0],
                    1 => [4, 1, 255, 255, 0, 0, 1, 0],
                    _ => [4, 1, 0, 7, 0, 0, 1, 0],
                };
                socket.write_all(&header).unwrap();
            }
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert!(!rows[0].details.contains_key("NetBIOS computer name"));
    }
}
#[test]
fn cancellation_and_non_unicast_candidates_never_open_an_ntlm_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "selected.invalid",
        interface: "",
        tls: false,
    };
    assert!(matches!(
        super::run(endpoint, Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        super::run(
            Endpoint {
                address: "239.1.2.3:1433".parse().unwrap(),
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || panic!("must reject before connection")
        ),
        Err(Error::InvalidResponse)
    ));
    assert!(listener.accept().is_err());
}
