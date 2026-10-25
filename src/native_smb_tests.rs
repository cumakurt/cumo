// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
#[test]
fn compatibility_request_preserves_capabilities_guid_and_start_time_boundaries() {
    let request = compatibility_request([0x5a; 16]);
    assert_eq!(u32::from_be_bytes(request[..4].try_into().unwrap()), 108);
    let packet = &request[4..];
    assert_eq!(word(packet, 64).unwrap(), 36);
    assert_eq!(word(packet, 66).unwrap(), 4);
    assert_eq!(dword(packet, 72).unwrap(), 0);
    assert_eq!(&packet[76..92], &[0x5a; 16]);
    assert_eq!(&packet[92..100], &[0; 8]);
    assert_eq!(&packet[100..], &[2, 2, 16, 2, 0, 3, 2, 3]);
}
fn response(dialect: u16) -> Vec<u8> {
    let mut packet = vec![0; 128];
    packet[..4].copy_from_slice(b"\xfeSMB");
    packet[4..6].copy_from_slice(&64u16.to_le_bytes());
    packet[16] = 1;
    packet[64..66].copy_from_slice(&65u16.to_le_bytes());
    packet[66..68].copy_from_slice(&3u16.to_le_bytes());
    packet[68..70].copy_from_slice(&dialect.to_le_bytes());
    packet[88..92].copy_from_slice(&0x8000007fu32.to_le_bytes());
    for at in [92, 96, 100] {
        packet[at..at + 4].copy_from_slice(&65536u32.to_le_bytes());
    }
    packet[104..112]
        .copy_from_slice(&((11_644_473_600u64 + 1_700_000_000) * 10_000_000).to_le_bytes());
    packet[112..120]
        .copy_from_slice(&((11_644_473_600u64 + 1_699_999_000) * 10_000_000).to_le_bytes());
    if dialect == 0x0311 {
        packet[70..72].copy_from_slice(&2u16.to_le_bytes());
        packet[124..128].copy_from_slice(&128u32.to_le_bytes());
        packet.extend([1, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0]);
        packet.extend([2, 0, 4, 0, 0, 0, 0, 0, 1, 0, 2, 0]);
    }
    packet
}
fn fixture(mut change: impl FnMut(u16, &mut Vec<u8>) + Send + 'static) -> Vec<ResultRow> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut guids = std::collections::BTreeSet::new();
        for (dialect, _) in DIALECTS {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut header = [0; 4];
            socket.read_exact(&mut header).unwrap();
            assert_eq!(header[0], 0);
            let mut request = vec![0; u32::from_be_bytes(header) as usize];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(word(&request, 12).unwrap(), 0); // NEGOTIATE only.
            assert_eq!(word(&request, 66).unwrap(), 1);
            assert_eq!(word(&request, 100).unwrap(), dialect);
            assert!(guids.insert(request[76..92].to_vec()));
            assert_eq!(request.len(), if dialect == 0x0311 { 166 } else { 102 });
            if dialect == 0x0311 {
                assert_eq!(dword(&request, 92).unwrap(), 104);
                assert_eq!(word(&request, 96).unwrap(), 2);
                assert_eq!(
                    &request[104..118],
                    &[1, 0, 38, 0, 0, 0, 0, 0, 1, 0, 32, 0, 1, 0]
                );
                assert_eq!(&request[152..], &[2, 0, 6, 0, 0, 0, 0, 0, 2, 0, 1, 0, 2, 0]);
            }
            let mut packet = response(dialect);
            change(dialect, &mut packet);
            socket
                .write_all(&(packet.len() as u32).to_be_bytes())
                .unwrap();
            socket.write_all(&packet).unwrap();
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0); // No session setup.
        }
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "SMB",
        Duration::from_secs(1),
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}
#[test]
fn smb_matrix_uses_five_connections_and_preserves_capabilities_clocks_and_signing() {
    let rows = fixture(|dialect, packet| {
        if dialect == 0x0210 {
            packet[66] = 1;
        }
    });
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().all(|row| row.status == "observed"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("SMB")
    );
    assert!(rows[0].details["SMB 3.1.1"][0].contains("0x8000007f"));
    assert!(
        rows[0].details["SMB 3.1.1"]
            .iter()
            .any(|s| s.contains("SHA-512"))
    );
    assert!(rows[1].details["SMB 2.1"][0].contains("not required"));
    assert!(
        rows[2].details["SMB 3.0"]
            .iter()
            .any(|s| s.contains("uptime seconds: 1000"))
    );
    assert!(rows.iter().all(|row| row.severity == "info"));
}
#[test]
fn smb_reply_requires_complete_correlated_headers_and_offered_contexts() {
    for dialect in [0x0202, 0x0311] {
        let packet = response(dialect);
        for size in 0..packet.len() {
            assert!(parse(&packet[..size], dialect).is_err());
        }
        for at in [0, 4, 12, 16, 20, 24, 36, 40, 64, 68, 66] {
            let mut invalid = packet.clone();
            invalid[at] ^= 0xff;
            assert!(parse(&invalid, dialect).is_err(), "offset {at}");
        }
    }
    let mut packet = response(0x0311);
    packet[128] = 2; // Duplicate encryption, missing preauth.
    assert!(parse(&packet, 0x0311).is_err());
    let mut packet = response(0x0311);
    packet[142] = 1; // Invalid nonzero context padding.
    assert!(parse(&packet, 0x0311).is_err());
    let mut packet = response(0x0311);
    packet[154] = 3; // Unoffered cipher.
    assert!(parse(&packet, 0x0311).is_err());
}
#[test]
fn smb_matrix_keeps_explicit_rejections_and_incomplete_dialects_separate() {
    let rows = fixture(|dialect, packet| {
        if dialect == 0x0202 {
            packet.truncate(72);
            packet[8..12].copy_from_slice(&0xc00000bbu32.to_le_bytes());
            packet[64..66].copy_from_slice(&9u16.to_le_bytes());
            packet[66..72].fill(0);
        } else if dialect == 0x0311 {
            packet.truncate(130);
        } else {
            packet[104..120].fill(0);
        }
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[2].status, "not_assessed");
    assert!(!rows[0].details.contains_key("SMB 2.0.2"));
    assert!(!rows[0].details.contains_key("SMB 3.1.1"));
    assert!(rows[0].details["Dialect assessment"][0].contains("0xc00000bb"));
}
#[test]
fn smb_zero_future_or_inverted_clocks_do_not_establish_patch_state() {
    assert_eq!(clock(0), None);
    assert_eq!(clock(u64::MAX), None);
    let rows = fixture(|_, packet| {
        packet[112..120]
            .copy_from_slice(&((11_644_473_600u64 + 1_700_001_000) * 10_000_000).to_le_bytes());
    });
    assert!(rows[2].details["SMB 3.0"][2].contains("start is after"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("CVE-"));
}
#[test]
fn cancelled_smb_and_netbios_session_endpoints_are_explicitly_unassessed() {
    for port in [1, 139] {
        let rows = run(
            Endpoint {
                address: format!("127.0.0.1:{port}").parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || false,
        );
        assert!(rows.iter().all(|row| row.status == "not_assessed"));
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    }
}
