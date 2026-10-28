// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{net::UdpSocket, time::Duration};

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "127.0.0.1",
        interface: "",
        tls: false,
    }
}

fn host_announcement(name: &str, server_type: u32) -> Vec<u8> {
    // MS-BRWS HostAnnouncement layout.
    let mut body = vec![OP_HOST_ANNOUNCEMENT, 0];
    body.extend(0u32.to_le_bytes()); // period
    let mut oem = [0u8; 16];
    let bytes = name.as_bytes();
    oem[..bytes.len().min(15)].copy_from_slice(&bytes[..bytes.len().min(15)]);
    body.extend(oem);
    body.extend([5u8, 2]); // version major/minor
    body.extend(server_type.to_le_bytes());
    body
}

fn backup_list_response(names: &[&str]) -> Vec<u8> {
    let mut body = vec![OP_GET_BACKUP_LIST_RESPONSE, names.len() as u8];
    body.extend(0x11223344u32.to_le_bytes());
    for name in names {
        body.extend(name.as_bytes());
        body.push(0);
    }
    body
}

#[test]
fn fixture_host_and_backup_advertisements_parse() {
    let host = parse_browser_advertisement(&host_announcement("WINBOX", 0x00051003)).unwrap();
    assert!(host[0].contains("name=WINBOX"));
    assert!(host[0].contains("0x00051003"));
    let backups = parse_browser_advertisement(&backup_list_response(&["BRW1", "BRW2"])).unwrap();
    assert_eq!(backups.len(), 2);
    assert!(backups[0].contains("BRW1"));
    assert!(parse_browser_advertisement(&[0xff]).is_err());
    assert!(parse_browser_advertisement(&host_announcement("", 1)).is_err());
}

#[test]
fn request_targets_mailslot_browse() {
    let packet = build_get_backup_list_request("CUMO").unwrap();
    assert_eq!(packet[0], 0x11);
    assert!(packet.windows(16).any(|w| w == b"\\MAILSLOT\\BROWSE"));
    assert!(packet.contains(&OP_GET_BACKUP_LIST_REQUEST));
    assert!(build_get_backup_list_request("").is_err());
}

#[test]
fn port_gates_send_no_packet() {
    for port in [0u16, 137, 445] {
        let rows = probe_on(
            endpoint(format!("127.0.0.1:{port}").parse().unwrap()),
            Duration::from_millis(20),
            &mut || true,
        );
        assert_eq!(rows[0].status, "not_assessed");
        assert!(crate::protocol_checks::validate(&rows));
    }
}

#[test]
fn live_fixture_peer_observes_backup_browsers() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_millis(300)))
            .unwrap();
        let mut buf = [0u8; 512];
        let (n, peer) = socket.recv_from(&mut buf).unwrap();
        assert!(n > 80);
        assert!(buf[..n].windows(16).any(|w| w == b"\\MAILSLOT\\BROWSE"));
        socket
            .send_to(&backup_list_response(&["MBRWS"]), peer)
            .unwrap();
    });
    let entries = exchange(endpoint(address), Duration::from_millis(300), &mut || true).unwrap();
    assert_eq!(entries, ["backup_browser=MBRWS"]);
    let row = observed(entries);
    assert_eq!(row.status, "observed");
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn cancel_returns_no_rows() {
    assert!(
        probe_on(
            endpoint("127.0.0.1:138".parse().unwrap()),
            Duration::from_millis(20),
            &mut || false
        )
        .is_empty()
    );
}
