// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::protocol_checks::ResultRow;
use std::net::UdpSocket;

const KEY: u16 = 0x1234;

fn encrypt_header(
    id: u16,
    total_len: u16,
    len: u16,
    total_packets: u16,
    packet_index: u16,
    key: u16,
    crc: u16,
) -> [u8; 20] {
    let mut decoded = [0u8; 20];
    decoded[0] = 1;
    decoded[1] = 2;
    decoded[6..8].copy_from_slice(&id.to_le_bytes());
    decoded[8..10].copy_from_slice(&total_len.to_le_bytes());
    decoded[10..12].copy_from_slice(&len.to_le_bytes());
    decoded[12..14].copy_from_slice(&total_packets.to_le_bytes());
    decoded[14..16].copy_from_slice(&packet_index.to_le_bytes());
    decoded[16..18].copy_from_slice(&key.to_le_bytes());
    decoded[18..20].copy_from_slice(&crc.to_le_bytes());
    let mut pre = [0u8; 20];
    pre[0] = decoded[0];
    pre[1] = decoded[1];
    for index in (2..19).step_by(2) {
        pre[index] = decoded[index + 1];
        pre[index + 1] = decoded[index];
    }
    let a1 = decoded[0];
    let mut a2 = decoded[1];
    let mut out = [0u8; 20];
    out[0] = pre[1];
    out[1] = pre[0];
    for (index, value) in pre.iter().enumerate().skip(2) {
        out[index] = value
            .wrapping_add(CRYPT_HEAD[a2 as usize])
            .wrapping_add(((index - 2) % 5) as u8);
        a2 = a2.wrapping_add(a1);
    }
    out
}

fn encrypt_data(plain: &[u8], key: u16) -> Vec<u8> {
    let a1 = (key & 0xff) as u8;
    if a1 == 0 {
        return plain.to_vec();
    }
    let mut a2 = (key >> 8) as u8;
    let mut out = Vec::with_capacity(plain.len());
    for (index, byte) in plain.iter().enumerate() {
        out.push(
            byte.wrapping_add(CRYPT_DATA[a2 as usize])
                .wrapping_add((index % 72) as u8),
        );
        a2 = a2.wrapping_add(a1);
    }
    out
}

fn status_packet(
    id: u16,
    total_len: u16,
    packet_index: u16,
    total_packets: u16,
    key: u16,
    plain: &[u8],
    crc: u16,
) -> Vec<u8> {
    let mut out = encrypt_header(
        id,
        total_len,
        plain.len() as u16,
        total_packets,
        packet_index,
        key,
        crc,
    )
    .to_vec();
    out.extend(encrypt_data(plain, key));
    out
}

fn single(plain: &[u8]) -> Vec<u8> {
    status_packet(
        PROBE_ID,
        plain.len() as u16,
        0,
        1,
        KEY,
        plain,
        checksum(plain),
    )
}

fn exchange(replies: Vec<Vec<u8>>, timeout: Duration) -> Vec<ResultRow> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut request = [0u8; 1024];
        let (size, peer) = socket.recv_from(&mut request).unwrap();
        assert_eq!(&request[..size], PROBE.as_slice());
        for reply in replies {
            socket.send_to(&reply, peer).unwrap();
        }
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        timeout,
        &mut || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

const ADVERTISEMENT: &[u8] = b"NAME: Hidden Server\nPHONETIC: Hidden\nCOMMENT: private comment\nAUTH: 1\nMAXCLIENTS: 100\nVOICECODEC: 3,Speex\nVOICEFORMAT: 32,32 KHz%2C 16 bit%2C 10 Qlty\nUPTIME: 3670\nPLATFORM: WIN32\nVERSION: 3.0.3.C\nCHANNELCOUNT: 1\nCHANNELFIELDS: CID,NAME\nCHANNEL: CID=1,NAME=Secret Room\nCLIENTCOUNT: 1\nCLIENTFIELDS: CID,NAME,SEC\nCLIENT: CID=1,NAME=PrivatePlayer,SEC=987654\n";

#[test]
fn public_advertisements_are_retained_while_channel_and_client_records_are_discarded() {
    let rows = exchange(vec![single(ADVERTISEMENT)], Duration::from_secs(1));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised server version"], ["3.0.3.C"]);
    assert_eq!(rows[0].details["Advertised platform"], ["WIN32"]);
    assert_eq!(rows[0].details["Advertised authentication"], ["pw"]);
    assert_eq!(rows[0].details["Advertised maximum clients"], ["100"]);
    assert_eq!(rows[0].details["Advertised channel count"], ["1"]);
    assert_eq!(rows[0].details["Advertised client count"], ["1"]);
    assert_eq!(rows[0].details["Advertised uptime"], ["1h:1m"]);
    let saved = serde_json::to_string(&rows).unwrap();
    for secret in [
        "Hidden Server",
        "Hidden",
        "private comment",
        "Secret Room",
        "PrivatePlayer",
        "987654",
    ] {
        assert!(!saved.contains(secret));
    }
}

#[test]
fn reassembly_accepts_out_of_order_packets_and_verifies_the_full_checksum() {
    let split = ADVERTISEMENT.len() / 2;
    let (first, second) = ADVERTISEMENT.split_at(split);
    let crc = checksum(ADVERTISEMENT);
    let total = ADVERTISEMENT.len() as u16;
    let packets = vec![
        status_packet(PROBE_ID, total, 1, 2, KEY, second, crc),
        status_packet(PROBE_ID, total, 0, 2, KEY, first, crc),
    ];
    let rows = exchange(packets, Duration::from_secs(1));
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised server version"], ["3.0.3.C"]);
}

#[test]
fn malformed_packet_state_checksum_and_bounds_are_not_assessed() {
    let version = b"VERSION: 3.0.3.C\n";
    let crc = checksum(version);
    let len = version.len() as u16;
    let valid = status_packet(PROBE_ID, len, 0, 1, KEY, version, crc);
    let mut trailing = valid.clone();
    trailing.push(0);
    let duplicate = status_packet(PROBE_ID, len, 0, 2, KEY, version, crc);
    let second = status_packet(PROBE_ID, len, 1, 2, KEY, version, crc);
    let inconsistent = vec![
        status_packet(PROBE_ID, len, 0, 2, KEY, version, crc),
        status_packet(PROBE_ID, len + 1, 1, 2, KEY, version, crc),
    ];
    let oversized = b"VERSION: 3.0.3.C\n";
    let oversized_packet =
        status_packet(PROBE_ID, 60001, 0, 1, KEY, oversized, checksum(oversized));
    let long_data = [b'A'; 493];
    let oversized_packet_data = status_packet(
        PROBE_ID,
        long_data.len() as u16,
        0,
        1,
        KEY,
        &long_data,
        checksum(&long_data),
    );
    for replies in [
        Vec::new(),
        vec![vec![0u8; 10]],
        vec![status_packet(0x1111, len, 0, 1, KEY, version, crc)],
        vec![status_packet(PROBE_ID, len, 0, 1, KEY, version, crc ^ 1)],
        vec![trailing],
        vec![duplicate.clone(), duplicate],
        vec![second.clone(), second],
        inconsistent,
        vec![oversized_packet],
        vec![oversized_packet_data],
        vec![status_packet(PROBE_ID, len * 2, 0, 2, KEY, version, crc)],
    ] {
        let rows = exchange(replies, Duration::from_millis(50));
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "not_assessed");
    }
}

#[test]
fn cancellation_and_non_unicast_destinations_never_send_a_datagram() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows[0].status, "not_assessed");
    let mut bytes = [0u8; 64];
    assert_eq!(
        socket.recv_from(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    for (address, tls) in [
        ("255.255.255.255:3784", false),
        ("239.1.2.3:3784", false),
        ("0.0.0.0:3784", false),
        ("127.0.0.1:3784", true),
    ] {
        let rows = run(
            Endpoint {
                address: address.parse().unwrap(),
                host: "localhost",
                interface: "",
                tls,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        assert_eq!(rows[0].status, "not_assessed");
    }
}

#[test]
fn udp_adapter_projects_the_status_advertisement_into_consistent_records() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut request = [0u8; 1024];
        let (size, peer) = socket.recv_from(&mut request).unwrap();
        assert_eq!(&request[..size], PROBE.as_slice());
        socket
            .send_to(&single(b"VERSION: 3.0.3.C\nPLATFORM: WIN32\n"), peer)
            .unwrap();
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(250),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert_eq!(observation.protocol, "Ventrilo status advertisement");
    assert!(
        observation
            .records
            .iter()
            .any(|record| record.name == "Advertised server version")
    );
}
