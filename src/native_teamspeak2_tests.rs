use super::*;
use std::{net::UdpSocket, time::Instant};
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
fn seal(bytes: &mut [u8]) {
    let crc = checksum(bytes);
    bytes[16..20].copy_from_slice(&crc.to_le_bytes());
}
fn reply() -> Vec<u8> {
    let mut b = vec![0; 436];
    b[..4].copy_from_slice(&[0xf4, 0xbe, 4, 0]);
    b[8..12].copy_from_slice(&0x1234u32.to_le_bytes());
    b[12..16].copy_from_slice(&2u32.to_le_bytes());
    b[20] = 7;
    b[21..28].copy_from_slice(b"fixture");
    b[50] = 5;
    b[51..56].copy_from_slice(b"Linux");
    for (at, v) in [(80, 2u16), (82, 0), (84, 23), (86, 19)] {
        b[at..at + 2].copy_from_slice(&v.to_le_bytes());
    }
    seal(&mut b);
    b
}
#[test]
fn checksum_uses_the_standard_crc32_polynomial() {
    assert_eq!(checksum(b"123456789"), 0xcbf43926);
    let mut b = reply();
    let before = checksum(&b);
    b[16..20].fill(0xab);
    assert_eq!(checksum(&b), before);
}
#[test]
fn anonymous_request_contains_no_account_or_password() {
    let b = login();
    assert_eq!(b.len(), 180);
    assert_eq!(&b[..4], &[0xf4, 0xbe, 3, 0]);
    assert_eq!(&b[88..90], &[0, 1]);
    assert!(b[90..150].iter().all(|v| *v == 0));
    assert_eq!(
        checksum(&b),
        u32::from_le_bytes(b[16..20].try_into().unwrap())
    );
    assert_eq!(string(&b, 20).unwrap(), "cumo");
}
#[test]
fn parses_fixed_width_fields_and_version() {
    let m = metadata(&reply()).unwrap();
    assert_eq!(m["server_name"], ["fixture"]);
    assert_eq!(m["platform"], ["Linux"]);
    assert_eq!(m["version"], ["2.0.23.19"]);
}
#[test]
fn limited_advertisement_does_not_infer_password_or_authorization() {
    let mut b = reply();
    b[20..80].fill(0);
    seal(&mut b);
    let m = metadata(&b).unwrap();
    assert_eq!(m["version"], ["2 (limited advertisement)"]);
    assert!(!m.contains_key("password"));
    assert!(!m.contains_key("server_name"));
}
#[test]
fn rejects_corrupt_crc_wrong_opcode_invalid_pascal_fields_and_truncation() {
    let b = reply();
    for end in [0, 8, 19, 50, 79, 87] {
        assert!(metadata(&b[..end]).is_err());
    }
    let mut bad = b.clone();
    bad[90] ^= 1;
    assert!(metadata(&bad).is_err());
    for at in [0, 2, 4, 20, 50] {
        let mut bad = b.clone();
        bad[at] = 0xff;
        seal(&mut bad);
        assert!(metadata(&bad).is_err());
    }
    let mut bad = b;
    bad[21] = b'\n';
    seal(&mut bad);
    assert!(metadata(&bad).is_err());
}
#[test]
fn guest_metadata_request_is_pinned_and_sends_no_followup_actions() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut b = [0; 2048];
        let (n, peer) = socket.recv_from(&mut b).unwrap();
        assert_eq!(n, 180);
        assert_eq!(&b[..4], &[0xf4, 0xbe, 3, 0]);
        assert!(b[90..150].iter().all(|v| *v == 0));
        assert_eq!(
            checksum(&b[..n]),
            u32::from_le_bytes(b[16..20].try_into().unwrap())
        );
        socket.send_to(&reply(), peer).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .unwrap();
        assert!(socket.recv_from(&mut b).is_err());
    });
    let row = query(endpoint(address), Duration::from_secs(1), &mut || true).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["version"], ["2.0.23.19"]);
    server.join().unwrap();
}
#[test]
fn malformed_datagram_does_not_establish_observation() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut b = [0; 2048];
        let (_, peer) = socket.recv_from(&mut b).unwrap();
        let mut b = reply();
        b[80] ^= 1;
        socket.send_to(&b, peer).unwrap();
    });
    assert!(matches!(
        query(endpoint(address), Duration::from_secs(1), &mut || true),
        Err(Error::InvalidResponse)
    ));
    server.join().unwrap();
}
#[test]
fn silent_guest_reply_is_cancellable_and_deadline_bound() {
    for cancel in [true, false] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let start = Instant::now();
        let mut calls = 0;
        let mut active = || {
            calls += 1;
            !cancel || calls < 5
        };
        assert_eq!(
            query(endpoint(address), Duration::from_millis(60), &mut active).unwrap_err(),
            if cancel {
                Error::Cancelled
            } else {
                Error::Deadline
            }
        );
        assert!(start.elapsed() < Duration::from_secs(1));
    }
}
#[test]
fn cancelled_guest_login_never_sends() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_millis(30)))
        .unwrap();
    assert!(matches!(
        query(
            endpoint(socket.local_addr().unwrap()),
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
    assert!(socket.recv_from(&mut [0; 512]).is_err());
}

#[test]
fn stale_login_sequence_and_incomplete_reply_cannot_be_observed() {
    let mut b = reply();
    b[12..16].copy_from_slice(&1u32.to_le_bytes());
    seal(&mut b);
    assert!(metadata(&b).is_err());
    for length in [88, 435, 437] {
        let mut b = reply();
        b.resize(length, 0);
        seal(&mut b);
        assert!(metadata(&b).is_err());
    }
}
