// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::{SocketAddr, UdpSocket},
    sync::{Arc, Barrier},
    time::Duration,
};

fn serve(
    replies: Vec<u8>,
) -> (
    SocketAddr,
    Arc<Barrier>,
    std::thread::JoinHandle<Vec<Vec<u8>>>,
) {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let ready = Arc::new(Barrier::new(2));
    let barrier = Arc::clone(&ready);
    let handle = std::thread::spawn(move || {
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        barrier.wait();
        let mut requests = Vec::new();
        for reply_rcode in replies {
            let mut buf = [0u8; 2048];
            let (len, peer) = match socket.recv_from(&mut buf) {
                Ok(value) => value,
                Err(_) => break,
            };
            requests.push(buf[..len].to_vec());
            let mut reply = buf[..12.min(len)].to_vec();
            if reply.len() < 12 {
                continue;
            }
            reply.resize(12, 0);
            reply[2] = 0x80 | (5 << 3); // QR + UPDATE
            reply[3] = reply_rcode & 0x0f;
            reply[4..12].fill(0);
            let _ = socket.send_to(&reply, peer);
        }
        requests
    });
    (address, ready, handle)
}

fn invoke(address: SocketAddr, name: &str) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        name,
        Duration::from_secs(1),
        &mut || true,
    )
}

#[test]
fn validate_name_requires_explicit_fqdn() {
    assert!(validate_name("").is_ok());
    assert!(validate_name("probe.example.test").is_ok());
    assert!(validate_name("probe.example.test.").is_ok());
    assert!(validate_name("single").is_err());
    assert!(validate_name("-bad.example.test").is_err());
    assert!(validate_name("127.0.0.1").is_err());
}

#[test]
fn successful_update_is_observed_and_attempts_delete_cleanup() {
    let (address, ready, server) = serve(vec![0, 0]);
    ready.wait();
    let rows = invoke(address, "probe.example.test");
    let requests = server.join().unwrap();
    assert_eq!(requests.len(), 2);
    assert_eq!((requests[0][2] >> 3) & 0x0f, 5);
    assert_eq!((requests[1][2] >> 3) & 0x0f, 5);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Cleanup disposition"][0].contains("cleanup succeeded"));
    assert!(
        requests[0]
            .windows(TXT_PAYLOAD.len())
            .any(|w| w == TXT_PAYLOAD)
    );
}

#[test]
fn refused_update_stays_not_assessed() {
    let (address, ready, server) = serve(vec![5]);
    ready.wait();
    let rows = invoke(address, "probe.example.test");
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Outcome"][0].contains("denied"));
}

#[test]
fn empty_name_sends_no_packet() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    let rows = invoke(address, "");
    assert_eq!(rows[0].status, "not_assessed");
    assert!(socket.recv(&mut [0; 64]).is_err());
}
