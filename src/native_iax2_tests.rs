// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::UdpSocket;
fn fixture(mode: usize) -> UdpObservation {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let address = server.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut buffer = [0; 2048];
        let (size, client) = server.recv_from(&mut buffer).unwrap();
        assert_eq!(size, 12);
        assert_eq!(&buffer[2..4], &[0, 0]);
        assert_eq!(&buffer[8..12], &[0, 0, 6, 30]);
        let source = u16::from_be_bytes(buffer[..2].try_into().unwrap());
        assert_ne!(source & 0x8000, 0);
        assert!(source & 0x7fff >= 2);
        let mut reply = vec![0x80, 1, buffer[0] & 0x7f, buffer[1]];
        reply.extend(&buffer[4..8]);
        reply.extend([0, 1, 6, 3]);
        match mode {
            0 => (),
            1 => {
                reply[2] |= 0x80;
                reply.extend([0xf0, 7]);
                reply.extend(b"PRIVATE");
            }
            2 => reply[11] = 4, // ACK-only cannot establish the peer protocol.
            3 => reply[3] ^= 1,
            4 => reply[4] ^= 1,
            5 => reply[0] &= 0x7f,
            6 => reply[8] = 1,
            7 => reply[9] = 0,
            8 => reply[10] = 2,                    // Media frame.
            9 => reply.extend([0x2e, 4, 0, 0, 0]), // Incomplete IE.
            10 => reply.extend([0x2e]),
            11 => reply.extend(vec![0; 130]), // More than 64 IEs.
            12 => reply.resize(1025, 0),
            _ => {
                reply[0] = 0x80;
                reply[1] = 0;
            }
        }
        server.send_to(&reply, client).unwrap();
        if mode <= 1 {
            let timestamp = buffer[4..8].to_vec();
            let (size, ack_client) = server.recv_from(&mut buffer).unwrap();
            assert_eq!(ack_client, client);
            assert_eq!(size, 12);
            assert_eq!(&buffer[..2], &source.to_be_bytes());
            assert_eq!(&buffer[2..4], &[0, 1]);
            assert_eq!(&buffer[4..8], timestamp);
            assert_eq!(&buffer[8..12], &[1, 1, 6, 4]);
        }
        assert!(
            server.recv_from(&mut buffer).is_err(),
            "no additional call, retry or token operation"
        );
    });
    let result = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_millis(300),
        &mut || true,
    );
    worker.join().unwrap();
    assert!(result.evidence.len() <= 1024);
    for record in &result.records {
        assert!(record.value.len() <= 1024);
    }
    result
}
#[test]
fn iax2_poke_requires_correlated_pong_and_concludes_with_same_peer_ack() {
    for mode in 0..2 {
        let result = fixture(mode);
        assert_eq!(result.status, "responded");
        assert_eq!(result.protocol, "IAX2");
        assert_eq!(
            result
                .records
                .iter()
                .find(|r| r.name == "optional_information_element_count")
                .unwrap()
                .value,
            mode.to_string()
        );
        assert!(
            result
                .records
                .iter()
                .any(|r| r.name == "version_policy_assessment"
                    && r.value.starts_with("Not assessed"))
        );
        assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn iax2_ack_only_wrong_transaction_media_sequences_and_truncated_ies_remain_unknown() {
    for mode in 2..14 {
        let result = fixture(mode);
        assert_eq!(result.status, "unknown", "mode {mode}");
        assert_eq!(result.protocol, "IAX2 (unverified)");
    }
}
#[test]
fn iax2_cancellation_and_unsupported_scope_never_send_a_datagram() {
    let server = UdpSocket::bind("127.0.0.1:0").unwrap();
    server.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: server.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    let cancelled = probe_on(endpoint, Duration::from_millis(100), &mut || false);
    assert!(cancelled.records[0].value.contains("cancelled"));
    for invalid in [
        Endpoint {
            tls: true,
            ..endpoint
        },
        Endpoint {
            address: "224.0.0.1:4569".parse().unwrap(),
            ..endpoint
        },
    ] {
        assert_eq!(
            probe_on(invalid, Duration::from_millis(100), &mut || true).status,
            "unknown"
        );
    }
    assert!(server.recv_from(&mut [0; 32]).is_err());
}
