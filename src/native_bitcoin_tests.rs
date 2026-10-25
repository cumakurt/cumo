// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn fixture() -> Vec<u8> {
    let hex = include_str!("native_bitcoin_packet.hex").trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn independent_checksums_and_version_fields_require_complete_canonical_bounded_framing() {
    let wire = fixture();
    assert_eq!(&checksum(&wire[24..]), &wire[20..24]);
    let details = response(&wire[24..], [8; 8]).unwrap();
    assert_eq!(details["Advertised protocol version"], ["70015"]);
    assert_eq!(details["Advertised starting height"], ["800000"]);
    assert_eq!(details["Advertised user agent"], ["/Fixture:1.2.3/"]);
    // The last relay byte is optional; omitting only it is a valid payload.
    for length in 0..wire.len() - 25 {
        assert!(response(&wire[24..24 + length], [8; 8]).is_err());
    }
    let payload = &wire[24..];
    for bad in [
        {
            let mut b = payload.to_vec();
            b[..4].copy_from_slice(&208i32.to_le_bytes());
            b
        },
        {
            let mut b = payload.to_vec();
            b[72..80].copy_from_slice(&[8; 8]);
            b
        },
        {
            let mut b = payload.to_vec();
            *b.last_mut().unwrap() = 2;
            b
        },
        {
            let mut b = payload.to_vec();
            b[81] = b'\n';
            b
        },
        {
            let mut b = payload.to_vec();
            let end = b.len();
            b[end - 5..end - 1].copy_from_slice(&(-2i32).to_le_bytes());
            b
        },
        {
            let mut b = payload.to_vec();
            b.push(0);
            b
        },
        {
            let mut b = payload.to_vec();
            b[80] = 253;
            b.splice(81..81, [15, 0]);
            b
        },
    ] {
        assert!(response(&bad, [8; 8]).is_err());
    }
    for length in [0, 1, 252, 253, 256] {
        let mut bytes = payload[..80].to_vec();
        if length < 253 {
            bytes.push(length as u8);
        } else {
            bytes.push(253);
            bytes.extend((length as u16).to_le_bytes());
        }
        bytes.extend(vec![b'X'; length]);
        bytes.extend(0i32.to_le_bytes());
        assert!(response(&bytes, [8; 8]).is_ok());
        bytes.push(1);
        assert!(response(&bytes, [8; 8]).is_ok());
        bytes[..4].copy_from_slice(&60000i32.to_le_bytes());
        assert!(response(&bytes, [8; 8]).is_err());
        bytes.pop();
        assert!(response(&bytes, [8; 8]).is_ok());
    }
}
#[test]
fn version_metadata_uses_selected_network_fresh_nonce_and_survives_separate_empty_peer_response() {
    for (protocol, network) in [
        ("Bitcoin", Network::Main),
        ("Bitcoin-testnet3", Network::Test3),
        ("Bitcoin-regtest", Network::Regtest),
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let worker = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = [0; 24];
            stream.read_exact(&mut header).unwrap();
            assert_eq!(header[..4], network.magic());
            assert_eq!(&header[4..16], b"version\0\0\0\0\0");
            let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
            assert!(length < 256);
            let mut body = vec![0; length];
            stream.read_exact(&mut body).unwrap();
            assert_eq!(header[20..24], checksum(&body));
            assert_eq!(&body[4..12], &[0; 8]);
            assert_eq!(&body[46..72], &[0; 26]);
            assert_ne!(&body[72..80], &[0; 8]);
            assert_eq!(body.last(), Some(&0));
            let mut response = fixture();
            response[..4].copy_from_slice(&network.magic());
            for chunk in response.chunks(3) {
                stream.write_all(chunk).unwrap();
            }
            crate::native_bitcoin_peers::tests::empty_exchange(&mut stream, network);
            crate::native_transport_fixture::finish(stream);
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: false,
            },
            protocol,
            Duration::from_secs(1),
            || true,
        );
        worker.join().unwrap();
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("Bitcoin")
        );
        assert!(crate::protocol_checks::validate(&rows));
        let serialized = serde_json::to_string(&rows).unwrap();
        assert!(!serialized.contains("PRIVATE"));
        assert!(serialized.contains(network.label()));
    }
}
#[test]
fn wrong_network_checksum_command_and_advertised_length_never_confirm_identity_or_retry() {
    for mode in 0..5 {
        let rows = crate::native_transport_fixture::run("Bitcoin", move |mut stream| {
            let mut header = [0; 24];
            stream.read_exact(&mut header).unwrap();
            let mut payload =
                vec![0; u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize];
            stream.read_exact(&mut payload).unwrap();
            let mut reply = fixture();
            match mode {
                0 => reply[0] ^= 1,
                1 => reply[20] ^= 1,
                2 => reply[4] = b'x',
                3 => reply[16..20].copy_from_slice(&u32::MAX.to_le_bytes()),
                _ => reply.truncate(30),
            };
            stream.write_all(&reply).unwrap();
            crate::native_transport_fixture::finish(stream);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let rows = run(
        Endpoint {
            address: listener.local_addr().unwrap(),
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        Network::Main,
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|row| row.status == "not_assessed"));
    assert!(listener.accept().is_err());
}
