// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn request(stream: &mut std::net::TcpStream, network: Network, command: &str) -> Vec<u8> {
    let mut header = [0; 24];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(header[..4], network.magic());
    let name = command.as_bytes();
    assert_eq!(&header[4..4 + name.len()], name);
    assert!(header[4 + name.len()..16].iter().all(|b| *b == 0));
    let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    assert!(length < 16384);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    assert_eq!(header[20..24], checksum(&body));
    body
}
pub(crate) fn empty_exchange(stream: &mut std::net::TcpStream, network: Network) {
    assert!(request(stream, network, "verack").is_empty());
    stream.write_all(&packet(network, "verack", &[])).unwrap();
    assert!(request(stream, network, "getaddr").is_empty());
    stream.write_all(&packet(network, "addr", &[0])).unwrap();
}
fn entries(count: usize, version: i32) -> Vec<u8> {
    let mut bytes = if count < 253 {
        vec![count as u8]
    } else {
        let mut bytes = vec![253];
        bytes.extend((count as u16).to_le_bytes());
        bytes
    };
    for index in 0..count {
        if version >= 31402 {
            bytes.extend((1700000000u32 + index as u32).to_le_bytes());
        }
        bytes.extend(1u64.to_le_bytes());
        let ip = if index == 1 {
            "2001:db8::1".parse::<Ipv6Addr>().unwrap()
        } else {
            "192.0.2.1"
                .parse::<std::net::Ipv4Addr>()
                .unwrap()
                .to_ipv6_mapped()
        };
        bytes.extend(ip.octets());
        bytes.extend(8333u16.to_be_bytes());
    }
    bytes
}
#[test]
fn canonical_addr_tables_require_exact_version_dependent_records_and_bound_display() {
    for version in [209, 31401, 31402, 70015] {
        for count in [0, 1, 32, 253, 1000] {
            let details = addresses(&entries(count, version), version).unwrap();
            assert_eq!(details["Advertised peer record count"], [count.to_string()]);
            assert_eq!(details["Advertised peer records"].len(), count.min(32));
            if count > 0 {
                assert!(details["Advertised peer records"][0].contains("192.0.2.1:8333"));
            }
            if count > 1 {
                assert!(details["Advertised peer records"][1].contains("[2001:db8::1]:8333"));
            }
        }
    }
    let valid = entries(3, 70015);
    for end in 0..valid.len() {
        assert!(addresses(&valid[..end], 70015).is_err());
    }
    let mut extra = valid.clone();
    extra.push(0);
    assert!(addresses(&extra, 70015).is_err());
    for invalid in [
        vec![253, 1, 0],
        vec![254, 0, 0, 0, 0],
        vec![255],
        entries(1001, 70015),
    ] {
        assert!(addresses(&invalid, 70015).is_err());
    }
    assert!(addresses(&entries(1, 31402), 31401).is_err());
    assert!(addresses(&entries(1, 31401), 31402).is_err());
}
#[test]
fn same_socket_verack_getaddr_and_bounded_controls_preserve_version_evidence_on_later_failure() {
    for mode in 0..6 {
        let rows = crate::native_transport_fixture::run("Bitcoin", move |mut stream| {
            let body = request(&mut stream, Network::Main, "version");
            assert_eq!(body.last(), Some(&0));
            let hex = include_str!("native_bitcoin_packet.hex").trim();
            let version = (0..hex.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                .collect::<Vec<_>>();
            stream.write_all(&version).unwrap();
            assert!(request(&mut stream, Network::Main, "verack").is_empty());
            if mode == 3 {
                stream
                    .write_all(&packet(Network::Main, "verack", &[0]))
                    .unwrap();
                crate::native_transport_fixture::finish(stream);
                return;
            }
            stream
                .write_all(&packet(Network::Main, "verack", &[]))
                .unwrap();
            assert!(request(&mut stream, Network::Main, "getaddr").is_empty());
            if mode == 2 {
                let mut unknown = packet(Network::Main, "block", &[]);
                unknown[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
                stream.write_all(&unknown).unwrap();
                crate::native_transport_fixture::finish(stream);
                return;
            }
            if mode == 4 {
                for index in 0..9u64 {
                    let nonce = index.to_le_bytes();
                    stream
                        .write_all(&packet(Network::Main, "ping", &nonce))
                        .unwrap();
                    if index < 8 {
                        assert_eq!(request(&mut stream, Network::Main, "pong"), nonce);
                    }
                }
                crate::native_transport_fixture::finish(stream);
                return;
            }
            let nonce = 0x1234567890abcdefu64.to_le_bytes();
            stream
                .write_all(&packet(Network::Main, "ping", &nonce))
                .unwrap();
            assert_eq!(request(&mut stream, Network::Main, "pong"), nonce);
            stream
                .write_all(&packet(Network::Main, "feefilter", &1000u64.to_le_bytes()))
                .unwrap();
            stream
                .write_all(&packet(Network::Main, "sendheaders", &[]))
                .unwrap();
            let mut compact = vec![0];
            compact.extend(2u64.to_le_bytes());
            stream
                .write_all(&packet(Network::Main, "sendcmpct", &compact))
                .unwrap();
            let mut payload = entries(3, 70015);
            if mode == 5 {
                payload.push(0);
            }
            let mut reply = packet(Network::Main, "addr", &payload);
            if mode == 1 {
                reply[20] ^= 1;
            }
            for chunk in reply.chunks(5) {
                stream.write_all(chunk).unwrap();
            }
            crate::native_transport_fixture::finish(stream);
        });
        assert_eq!(rows.len(), 2);
        assert_eq!(rows[0].status, "observed");
        let row = &rows[1];
        assert_eq!(row.id, "native-bitcoin-getaddr");
        assert_eq!(
            row.status,
            if mode == 0 {
                "observed"
            } else {
                "not_assessed"
            }
        );
        assert!(crate::protocol_checks::validate(&rows));
        if mode == 0 {
            assert_eq!(row.details["Advertised peer record count"], ["3"]);
        } else {
            assert!(!row.details.contains_key("Advertised peer record count"));
        }
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
}
#[test]
fn wrong_network_padding_and_version_gated_controls_never_allocate_advertised_large_bodies() {
    for mode in 0..3 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            assert!(request(&mut socket, Network::Main, "verack").is_empty());
            let mut response = packet(Network::Main, "verack", &[]);
            if mode == 0 {
                response[0] ^= 1;
            }
            if mode == 1 {
                response[15] = 1;
            }
            socket.write_all(&response).unwrap();
            if mode == 2 {
                assert!(request(&mut socket, Network::Main, "getaddr").is_empty());
                let mut response = packet(Network::Main, "sendheaders", &[]);
                response[16..20].copy_from_slice(&u32::MAX.to_le_bytes());
                socket.write_all(&response).unwrap();
            }
            crate::native_transport_fixture::finish(socket);
        });
        let mut active = || true;
        let mut session = Session::connect(
            crate::native_wire::Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: false,
            },
            crate::native_wire::deadline(std::time::Duration::from_secs(1)),
            &mut active,
        )
        .unwrap();
        let row = assess(&mut session, Network::Main, 70001);
        drop(session);
        server.join().unwrap();
        assert_eq!(row.status, "not_assessed");
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
