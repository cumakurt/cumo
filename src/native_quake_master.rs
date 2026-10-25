// SPDX-License-Identifier: AGPL-3.0-only
//! A single classic protocol-68 master-list datagram; no returned-server probes.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
const REQUEST: &[u8] = b"\xff\xff\xff\xffgetservers 68 empty full\n";
const PREFIX: &[u8] = b"\xff\xff\xff\xffgetserversResponse";
fn parse(bytes: &[u8]) -> Result<Vec<SocketAddrV4>, Error> {
    if bytes.len() > 2048 {
        return Err(Error::ByteLimit);
    }
    let mut remaining = bytes.strip_prefix(PREFIX).ok_or(Error::InvalidResponse)?;
    let mut result = Vec::new();
    loop {
        // Classic masters use either the short marker or a padded six-byte
        // marker. It terminates this packet, not an authenticated complete list.
        if remaining == b"\\EOT" || remaining == b"\\EOT\0\0\0" {
            return Ok(result);
        }
        if remaining.len() < 7 || remaining[0] != b'\\' {
            return Err(Error::InvalidResponse);
        }
        if result.len() == 256 {
            return Err(Error::ByteLimit);
        }
        let ip = Ipv4Addr::new(remaining[1], remaining[2], remaining[3], remaining[4]);
        let port = u16::from_be_bytes([remaining[5], remaining[6]]);
        if ip.is_unspecified() || ip.is_multicast() || ip.is_broadcast() || port == 0 {
            return Err(Error::InvalidResponse);
        }
        result.push(SocketAddrV4::new(ip, port));
        remaining = &remaining[7..];
    }
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "Quake3 master first-packet metadata".into(),
        name: name.into(),
        value,
    }
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        if endpoint.tls || !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(REQUEST)?;
        parse(&session.receive()?)
    })();
    let (confirmed, records) = match result {
        Ok(addresses) => {
            let unique: BTreeSet<_> = addresses.iter().collect();
            let mut records = vec![
                record("native-quake3-master/status", "observed".into()),
                record(
                    "selected_protocol",
                    "68; empty and full server advertisements included".into(),
                ),
                record(
                    "first_packet_count",
                    format!(
                        "{} records; {} distinct endpoint advertisements; not a complete master inventory",
                        addresses.len(),
                        unique.len()
                    ),
                ),
            ];
            records.extend(unique.iter().take(32).enumerate().map(|(i, address)| {
                record(
                    &format!("endpoint_advertisement_{}", i + 1),
                    format!("{address}; not contacted or verified"),
                )
            }));
            (true, records)
        }
        Err(error) => (
            false,
            vec![
                record("native-quake3-master/status", "not_assessed".into()),
                record("assessment", error.reason().into()),
            ],
        ),
    };
    UdpObservation {port:endpoint.address.port(),status:if confirmed {"responded"} else {"unknown"}.into(),protocol:if confirmed {"Quake3 master"} else {"Quake3 master (unverified)"}.into(),records,evidence:"One classic getservers request for protocol 68 sent to the selected connected UDP peer, and only its first complete bounded response datagram parsed. Exact prefix, seven-byte endpoint entries and terminal EOT marker are required; at most 256 advertisements parsed and first 32 distinct displayed. The wire protocol lacks an echoed nonce, packet sequence and authenticated identity: an EOT marker closes this datagram and does not prove complete inventory, freshness, installed games, reachable endpoints or vulnerability. No public master lookup, protocol sweep, game session, heartbeat registration, player lookup, rcon, endpoint following or scope expansion occurs".into()}
}
#[cfg(test)]
mod tests {
    use super::*;
    fn response(address: [u8; 4], port: u16, padded: bool) -> Vec<u8> {
        let mut bytes = PREFIX.to_vec();
        bytes.push(b'\\');
        bytes.extend(address);
        bytes.extend(port.to_be_bytes());
        bytes.extend(if padded {
            b"\\EOT\0\0\0".as_slice()
        } else {
            b"\\EOT"
        });
        bytes
    }
    #[test]
    fn first_packet_parser_uses_fixed_entry_width_not_delimiters_inside_addresses() {
        for padded in [false, true] {
            let bytes = response([192, 0, 2, 92], 27960, padded);
            assert_eq!(
                parse(&bytes).unwrap()[0],
                SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 92), 27960)
            );
            for cut in 0..bytes.len() {
                assert!(parse(&bytes[..cut]).is_err() || padded && cut == bytes.len() - 3);
            }
            let mut trailing = bytes.clone();
            trailing.push(1);
            assert!(parse(&trailing).is_err());
        }
        assert!(parse(&response([0; 4], 27960, false)).is_err());
        assert!(parse(&response([224, 0, 0, 1], 27960, false)).is_err());
        assert!(parse(&response([192, 0, 2, 1], 0, false)).is_err());
        let mut empty = PREFIX.to_vec();
        empty.extend(b"\\EOT");
        assert!(parse(&empty).unwrap().is_empty());
    }
    #[test]
    fn selected_private_master_receives_one_query_and_returned_addresses_are_only_advertisements() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let server = std::thread::spawn(move || {
            let mut buffer = [0; 256];
            let (size, peer) = socket.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..size], REQUEST);
            socket
                .send_to(&response([192, 0, 2, 92], 27960, true), peer)
                .unwrap();
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(socket.recv_from(&mut buffer).is_err());
        });
        let result = probe_on(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(result.status, "responded");
        assert!(
            result
                .records
                .iter()
                .any(|r| r.value.contains("192.0.2.92:27960"))
        );
        let result = probe_on(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_secs(1),
            &mut || false,
        );
        assert_eq!(result.status, "unknown");
    }
}
