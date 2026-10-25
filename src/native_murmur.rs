// SPDX-License-Identifier: AGPL-3.0-only
//! Mumble server metadata pings. No voice, login or TCP-port inference.
use crate::advanced::{Record, UdpObservation};
use crate::native_wire::{Datagram, Endpoint, Error};
use std::{
    collections::BTreeMap,
    io::Read,
    time::{Duration, Instant},
};
fn encode_varint(mut value: u64, bytes: &mut Vec<u8>) {
    while value >= 128 {
        bytes.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    bytes.push(value as u8);
}
fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0;
    for index in 0..10 {
        let byte = *bytes.get(*at)?;
        *at += 1;
        if index == 9 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 127) << (index * 7);
        if byte & 128 == 0 {
            return Some(value);
        }
    }
    None
}
fn modern_query(timestamp: u64) -> Vec<u8> {
    let mut bytes = vec![1, 8];
    encode_varint(timestamp, &mut bytes);
    bytes.extend([16, 1]);
    bytes
}
fn modern_fields(reply: &[u8]) -> Option<BTreeMap<u64, u64>> {
    if !(2..=1024).contains(&reply.len()) || reply[0] != 1 {
        return None;
    }
    let mut at = 1;
    let mut fields = BTreeMap::new();
    let mut count = 0;
    while at < reply.len() {
        count += 1;
        if count > 64 {
            return None;
        }
        let key = varint(reply, &mut at)?;
        let field = key >> 3;
        let kind = key & 7;
        if field == 0 || field > 0x1fff_ffff {
            return None;
        }
        if field <= 6 {
            if kind != 0 || fields.insert(field, varint(reply, &mut at)?).is_some() {
                return None;
            }
        } else {
            let length = match kind {
                0 => {
                    varint(reply, &mut at)?;
                    0
                }
                1 => 8,
                2 => usize::try_from(varint(reply, &mut at)?).ok()?,
                5 => 4,
                _ => return None,
            };
            let end = at.checked_add(length)?;
            reply.get(at..end)?;
            at = end;
        }
    }
    Some(fields)
}
fn modern(port: u16, timestamp: u64, reply: &[u8]) -> Option<UdpObservation> {
    let fields = modern_fields(reply)?;
    if fields.get(&1) != Some(&timestamp) || fields.get(&2).is_some_and(|value| *value > 1) {
        return None;
    }
    let version = *fields.get(&3)?;
    if version == 0 || version & 65535 != 0 {
        return None;
    }
    let mut records = vec![Record {
        kind: "Mumble server".into(),
        name: "version_advertisement".into(),
        value: format!(
            "{}.{}.{}",
            version >> 48,
            (version >> 32) & 65535,
            (version >> 16) & 65535
        ),
    }];
    for (field, name) in [
        (4, "user_count"),
        (5, "max_user_count"),
        (6, "max_bandwidth_per_user_bits"),
    ] {
        let value = u32::try_from(*fields.get(&field).unwrap_or(&0)).ok()?;
        records.push(Record {
            kind: "Mumble server".into(),
            name: name.into(),
            value: value.to_string(),
        });
    }
    Some(UdpObservation{port,status:"responded".into(),protocol:"Mumble protobuf ping".into(),records,evidence:"A complete bounded protobuf metadata ping echoed the diagnostic transaction value and advertised a nonzero version-v2. Absent numeric counters use protobuf's defined zero default. Advertisements do not prove product identity or capacity. No voice, login, media or TCP operation was sent".into()})
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let overall = crate::native_wire::deadline(timeout);
    let mut errors = Vec::new();
    for protobuf in [false, true] {
        let outcome = (|| -> Result<UdpObservation, Error> {
            if endpoint.tls {
                return Err(Error::InvalidResponse);
            }
            let mut nonce = [0; 8];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut nonce))
                .map_err(|_| Error::Connection)?;
            let timestamp = u64::from_be_bytes(nonce) | 1;
            let request = if protobuf {
                modern_query(timestamp)
            } else {
                query(64738, nonce).ok_or(Error::InvalidResponse)?
            };
            let deadline = (Instant::now()
                + timeout
                    .max(Duration::from_millis(1))
                    .min(Duration::from_millis(650)))
            .min(overall);
            let mut session = Datagram::connect(endpoint, deadline, &mut *active)?;
            session.send(&request)?;
            for _ in 0..8 {
                let reply = session.receive()?;
                let parsed = if protobuf {
                    modern(endpoint.address.port(), timestamp, &reply)
                } else {
                    classify(64738, &request, &reply)
                };
                if let Some(mut observation) = parsed {
                    observation.port = endpoint.address.port();
                    return Ok(observation);
                }
            }
            Err(Error::InvalidResponse)
        })();
        match outcome {
            Ok(observation) => return observation,
            Err(error) => {
                errors.push(Record {
                    kind: "Mumble server".into(),
                    name: if protobuf {
                        "protobuf_assessment"
                    } else {
                        "legacy_assessment"
                    }
                    .into(),
                    value: error.reason().into(),
                });
                if error == Error::Cancelled {
                    break;
                }
            }
        }
    }
    UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"Mumble (unverified)".into(),records:errors,evidence:"No complete supported metadata ping reply matched. Silence or malformed replies do not establish a closed port, empty user population or secure policy; no control connection was attempted".into()}
}
pub fn query(port: u16, nonce: [u8; 8]) -> Option<Vec<u8>> {
    if port != 64738 {
        return None;
    }
    let mut bytes = vec![0; 4];
    bytes.extend(nonce);
    Some(bytes)
}
pub fn classify(port: u16, request: &[u8], reply: &[u8]) -> Option<UdpObservation> {
    if port != 64738
        || request.len() != 12
        || request[..4] != [0; 4]
        || reply.len() != 24
        || request[4..12] != reply[4..12]
    {
        return None;
    }
    let version = u32::from_be_bytes(reply[..4].try_into().ok()?);
    if version == 0 {
        return None;
    }
    let mut records = vec![Record {
        kind: "Mumble server".into(),
        name: "version_advertisement".into(),
        value: format!(
            "{}.{}.{}",
            version >> 16,
            (version >> 8) & 255,
            version & 255
        ),
    }];
    for (name, offset) in [
        ("user_count", 12),
        ("max_user_count", 16),
        ("max_bandwidth_per_user_bits", 20),
    ] {
        records.push(Record {
            kind: "Mumble server".into(),
            name: name.into(),
            value: u32::from_be_bytes(reply[offset..offset + 4].try_into().ok()?).to_string(),
        });
    }
    Some(UdpObservation{port,status:"responded".into(),protocol:"Mumble legacy ping".into(),records,evidence:"Complete 24-byte legacy server metadata reply echoed the eight-byte diagnostic nonce from the selected UDP peer. Version, user/capacity and bandwidth are unverified advertisements. No voice data, credentials, media session or TCP connection was sent; the corresponding TCP port is not inferred open".into()})
}
#[cfg(test)]
mod tests {
    use super::*;
    fn protobuf_reply(timestamp: u64) -> Vec<u8> {
        let mut bytes = vec![1];
        for (field, value) in [
            (1, timestamp),
            (3, (1_u64 << 48) | (5_u64 << 32) | (2_u64 << 16)),
            (4, 7),
            (5, 50),
            (6, 72000),
        ] {
            encode_varint(field << 3, &mut bytes);
            encode_varint(value, &mut bytes);
        }
        bytes
    }
    #[test]
    fn protobuf_ping_validates_complete_varints_transaction_and_typed_fields() {
        let timestamp = 0xf123456789abcdef;
        let reply = protobuf_reply(timestamp);
        let observation = modern(64738, timestamp, &reply).unwrap();
        assert_eq!(observation.records[0].value, "1.5.2");
        assert_eq!(observation.records[1].value, "7");
        assert!(modern(64738, timestamp ^ 1, &reply).is_none());
        let mut duplicate = reply.clone();
        duplicate.push(8);
        encode_varint(timestamp, &mut duplicate);
        assert!(modern(64738, timestamp, &duplicate).is_none());
        let mut malformed = reply.clone();
        malformed.extend([0xff; 11]);
        assert!(modern(64738, timestamp, &malformed).is_none());
        for extra in [
            vec![0],
            vec![15],
            vec![56, 255, 255, 255, 255, 255, 255, 255, 255, 255, 255],
            vec![66, 255, 255, 255, 255, 15],
        ] {
            let mut invalid = reply.clone();
            invalid.extend(extra);
            assert!(modern(64738, timestamp, &invalid).is_none());
        }
        let mut invalid = vec![1, 8];
        encode_varint(timestamp, &mut invalid);
        invalid.extend([24, 1]);
        assert!(modern(64738, timestamp, &invalid).is_none());
        let mut defaults = vec![1, 8];
        encode_varint(timestamp, &mut defaults);
        defaults.push(24);
        encode_varint(1_u64 << 48, &mut defaults);
        let observation = modern(64738, timestamp, &defaults).unwrap();
        assert!(
            observation.records[1..]
                .iter()
                .all(|record| record.value == "0")
        );
        assert_eq!(
            varint(&[255, 255, 255, 255, 255, 255, 255, 255, 255, 1], &mut 0),
            Some(u64::MAX)
        );
        assert!(varint(&[255, 255, 255, 255, 255, 255, 255, 255, 255, 2], &mut 0).is_none());
    }
    #[test]
    fn mumble_extended_probe_falls_back_to_modern_ping_after_legacy_silence() {
        use std::net::UdpSocket;
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 1024];
            let (size, _) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(size, 12);
            assert_eq!(bytes[..4], [0; 4]);
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            let request = &bytes[..size];
            let fields = modern_fields(request).unwrap();
            assert_eq!(fields.get(&2), Some(&1));
            assert_eq!(fields.len(), 2);
            let timestamp = fields[&1];
            socket
                .send_to(&protobuf_reply(timestamp ^ 1), peer)
                .unwrap();
            socket.send_to(&protobuf_reply(timestamp), peer).unwrap();
        });
        let observation = probe_on(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_millis(150),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(observation.status, "responded");
        assert_eq!(observation.protocol, "Mumble protobuf ping");
        assert_eq!(observation.records[0].value, "1.5.2");
        assert_eq!(observation.port, address.port());
        assert!(
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            })
            .is_ok()
        );
    }
    fn response(request: &[u8]) -> Vec<u8> {
        let mut bytes = 0x00010204_u32.to_be_bytes().to_vec();
        bytes.extend(&request[4..12]);
        bytes.extend(35_u32.to_be_bytes());
        bytes.extend(100_u32.to_be_bytes());
        bytes.extend(72000_u32.to_be_bytes());
        bytes
    }
    #[test]
    fn murmur_ping_correlates_nonce_complete_lengths_and_network_order_fields() {
        let request = query(64738, [7; 8]).unwrap();
        assert_eq!(request.len(), 12);
        assert_eq!(request[..4], [0; 4]);
        let reply = response(&request);
        let observation = classify(64738, &request, &reply).unwrap();
        assert_eq!(observation.records[0].value, "1.2.4");
        assert_eq!(observation.records[1].value, "35");
        assert_eq!(observation.records[2].value, "100");
        assert_eq!(observation.records[3].value, "72000");
        assert!(
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            })
            .is_ok()
        );
        for end in 0..reply.len() {
            assert!(classify(64738, &request, &reply[..end]).is_none());
        }
        let mut changed = reply.clone();
        changed[4] ^= 1;
        assert!(classify(64738, &request, &changed).is_none());
        let mut zero = reply.clone();
        zero[..4].fill(0);
        assert!(classify(64738, &request, &zero).is_none());
        let mut extra = reply;
        extra.push(0);
        assert!(classify(64738, &request, &extra).is_none());
    }
    #[test]
    fn native_murmur_udp_sends_only_a_metadata_ping_without_opening_control_connections() {
        use std::{net::UdpSocket, time::Duration};
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 64];
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(size, 12);
            assert_eq!(bytes[..4], [0; 4]);
            socket.send_to(&response(&bytes[..size]), peer).unwrap();
        });
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request = crate::advanced::query(64738);
        socket.send_to(&request, address).unwrap();
        let mut bytes = [0; 64];
        let (size, _) = socket.recv_from(&mut bytes).unwrap();
        server.join().unwrap();
        assert!(classify(64738, &request, &bytes[..size]).is_some());
    }
}
