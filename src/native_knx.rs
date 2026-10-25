// SPDX-License-Identifier: AGPL-3.0-only
//! Directed KNXnet/IP Description and gated Search; no multicast, bus telegram or tunnel.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
fn packet(local: SocketAddr) -> Result<Vec<u8>, Error> {
    let std::net::IpAddr::V4(ip) = local.ip() else {
        return Err(Error::InvalidResponse);
    };
    let mut bytes = vec![6, 0x10, 2, 3, 0, 14, 8, 1];
    bytes.extend(ip.octets());
    bytes.extend(local.port().to_be_bytes());
    Ok(bytes)
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "KNXnet/IP description".into(),
        name: name.into(),
        value,
    }
}
pub(crate) fn parse(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    if !(6..=4096).contains(&bytes.len())
        || bytes[..4] != [6, 0x10, 2, 4]
        || usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != bytes.len()
    {
        return Err(Error::InvalidResponse);
    }
    let mut at = 6;
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    while at < bytes.len() {
        let length = usize::from(*bytes.get(at).ok_or(Error::InvalidResponse)?);
        let kind = *bytes.get(at + 1).ok_or(Error::InvalidResponse)?;
        if length < 2 || seen.len() >= 16 || !seen.insert(kind) {
            return Err(Error::InvalidResponse);
        }
        let data = bytes.get(at..at + length).ok_or(Error::InvalidResponse)?;
        at += length;
        match kind {
            1 => {
                if data.len() != 54 {
                    return Err(Error::InvalidResponse);
                }
                let address = u16::from_be_bytes([data[4], data[5]]);
                let project = u16::from_be_bytes([data[6], data[7]]);
                let name = &data[24..54];
                let end = name.iter().position(|byte| *byte == 0).unwrap_or(30);
                let name = name[..end]
                    .iter()
                    .map(|byte| char::from(*byte))
                    .collect::<String>();
                if name.chars().any(char::is_control) {
                    return Err(Error::InvalidResponse);
                }
                let multicast = Ipv4Addr::from(
                    <[u8; 4]>::try_from(&data[14..18]).map_err(|_| Error::InvalidResponse)?,
                );
                if !multicast.is_unspecified() && !multicast.is_multicast() {
                    return Err(Error::InvalidResponse);
                }
                for (name, value) in [
                    ("friendly_name", name),
                    (
                        "individual_address",
                        format!(
                            "{}.{}.{}",
                            address >> 12,
                            (address >> 8) & 15,
                            address & 255
                        ),
                    ),
                    ("medium_bits", format!("0x{:02x}", data[2])),
                    ("status_bits", format!("0x{:02x}", data[3])),
                    ("project_number", (project >> 4).to_string()),
                    ("installation_number", (project & 15).to_string()),
                    (
                        "serial_number",
                        data[8..14].iter().map(|b| format!("{b:02x}")).collect(),
                    ),
                    ("reported_multicast", multicast.to_string()),
                    (
                        "reported_mac",
                        data[18..24]
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect::<Vec<_>>()
                            .join(":"),
                    ),
                ] {
                    records.push(record(name, value));
                }
            }
            2 => {
                if !(4..=34).contains(&data.len()) || !data.len().is_multiple_of(2) {
                    return Err(Error::InvalidResponse);
                }
                let mut families = BTreeSet::new();
                for pair in data[2..].chunks_exact(2) {
                    if !families.insert(pair[0]) {
                        return Err(Error::InvalidResponse);
                    }
                    records.push(record(
                        "service_family",
                        format!("numeric ID {}; version {}", pair[0], pair[1]),
                    ));
                }
            }
            _ => {
                records.push(record(
                    "other_description_type",
                    format!("0x{kind:02x}; {} bytes (contents discarded)", data.len()),
                ));
            }
        }
    }
    if !seen.contains(&1) || !seen.contains(&2) {
        return Err(Error::InvalidResponse);
    }
    Ok(records)
}
fn collect(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<Record>, Error> {
    if endpoint.tls || !endpoint.address.is_ipv4() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let request = packet(session.local_address())?;
    session.send(&request)?;
    for _ in 0..8 {
        let reply = session.receive()?;
        if let Ok(mut records) = parse(&reply) {
            records.extend(crate::native_knx_gateway::collect(&mut session));
            return Ok(records);
        }
    }
    Err(Error::InvalidResponse)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    match collect(endpoint,timeout,active) {
        Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"KNXnet/IP".into(),records,evidence:"A complete unicast DescriptionResponse was received from the selected IPv4 UDP peer, with mandatory device and supported-service blocks. The protocol has no transaction ID; all device/serial/MAC/address/status fields are advertisements. A gated same-peer directed search adds separately qualified gateway advertisements; failed search preserves Description metadata. No broadcast, multicast join, tunnel, programming request, bus telegram, credential or control operation was sent, and no returned address was followed".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"KNXnet/IP (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete supported directed device description was obtained. Missing or invalid responses do not establish port state, secure policy or an empty device inventory".into()},
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn response() -> Vec<u8> {
        let mut device = vec![54, 1, 2, 1, 0x12, 0x34, 0x12, 0x31];
        device.extend([0, 1, 2, 3, 4, 5]);
        device.extend([224, 0, 23, 12]);
        device.extend([2, 0, 0, 0, 0, 1]);
        let mut name = [0; 30];
        name[..7].copy_from_slice(b"Fixture");
        device.extend(name);
        let mut bytes = vec![6, 0x10, 2, 4, 0, 68];
        bytes.extend(device);
        bytes.extend([8, 2, 2, 1, 4, 2, 5, 1]);
        bytes
    }
    #[test]
    fn knx_description_requires_complete_mandatory_blocks_and_typed_addresses() {
        let reply = response();
        let records = parse(&reply).unwrap();
        assert!(
            records
                .iter()
                .any(|record| record.name == "individual_address" && record.value == "1.2.52")
        );
        assert!(
            records
                .iter()
                .any(|record| record.name == "friendly_name" && record.value == "Fixture")
        );
        assert_eq!(
            records
                .iter()
                .filter(|record| record.name == "service_family")
                .count(),
            3
        );
        for end in 0..reply.len() {
            assert!(parse(&reply[..end]).is_err());
        }
        for (at, value) in [
            (0, 5),
            (1, 0x11),
            (3, 2),
            (7, 2),
            (6, 53),
            (60, 7),
            (64, 2),
            (20, 192),
        ] {
            let mut invalid = reply.clone();
            invalid[at] = value;
            assert!(parse(&invalid).is_err(), "accepted invalid byte {at}");
        }
        assert_eq!(
            packet("192.0.2.1:12345".parse().unwrap()).unwrap(),
            [6, 16, 2, 3, 0, 14, 8, 1, 192, 0, 2, 1, 48, 57]
        );
        assert!(packet("[::1]:12345".parse().unwrap()).is_err());
    }
    #[test]
    fn native_knx_description_and_search_share_the_real_source_and_selected_peer() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 64];
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..size], packet(peer).unwrap());
            socket.send_to(b"invalid description", peer).unwrap();
            socket.send_to(&response(), peer).unwrap();
            let (size, same) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(same, peer);
            let mut expected = packet(peer).unwrap();
            expected[3] = 1;
            assert_eq!(&bytes[..size], expected);
            let description = response();
            let mut search = vec![6, 16, 2, 2];
            search.extend(((description.len() + 8) as u16).to_be_bytes());
            search.extend([8, 1, 192, 0, 2, 44, 14, 87]);
            search.extend(&description[6..]);
            socket.send_to(&search, peer).unwrap();
        });
        let observation = probe_on(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_millis(500),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(observation.status, "responded");
        assert!(
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            })
            .is_ok()
        );
    }
    #[test]
    fn knx_cancelled_or_unsupported_transport_stays_explicitly_unassessed() {
        for address in ["127.0.0.1:9", "[::1]:9"] {
            let observation = probe_on(
                Endpoint {
                    address: address.parse().unwrap(),
                    host: "localhost",
                    interface: "",
                    tls: false,
                },
                Duration::from_millis(1),
                &mut || false,
            );
            assert_eq!(observation.status, "unknown");
            assert_eq!(observation.records[0].name, "assessment");
        }
    }
}
