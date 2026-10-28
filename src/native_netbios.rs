// SPDX-License-Identifier: AGPL-3.0-only
//! Pinned IPv4 NBSTAT and name-address advertisements; no broadcast or returned-target scan.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{collections::BTreeSet, io::Read, net::Ipv4Addr, time::Duration};
fn record(kind: &str, name: &str, value: String) -> Record {
    Record {
        kind: kind.into(),
        name: name.into(),
        value,
    }
}
fn encode(name: [u8; 16]) -> Vec<u8> {
    let mut encoded = vec![32];
    for byte in name {
        encoded.extend([b'A' + (byte >> 4), b'A' + (byte & 15)]);
    }
    encoded.push(0);
    encoded
}
fn query(id: u16, name: [u8; 16], kind: u16) -> Vec<u8> {
    let mut packet = id.to_be_bytes().to_vec();
    packet.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    packet.extend(encode(name));
    packet.extend(kind.to_be_bytes());
    packet.extend([0, 1]);
    packet
}
pub fn status_query(id: u16) -> Vec<u8> {
    let mut name = [0; 16];
    name[0] = b'*';
    query(id, name, 0x21)
}
fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
enum Reply<'a> {
    Records(Vec<&'a [u8]>),
    Error(u8),
}
fn parse<'a>(request: &[u8], reply: &'a [u8]) -> Result<Reply<'a>, Error> {
    if reply.len() < 12
        || reply.len() > 8192
        || reply[..2] != request[..2]
        || word(reply, 2)? & 0xfa00 != 0x8000
        || word(reply, 4)? > 1
        || word(reply, 8)? != 0
        || word(reply, 10)? != 0
    {
        return Err(Error::InvalidResponse);
    }
    let mut q = 12;
    let expected = crate::advanced::name(request, &mut q).map_err(|_| Error::InvalidResponse)?;
    let expected_kind = word(request, q)?;
    let mut at = 12;
    if word(reply, 4)? == 1 {
        let name = crate::advanced::name(reply, &mut at).map_err(|_| Error::InvalidResponse)?;
        if !name.eq_ignore_ascii_case(&expected)
            || word(reply, at)? != expected_kind
            || word(reply, at + 2)? != 1
        {
            return Err(Error::InvalidResponse);
        }
        at += 4;
    }
    let count = word(reply, 6)?;
    let rcode = reply[3] & 15;
    if rcode != 0 {
        if count != 0 || at != reply.len() {
            return Err(Error::InvalidResponse);
        }
        return Ok(Reply::Error(rcode));
    }
    if count == 0 || count > 8 || (expected_kind == 0x21 && count != 1) {
        return Err(Error::InvalidResponse);
    }
    let mut records = Vec::new();
    for _ in 0..count {
        let name = crate::advanced::name(reply, &mut at).map_err(|_| Error::InvalidResponse)?;
        if !name.eq_ignore_ascii_case(&expected)
            || word(reply, at)? != expected_kind
            || word(reply, at + 2)? != 1
        {
            return Err(Error::InvalidResponse);
        }
        let size = usize::from(word(reply, at + 8)?);
        at += 10;
        let body = reply.get(at..at + size).ok_or(Error::InvalidResponse)?;
        at += size;
        records.push(body);
    }
    if at != reply.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(Reply::Records(records))
}
fn node(bytes: &[u8]) -> Result<(Vec<Record>, Option<[u8; 16]>), Error> {
    let count = usize::from(*bytes.first().ok_or(Error::InvalidResponse)?);
    if count > 64 || bytes.len() != 1 + count * 18 + 46 {
        return Err(Error::InvalidResponse);
    }
    let mut records = vec![record(
        "NetBIOS node status",
        "name_count",
        count.to_string(),
    )];
    let mut candidate = None;
    let mut seen = BTreeSet::new();
    for (index, entry) in bytes[1..1 + count * 18].chunks_exact(18).enumerate() {
        let name: [u8; 16] = entry[..16].try_into().map_err(|_| Error::InvalidResponse)?;
        let flags = word(entry, 16)?;
        if flags & 0x01ff != 0 || !seen.insert((name, flags & 0x8000)) {
            return Err(Error::InvalidResponse);
        }
        let ascii = name[..15]
            .iter()
            .all(|b| b.is_ascii_graphic() || *b == b' ');
        let label = if ascii {
            std::str::from_utf8(&name[..15])
                .map_err(|_| Error::InvalidResponse)?
                .trim_end()
                .to_owned()
        } else {
            format!(
                "OEM bytes {}",
                name[..15]
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>()
            )
        };
        if label.is_empty() {
            return Err(Error::InvalidResponse);
        }
        if index < 32 {
            records.push(record(
                "NetBIOS node status",
                "name_advertisement",
                format!(
                    "{label}<{:02x}>; group={}; flags=0x{flags:04x}",
                    name[15],
                    flags & 0x8000 != 0
                ),
            ));
        }
        if ascii
            && matches!(name[15], 0 | 0x20)
            && flags & 0x9c00 == 0x0400
            && (candidate.is_none() || name[15] == 0x20)
        {
            candidate = Some(name);
        }
    }
    if count > 32 {
        records.push(record(
            "NetBIOS node status",
            "display_limit",
            format!(
                "{} further validated name advertisements omitted",
                count - 32
            ),
        ));
    }
    let mac = &bytes[1 + count * 18..7 + count * 18];
    let mac = if mac == [0; 6] {
        "unavailable (all-zero advertisement)".into()
    } else {
        mac.iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(":")
    };
    records.push(record("NetBIOS node status", "mac_advertisement", mac));
    if let Some(name) = candidate {
        records.push(record(
            "NetBIOS node status",
            "hostname_advertisement",
            std::str::from_utf8(&name[..15])
                .map_err(|_| Error::InvalidResponse)?
                .trim_end()
                .to_owned(),
        ));
    }

    Ok((records, candidate))
}
pub fn identity(observation: &UdpObservation) -> Option<crate::native_metadata::Identity> {
    if observation.status != "responded" || !observation.protocol.contains("NetBIOS") {
        return None;
    }
    let get = |name: &str| {
        observation
            .records
            .iter()
            .find(|r| r.kind == "NetBIOS node status" && r.name == name)
            .map(|r| r.value.clone())
    };
    let hostname = get("hostname_advertisement");
    let mac_address = get("mac_advertisement").filter(|mac| {
        mac.len() == 17
            && mac.split(':').count() == 6
            && mac
                .split(':')
                .all(|part| part.len() == 2 && u8::from_str_radix(part, 16).is_ok())
            && mac != "00:00:00:00:00:00"
    });
    if hostname.is_none() && mac_address.is_none() {
        return None;
    }
    Some(crate::native_metadata::Identity {
        source: "netbios-nbstat".into(),
        protocol: "NetBIOS".into(),
        product: "NetBIOS node".into(),
        hostname,
        mac_address,
        ..Default::default()
    })
}

fn addresses(bodies: &[&[u8]]) -> Result<Vec<Record>, Error> {
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    for body in bodies {
        if body.is_empty() || !body.len().is_multiple_of(6) {
            return Err(Error::InvalidResponse);
        }
        for item in body.chunks_exact(6) {
            let flags = word(item, 0)?;
            if flags & 0x1fff != 0 {
                return Err(Error::InvalidResponse);
            }
            let address = Ipv4Addr::from(
                <[u8; 4]>::try_from(&item[2..]).map_err(|_| Error::InvalidResponse)?,
            );
            if !seen.insert(address) {
                continue;
            }
            if seen.len() > 16 {
                return Err(Error::ByteLimit);
            }
            records.push(record(
                "NetBIOS name addresses",
                "address_advertisement",
                format!(
                    "{address}; group={}; flags=0x{flags:04x}",
                    flags & 0x8000 != 0
                ),
            ));
        }
    }
    Ok(records)
}
fn receive(socket: &mut Datagram<'_>, request: &[u8], buffer: &mut Vec<u8>) -> Result<(), Error> {
    socket.send(request)?;
    for _ in 0..8 {
        let bytes = socket.receive()?;
        if parse(request, &bytes).is_ok() {
            *buffer = bytes;
            return Ok(());
        }
    }
    Err(Error::InvalidResponse)
}
fn inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    interfaces: bool,
) -> Result<Vec<Record>, Error> {
    if !endpoint.address.is_ipv4() || endpoint.tls {
        return Err(Error::InvalidResponse);
    }
    let mut socket = Datagram::connect(
        endpoint,
        if interfaces {
            crate::native_wire::deadline(timeout)
        } else {
            std::time::Instant::now()
                + timeout.clamp(Duration::from_millis(1), Duration::from_secs(3))
        },
        active,
    )?;
    let mut random = [0; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let id = u16::from_be_bytes(random);
    let request = status_query(id);
    let mut reply = Vec::new();
    receive(&mut socket, &request, &mut reply)?;
    let (mut records, name) = match parse(&request, &reply)? {
        Reply::Error(code) => {
            return Ok(vec![record(
                "NetBIOS node status",
                "assessment",
                format!("Explicit response code {code}; node metadata not assessed"),
            )]);
        }
        Reply::Records(values) => node(values[0])?,
    };
    if !interfaces {
        return Ok(records);
    }
    if let Some(name) = name {
        let request = query(id.wrapping_add(1), name, 0x20);
        let result = (|| {
            receive(&mut socket, &request, &mut reply)?;
            match parse(&request, &reply)? {
                Reply::Records(bodies) => addresses(&bodies),
                Reply::Error(code) => Ok(vec![record(
                    "NetBIOS name addresses",
                    "assessment",
                    format!("Explicit response code {code}; address metadata not assessed"),
                )]),
            }
        })();
        match result {
            Ok(values) => records.extend(values),
            Err(error) => records.push(record(
                "NetBIOS name addresses",
                "assessment",
                error.reason().into(),
            )),
        };
    } else {
        records.push(record("NetBIOS name addresses","assessment","No supported active unique ASCII host name was advertised; no name-address request sent".into()));
    }
    Ok(records)
}
fn probe(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    interfaces: bool,
) -> UdpObservation {
    match inventory(endpoint,timeout,active,interfaces){
        Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"netbios".into(),records,evidence:"Complete correlated pinned IPv4 NBNS response with exact question/owner/type/class/record bounds and node-status statistics length. Up to 64 names (first 32 displayed) and optionally 16 name-address advertisements are supported. Negative response and continuation outcomes remain explicit. Names, suffixes, flags, MAC and returned addresses are unverified advertisements; no authenticated user, manufacturer, interface completeness, AD/DC identity or reachability is inferred. No broadcast, registration, session, returned-host query or target creation was performed".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"netbios".into(),records:vec![record("NetBIOS node status","assessment",error.reason().into())],evidence:"No complete supported correlated node-status reply was obtained; UDP reply receipt, silence or malformed data does not establish protocol identity, an empty inventory, secure configuration or port closure".into()},
    }
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    probe(endpoint, timeout, active, true)
}
pub fn node_probe(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    probe(endpoint, timeout, active, false)
}
#[cfg(test)]
#[path = "native_netbios_tests.rs"]
mod tests;
