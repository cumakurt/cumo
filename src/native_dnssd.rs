// SPDX-License-Identifier: AGPL-3.0-only
//! Directed legacy-unicast DNS-SD metadata; never resolve or contact advertised services.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{
    collections::BTreeSet,
    io::Read,
    time::{Duration, Instant},
};
type Name = Vec<Vec<u8>>;
fn meta() -> Name {
    ["_services", "_dns-sd", "_udp", "local"]
        .map(|s| s.as_bytes().to_vec())
        .to_vec()
}
fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
pub(crate) fn name(bytes: &[u8], at: &mut usize) -> Result<Name, Error> {
    let mut position = *at;
    let mut jumped = false;
    let mut labels = Vec::new();
    let mut visited = BTreeSet::new();
    let mut length = 1;
    for _ in 0..128 {
        if !visited.insert(position) {
            return Err(Error::InvalidResponse);
        }
        let first = *bytes.get(position).ok_or(Error::InvalidResponse)?;
        if first & 0xc0 == 0xc0 {
            let target = usize::from(word(bytes, position)? & 0x3fff);
            if target < 12 || target >= position {
                return Err(Error::InvalidResponse);
            }
            if !jumped {
                *at = position + 2;
            }
            position = target;
            jumped = true;
            continue;
        }
        if first > 63 {
            return Err(Error::InvalidResponse);
        }
        position += 1;
        if first == 0 {
            if !jumped {
                *at = position;
            }
            return Ok(labels);
        }
        length += usize::from(first) + 1;
        if length > 255 {
            return Err(Error::ByteLimit);
        }
        let end = position + usize::from(first);
        let label = bytes.get(position..end).ok_or(Error::InvalidResponse)?;
        labels.push(label.iter().map(u8::to_ascii_lowercase).collect());
        position = end;
    }
    Err(Error::ByteLimit)
}
fn query(owner: &Name, id: u16) -> Vec<u8> {
    let mut bytes = id.to_be_bytes().to_vec();
    bytes.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in owner {
        bytes.push(label.len() as u8);
        bytes.extend(label);
    }
    bytes.extend([0, 0, 12, 0, 1]); // PTR/IN, RD unset; ephemeral source requests a unicast reply.
    bytes
}
fn uncompressed(bytes: &[u8], mut at: usize, end: usize) -> bool {
    while at < end {
        match bytes[at] {
            0 => return at + 1 == end,
            length @ 1..=63 => at += usize::from(length) + 1,
            _ => return false,
        }
    }
    false
}
enum Value {
    Ptr(Name),
    Srv {
        port: u16,
        priority: u16,
        weight: u16,
        unavailable: bool,
    },
    Txt(usize),
    Other,
}
struct Rr {
    owner: Name,
    value: Value,
    alive: bool,
    answer: bool,
}
fn parse(bytes: &[u8], owner: &Name, id: u16) -> Result<Vec<Rr>, Error> {
    if !(12..=8192).contains(&bytes.len())
        || word(bytes, 0)? != id
        || word(bytes, 2)? & !0x0400 != 0x8000
        || word(bytes, 4)? != 1
    {
        return Err(Error::InvalidResponse);
    }
    let counts = [word(bytes, 6)?, word(bytes, 8)?, word(bytes, 10)?];
    if counts.iter().map(|n| usize::from(*n)).sum::<usize>() > 64 {
        return Err(Error::ByteLimit);
    }
    let mut at = 12;
    if name(bytes, &mut at)? != *owner || bytes.get(at..at + 4) != Some(&[0, 12, 0, 1]) {
        return Err(Error::InvalidResponse);
    }
    at += 4;
    let mut result = Vec::new();
    for (section, count) in counts.into_iter().enumerate() {
        for _ in 0..count {
            let owner = name(bytes, &mut at)?;
            let kind = word(bytes, at)?;
            // Legacy replies must not carry the multicast cache-flush bit.
            if word(bytes, at + 2)? != 1 {
                return Err(Error::InvalidResponse);
            }
            let ttl = bytes.get(at + 4..at + 8).ok_or(Error::InvalidResponse)?;
            let alive = ttl != [0; 4];
            let size = usize::from(word(bytes, at + 8)?);
            at += 10;
            let end = at
                .checked_add(size)
                .filter(|end| *end <= bytes.len())
                .ok_or(Error::InvalidResponse)?;
            let value = match kind {
                12 | 2 | 5 => {
                    let value = name(bytes, &mut at)?;
                    if at != end {
                        return Err(Error::InvalidResponse);
                    }
                    if kind == 12 {
                        Value::Ptr(value)
                    } else {
                        Value::Other
                    }
                }
                33 => {
                    let priority = word(bytes, at)?;
                    let weight = word(bytes, at + 2)?;
                    let port = word(bytes, at + 4)?;
                    at += 6;
                    if !uncompressed(bytes, at, end) {
                        return Err(Error::InvalidResponse);
                    }
                    let target = name(bytes, &mut at)?;
                    if at != end {
                        return Err(Error::InvalidResponse);
                    }
                    Value::Srv {
                        port,
                        priority,
                        weight,
                        unavailable: target.is_empty(),
                    }
                }
                16 => {
                    if size == 0 {
                        return Err(Error::InvalidResponse);
                    }
                    let mut count = 0;
                    while at < end {
                        let length = usize::from(bytes[at]);
                        at += 1;
                        at = at
                            .checked_add(length)
                            .filter(|n| *n <= end)
                            .ok_or(Error::InvalidResponse)?;
                        count += 1;
                        if count > 64 {
                            return Err(Error::ByteLimit);
                        }
                    }
                    Value::Txt(count)
                }
                1 if size != 4 => return Err(Error::InvalidResponse),
                28 if size != 16 => return Err(Error::InvalidResponse),
                _ => Value::Other,
            };
            at = end;
            result.push(Rr {
                owner,
                value,
                alive,
                answer: section == 0,
            });
        }
    }
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(result)
}
fn service(owner: &Name) -> Option<String> {
    if owner.len() != 3
        || owner[2] != b"local"
        || ![b"_tcp".as_slice(), b"_udp"].contains(&owner[1].as_slice())
    {
        return None;
    }
    let label = owner[0].strip_prefix(b"_")?;
    if label.is_empty()
        || label.len() > 15
        || !label.iter().any(u8::is_ascii_alphabetic)
        || label.first() == Some(&b'-')
        || label.last() == Some(&b'-')
        || label.windows(2).any(|pair| pair == b"--")
        || !label
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    {
        return None;
    }
    Some(
        owner
            .iter()
            .map(|part| std::str::from_utf8(part).unwrap())
            .collect::<Vec<_>>()
            .join("."),
    )
}
fn printer(owner: &Name) -> bool {
    owner.first().is_some_and(|label| {
        [
            b"_ipp".as_slice(),
            b"_ipps",
            b"_printer",
            b"_pdl-datastream",
            b"_scanner",
            b"_uscan",
            b"_uscans",
            b"_ica-networking",
        ]
        .contains(&label.as_slice())
    })
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "DNS-SD advertisement".into(),
        name: name.into(),
        value,
    }
}
fn exchange(socket: &mut Datagram<'_>, owner: &Name) -> Result<Vec<Rr>, Error> {
    let mut nonce = [0; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(|_| Error::Crypto)?;
    let id = u16::from_be_bytes(nonce).max(1);
    socket.send(&query(owner, id))?;
    parse(&socket.receive()?, owner, id)
}
fn types(rows: &[Rr]) -> (Vec<Name>, usize) {
    let mut names = Vec::new();
    let mut omitted = 0;
    for row in rows
        .iter()
        .filter(|row| row.alive && row.answer && row.owner == meta())
    {
        if let Value::Ptr(owner) = &row.value {
            if service(owner).is_some() {
                if !names.contains(owner) {
                    names.push(owner.clone());
                }
            } else {
                omitted += 1;
            }
        }
    }
    (names, omitted)
}
fn instance_summary(rows: &[Rr], owner: &Name) -> Vec<Record> {
    let mut instances = BTreeSet::new();
    for row in rows
        .iter()
        .filter(|row| row.alive && row.answer && row.owner == *owner)
    {
        if let Value::Ptr(instance) = &row.value
            && instance.len() == owner.len() + 1
            && instance[1..] == owner[..]
        {
            instances.insert(instance.clone());
        }
    }
    let mut srv = BTreeSet::new();
    let mut txt = 0;
    let mut txt_fields = 0;
    let mut unavailable = 0;
    for row in rows
        .iter()
        .filter(|row| row.alive && instances.contains(&row.owner))
    {
        match row.value {
            Value::Srv {
                unavailable: true, ..
            } => {
                unavailable += 1;
            }
            Value::Srv {
                port,
                priority,
                weight,
                unavailable: false,
            } => {
                srv.insert((port, priority, weight));
            }
            Value::Txt(count) => {
                txt += 1;
                txt_fields += count;
            }
            _ => (),
        }
    }
    let display = service(owner).unwrap();
    vec![
        record("service_type", display),
        record(
            "instance_response_count",
            format!(
                "{} distinct matching PTR instance names; {txt} TXT records/{txt_fields} strings discarded; {unavailable} unavailable SRV targets",
                instances.len()
            ),
        ),
        record(
            "srv_parameter_advertisements",
            format!(
                "{} unique port/priority/weight tuples; first 8: {}",
                srv.len(),
                srv.into_iter()
                    .take(8)
                    .map(|(port, priority, weight)| format!("{port}/{priority}/{weight}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ),
    ]
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    exclude_printers: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let mut records = Vec::new();
    let result = (|| {
        if !endpoint.is_unicast() || endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        let deadline = crate::native_wire::deadline(timeout);
        let mut socket = Datagram::connect(endpoint, deadline, active)?;
        if socket.local_address().port() == 5353 {
            return Err(Error::InvalidResponse);
        }
        let (names, omitted) = types(&exchange(&mut socket, &meta())?);
        records.push(record(
            "service_type_response_count",
            format!(
                "{} unique supported local types; {omitted} unsupported PTR targets omitted",
                names.len()
            ),
        ));
        let mut excluded = 0;
        let mut queried = 0;
        for owner in &names {
            if exclude_printers && printer(owner) {
                excluded += 1;
                continue;
            }
            if queried == 8 || Instant::now() >= deadline {
                break;
            }
            queried += 1;
            match exchange(&mut socket, owner) {
                Ok(rows) => records.extend(instance_summary(&rows, owner)),
                Err(error) => {
                    records.push(record("service_type", service(owner).unwrap()));
                    records.push(record(
                        "instance_assessment",
                        format!(
                            "Not assessed: {}; earlier type advertisements preserved",
                            error.reason()
                        ),
                    ));
                    if error == Error::Cancelled {
                        break;
                    }
                }
            }
        }
        records.push(record("coverage",format!("One selected peer/local-domain snapshot, at most 8 type follow-ups; {queried} attempted, {excluded} printer types excluded, {} other supported types not queried. TTL-zero, unrelated PTR/SRV/TXT and all instance/host/address/TXT contents discarded; no complete service or port inventory",names.len().saturating_sub(queried+excluded))));
        Ok(())
    })();
    let observed = result.is_ok();
    if let Err(error) = result {
        records.push(record("assessment", error.reason().into()));
    }
    UdpObservation { port:endpoint.address.port(), status:if observed { "responded" } else { "unknown" }.into(),protocol:if observed { "DNS-SD" } else { "DNS-SD (unverified)" }.into(),records,
        evidence:"Directed connected legacy-unicast PTR meta-query then at most eight advertised local service-type PTR queries under one deadline. Replies require echoed transaction/question, complete bounded DNS sections and exact PTR/SRV/TXT lengths; no cache-flush, truncation, unsupported opcode/rcode or trailing bytes. Only same-type single-instance PTR relationships can associate additional SRV parameter counts; raw label boundaries are preserved, not flattened into lookup names. Advertisement/partial outcomes remain separate. No multicast/broadcast, DNS recursion, domain expansion, instance/host lookup, returned address/port connection, TXT content retention, application request or credential occurs. Counts do not establish open TCP ports, installed OS/product, effective authentication or vulnerability".into() }
}
#[cfg(test)]
#[path = "native_dnssd_tests.rs"]
mod tests;
