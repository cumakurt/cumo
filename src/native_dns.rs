// SPDX-License-Identifier: AGPL-3.0-only
//! Nonrecursive, endpoint-pinned DNS identity queries over TCP and UDP.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Read,
    time::{Duration, Instant},
};
type Details = BTreeMap<String, Vec<String>>;
#[cfg(test)]
#[path = "native_dns_tests.rs"]
mod tests;
fn query(name: &str, nsid: bool) -> Result<Vec<u8>, Error> {
    let mut bytes = vec![0; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes[..2]))
        .map_err(|_| Error::Connection)?;
    bytes[5] = 1;
    for label in name.split('.') {
        bytes.push(label.len() as u8);
        bytes.extend(label.as_bytes());
    }
    bytes.extend([0, 0, 16, 0, 3]); // TXT, CHAOS; RD is deliberately unset.
    if nsid {
        bytes[11] = 1;
        bytes.extend([0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 4, 0, 3, 0, 0]);
    }
    Ok(bytes)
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
fn parse(request: &[u8], reply: &[u8], expected: &str) -> Result<Details, Error> {
    if reply.len() < 12
        || reply.len() > 8192
        || reply[..2] != request[..2]
        || reply[2] & 0xfa != 0x80
        || word(reply, 4)? != 1
    {
        return Err(Error::InvalidResponse);
    }
    let counts = [word(reply, 6)?, word(reply, 8)?, word(reply, 10)?];
    if counts
        .iter()
        .map(|count| usize::from(*count))
        .sum::<usize>()
        > 64
    {
        return Err(Error::ByteLimit);
    }
    let mut at = 12;
    let name = crate::advanced::name(reply, &mut at).map_err(|_| Error::InvalidResponse)?;
    if !name.eq_ignore_ascii_case(expected)
        || reply.get(at..at + 4) != Some([0, 16, 0, 3].as_slice())
    {
        return Err(Error::InvalidResponse);
    }
    at += 4;
    let rcode = reply[3] & 15;
    let mut details =
        Details::from([(format!("{expected} response code"), vec![rcode.to_string()])]);
    let mut nsid_seen = false;
    let mut opt_seen = false;
    for (section, count) in counts.into_iter().enumerate() {
        for _ in 0..count {
            let owner =
                crate::advanced::name(reply, &mut at).map_err(|_| Error::InvalidResponse)?;
            let kind = word(reply, at)?;
            let class = word(reply, at + 2)?;
            let ttl = reply.get(at + 4..at + 8).ok_or(Error::InvalidResponse)?;
            let size = usize::from(word(reply, at + 8)?);
            at += 10;
            let body = reply.get(at..at + size).ok_or(Error::InvalidResponse)?;
            at += size;
            if section == 0
                && kind == 16
                && class == 3
                && owner.eq_ignore_ascii_case(expected)
                && rcode == 0
            {
                let mut offset = 0;
                let mut combined = Vec::new();
                while offset < body.len() {
                    let size = usize::from(body[offset]);
                    offset += 1;
                    combined.extend(
                        body.get(offset..offset + size)
                            .ok_or(Error::InvalidResponse)?,
                    );
                    offset += size;
                    if combined.len() > 512 {
                        return Err(Error::ByteLimit);
                    }
                }
                let value = std::str::from_utf8(&combined).map_err(|_| Error::InvalidResponse)?;
                if value.chars().any(char::is_control) {
                    return Err(Error::InvalidResponse);
                }
                details
                    .entry(expected.into())
                    .or_default()
                    .push(value.into());
            }
            if kind == 41 {
                if opt_seen || section != 2 || !owner.is_empty() || ttl[0] != 0 || ttl[1] != 0 {
                    return Err(Error::InvalidResponse);
                }
                opt_seen = true;
                let mut offset = 0;
                while offset < body.len() {
                    let code = word(body, offset)?;
                    let size = usize::from(word(body, offset + 2)?);
                    offset += 4;
                    let option = body
                        .get(offset..offset + size)
                        .ok_or(Error::InvalidResponse)?;
                    offset += size;
                    if code == 3 {
                        if nsid_seen || size > 256 {
                            return Err(Error::InvalidResponse);
                        }
                        nsid_seen = true;
                        details.insert(
                            "NSID hexadecimal".into(),
                            vec![option.iter().map(|b| format!("{b:02x}")).collect()],
                        );
                        if let Ok(text) = std::str::from_utf8(option)
                            && !text.chars().any(char::is_control)
                        {
                            details.insert("NSID text".into(), vec![text.into()]);
                        }
                    }
                }
            }
        }
    }
    if at != reply.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(details)
}
fn exchange_udp(
    endpoint: Endpoint<'_>,
    request: &[u8],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, Error> {
    let mut session = crate::native_wire::Datagram::connect(endpoint, deadline, active)?;
    session.send(request)?;
    session.receive()
}
fn inventory(
    endpoint: Endpoint<'_>,
    udp: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Details, Error> {
    let deadline = crate::native_wire::deadline(timeout);
    let mut details = Details::new();
    let mut observed = false;
    for (name, nsid) in [("id.server", true), ("version.bind", false)] {
        let result = (|| {
            let request = query(name, nsid)?;
            let reply = if udp {
                exchange_udp(endpoint, &request, deadline, active)?
            } else {
                let mut session = Session::connect(endpoint, deadline, &mut *active)?;
                let mut frame = (request.len() as u16).to_be_bytes().to_vec();
                frame.extend(&request);
                session.send(&frame)?;
                let size = u16::from_be_bytes(
                    session
                        .exact(2)?
                        .try_into()
                        .map_err(|_| Error::InvalidResponse)?,
                ) as usize;
                if !(12..=8192).contains(&size) {
                    return Err(Error::ByteLimit);
                }
                session.exact(size)?
            };
            parse(&request, &reply, name)
        })();
        match result {
            Ok(values) => {
                observed = true;
                for (key, values) in values {
                    let entry = details.entry(key).or_default();
                    for value in values {
                        if !entry.contains(&value) {
                            entry.push(value);
                        }
                    }
                }
            }
            Err(error) => {
                details.insert(format!("{name} assessment"), vec![error.reason().into()]);
            }
        }
    }
    if !observed {
        return Err(Error::InvalidResponse);
    }
    Ok(details)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    Ok(ResultRow {
        id:"native-dns-nsid".into(), title:"DNS nameserver identity".into(), status:"observed".into(), severity:"info".into(),
        details:inventory(endpoint, false, timeout, active)?,
        evidence:"Correlated bounded nonrecursive CHAOS TXT queries for id.server/version.bind and EDNS NSID; response codes and incomplete subqueries are retained. Returned names are not followed and advertisements do not prove product/CVE applicability".into(),
        recommendation:"Review intentional DNS identity disclosure and independently verify advertised product versions".into(),
    })
}
pub fn udp(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<crate::advanced::Record> {
    let details = inventory(endpoint, true, timeout, active).unwrap_or_else(|error| {
        Details::from([("Identity assessment".into(), vec![error.reason().into()])])
    });
    details
        .into_iter()
        .flat_map(|(name, values)| {
            values
                .into_iter()
                .map(move |value| crate::advanced::Record {
                    kind: "DNS identity".into(),
                    name: name.clone(),
                    value,
                })
        })
        .collect()
}
