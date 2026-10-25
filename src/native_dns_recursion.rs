// SPDX-License-Identifier: AGPL-3.0-only
//! Correlated nonrecursive/recursive DNS reply comparison; no upstream-observation claim.
use crate::{
    advanced::Record,
    native_wire::{Datagram, Endpoint, Error},
};
use std::{io::Read, time::Duration};
const QUESTION: &[u8] = b"\x07example\x03com\0\0\x01\0\x01";
fn request(id: u16, recursive: bool) -> Vec<u8> {
    let mut bytes = vec![0; 12];
    bytes[..2].copy_from_slice(&id.to_be_bytes());
    bytes[2] = u8::from(recursive);
    bytes[5] = 1;
    bytes.extend_from_slice(QUESTION);
    bytes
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
struct Reply {
    code: u8,
    available: bool,
    authoritative: bool,
    answers: u16,
}
fn parse(bytes: &[u8], id: u16, recursive: bool) -> Result<Reply, Error> {
    if bytes.len() < 12
        || bytes.len() > 8192
        || word(bytes, 0)? != id
        || bytes[2] & 0xfa != 0x80
        || bytes[2] & 1 != u8::from(recursive)
        || bytes[3] & 0x40 != 0
        || word(bytes, 4)? != 1
    {
        return Err(Error::InvalidResponse);
    }
    let counts = [word(bytes, 6)?, word(bytes, 8)?, word(bytes, 10)?];
    if counts
        .iter()
        .map(|value| usize::from(*value))
        .sum::<usize>()
        > 64
    {
        return Err(Error::ByteLimit);
    }
    let mut cursor = 12;
    let name = crate::advanced::name(bytes, &mut cursor).map_err(|_| Error::InvalidResponse)?;
    if !name.eq_ignore_ascii_case("example.com")
        || bytes.get(cursor..cursor + 4) != Some(&[0, 1, 0, 1])
    {
        return Err(Error::InvalidResponse);
    }
    cursor += 4;
    for count in counts {
        for _ in 0..count {
            crate::advanced::name(bytes, &mut cursor).map_err(|_| Error::InvalidResponse)?;
            let kind = word(bytes, cursor)?;
            let class = word(bytes, cursor + 2)?;
            let length = word(bytes, cursor + 8)? as usize;
            cursor += 10;
            let end = cursor
                .checked_add(length)
                .filter(|end| *end <= bytes.len())
                .ok_or(Error::InvalidResponse)?;
            if class == 1 && matches!(kind, 1 | 28) && length != if kind == 1 { 4 } else { 16 } {
                return Err(Error::InvalidResponse);
            }
            // RDATA is opaque and discarded; no address/name/authority content is trusted.
            cursor = end;
        }
    }
    if cursor != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(Reply {
        code: bytes[3] & 15,
        available: bytes[3] & 0x80 != 0,
        authoritative: bytes[2] & 4 != 0,
        answers: word(bytes, 6)?,
    })
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "DNS recursion metadata".into(),
        name: name.into(),
        value,
    }
}
pub fn inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Record> {
    let result = (|| {
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let mut random = [0; 4];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Connection)?;
        let first = u16::from_be_bytes([random[0], random[1]]);
        let candidate = u16::from_be_bytes([random[2], random[3]]);
        let second = if candidate == first {
            first.wrapping_add(1)
        } else {
            candidate
        };
        let mut records = Vec::new();
        for (recursive, id) in [(false, first), (true, second)] {
            let name = if recursive {
                "RD=1 reply"
            } else {
                "RD=0 reply"
            };
            let result = session
                .send(&request(id, recursive))
                .and_then(|_| session.receive())
                .and_then(|bytes| parse(&bytes, id, recursive));
            match result {
                Ok(reply) => {
                    records.push(record(name,format!("rcode={}; recursion_available_advertisement={}; authoritative_advertisement={}; answer_records={}",reply.code,reply.available,reply.authoritative,reply.answers)));
                    if recursive {
                        records.push(record("Recursive query assessment",match reply.code{
                        5=>"Selected recursive query refused; no broader denial or access-policy conclusion follows",
                        0|3 if reply.available=>"Correlated recursive-name query completed with RA advertised; cached, synthetic or local answers cannot be distinguished from an upstream recursive lookup",
                        0|3=>"Correlated name query completed without RA advertised; this does not prove all recursion is disabled",
                        _=>"Server returned an error; successful recursion and upstream reachability remain unassessed",
                    }.into()));
                    }
                }
                Err(error) => {
                    records.push(record(name, format!("Not assessed: {}", error.reason())))
                }
            }
        }
        records.push(record("Scope", "Two A/IN queries for reserved example.com, RD unset then set, distinct fresh transactions and one pinned UDP peer/deadline; returned records are discarded. No cache snooping, name guessing, transfer, update, target creation or direct upstream request. A selected resolver may perform its normal upstream lookup; RA alone never proves an open resolver, upstream recursion or vulnerability".into()));
        Ok(records)
    })();
    result
        .unwrap_or_else(|error: Error| vec![record("Recursion assessment", error.reason().into())])
}
#[cfg(test)]
#[path = "native_dns_recursion_tests.rs"]
mod tests;
