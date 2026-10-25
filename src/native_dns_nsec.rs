// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded explicit-zone NSEC/NSEC3 advertisements; no DNSSEC trust or cracking.
use crate::{
    native_dns_zone::{self, Name, Value},
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};
fn bitmap(bytes: &[u8]) -> Result<Vec<u16>, Error> {
    let mut at = 0;
    let mut prior = None;
    let mut types = Vec::new();
    while at < bytes.len() {
        let window = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        let size = *bytes.get(at + 1).ok_or(Error::InvalidResponse)? as usize;
        at += 2;
        if !(1..=32).contains(&size) || prior.is_some_and(|p| p >= window) {
            return Err(Error::InvalidResponse);
        }
        prior = Some(window);
        let bits = bytes.get(at..at + size).ok_or(Error::InvalidResponse)?;
        at += size;
        if bits.last() == Some(&0) {
            return Err(Error::InvalidResponse);
        }
        for (index, byte) in bits.iter().enumerate() {
            for bit in 0..8 {
                if byte & (0x80 >> bit) != 0 {
                    let kind = window as u16 * 256 + (index * 8 + bit) as u16;
                    if kind == 0 || types.len() == 128 {
                        return Err(Error::InvalidResponse);
                    }
                    types.push(kind);
                }
            }
        }
    }
    Ok(types)
}
fn display(name: &Name) -> Result<String, Error> {
    if name.is_empty()
        || name.iter().any(|l| {
            l.is_empty()
                || l.len() > 63
                || !(l == b"*"
                    || l.iter()
                        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(b)))
        })
    {
        return Err(Error::InvalidResponse);
    }
    let text = name
        .iter()
        .map(|l| std::str::from_utf8(l).map_err(|_| Error::InvalidResponse))
        .collect::<Result<Vec<_>, _>>()?
        .join(".");
    if text.len() > 253 {
        return Err(Error::InvalidResponse);
    }
    Ok(text)
}
fn nsec(bytes: &[u8]) -> Result<(Name, Vec<u16>), Error> {
    let mut at = 0;
    let mut name = Vec::new();
    loop {
        let length = *bytes.get(at).ok_or(Error::InvalidResponse)? as usize;
        at += 1;
        if length == 0 {
            break;
        }
        if length > 63 || name.len() == 32 {
            return Err(Error::InvalidResponse);
        }
        let label = bytes.get(at..at + length).ok_or(Error::InvalidResponse)?;
        at += length;
        name.push(label.iter().map(u8::to_ascii_lowercase).collect());
    }
    display(&name)?;
    let types = bitmap(&bytes[at..])?;
    if !types.contains(&47) {
        return Err(Error::InvalidResponse);
    }
    Ok((name, types))
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Parameters {
    iterations: u16,
    salt: Vec<u8>,
}
fn parameters(bytes: &[u8]) -> Result<(Parameters, usize), Error> {
    if bytes.len() < 5 || bytes[0] != 1 {
        return Err(Error::InvalidResponse);
    }
    let iterations = u16::from_be_bytes([bytes[2], bytes[3]]);
    let size = bytes[4] as usize;
    if iterations > 250 || size > 32 {
        return Err(Error::ByteLimit);
    }
    let salt = bytes
        .get(5..5 + size)
        .ok_or(Error::InvalidResponse)?
        .to_vec();
    Ok((Parameters { iterations, salt }, 5 + size))
}
fn nsec3(bytes: &[u8], expected: &Parameters) -> Result<([u8; 20], Vec<u16>, bool), Error> {
    let (params, at) = parameters(bytes)?;
    if &params != expected || bytes[1] > 1 || bytes.get(at) != Some(&20) {
        return Err(Error::InvalidResponse);
    }
    let next = bytes
        .get(at + 1..at + 21)
        .ok_or(Error::InvalidResponse)?
        .try_into()
        .map_err(|_| Error::InvalidResponse)?;
    let types = bitmap(bytes.get(at + 21..).ok_or(Error::InvalidResponse)?)?;
    Ok((next, types, bytes[1] == 1))
}
fn base32(bytes: &[u8; 20]) -> Vec<u8> {
    const ALPHABET: &[u8; 32] = b"0123456789abcdefghijklmnopqrstuv";
    let mut out = Vec::with_capacity(32);
    let mut carry = 0u16;
    let mut bits = 0;
    for byte in bytes {
        carry = (carry << 8) | *byte as u16;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((carry >> bits) & 31) as usize]);
        }
        carry &= (1 << bits) - 1;
    }
    out
}
fn hashed(zone: &Name, parameters: &Parameters) -> Result<[u8; 20], Error> {
    display(zone)?;
    let mut wire = Vec::new();
    for label in zone {
        wire.push(label.len() as u8);
        wire.extend(label.iter().map(u8::to_ascii_lowercase));
    }
    wire.push(0);
    wire.extend(&parameters.salt);
    let mut hash = crate::digest::sha1(&wire);
    for _ in 0..parameters.iterations {
        let mut input = hash.to_vec();
        input.extend(&parameters.salt);
        hash = crate::digest::sha1(&input);
    }
    Ok(hash)
}
fn query(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    name: &Name,
    kind: u16,
) -> Result<Vec<u8>, Error> {
    display(name)?;
    let reply = native_dns_zone::exchange(endpoint, deadline, active, name, kind, false)?;
    if reply.code != 0 || !reply.authoritative {
        return Err(Error::InvalidResponse);
    }
    let mut selected = reply
        .answers
        .into_iter()
        .filter(|r| r.owner == *name && r.kind == kind);
    let Value::Dnssec(bytes) = selected.next().ok_or(Error::InvalidResponse)?.value else {
        return Err(Error::InvalidResponse);
    };
    if selected.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    Ok(bytes)
}
fn row(id: &str, title: &str) -> ResultRow {
    ResultRow{id:id.into(),title:title.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported explicit-zone DNS denial-of-existence advertisement within the selected-peer budget; DNSSEC support, secure denial and global absence remain unassessed".into(),..Default::default()}
}
fn record(
    details: &mut BTreeMap<String, Vec<String>>,
    name: &Name,
    next: &Name,
    types: &[u16],
) -> Result<(), Error> {
    details
        .entry("Owner advertisements".into())
        .or_default()
        .push(display(name)?);
    details
        .entry("Next owner advertisements".into())
        .or_default()
        .push(display(next)?);
    details
        .entry("Type bitmap advertisements (first 32 types per owner)".into())
        .or_default()
        .push(format!(
            "{} types; first values: {:?}",
            types.len(),
            &types[..types.len().min(32)]
        ));
    Ok(())
}
fn nsec_walk(
    endpoint: Endpoint<'_>,
    zone: &Name,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut result = row(
        "native-dns-nsec-intervals",
        "Explicit-zone bounded NSEC interval advertisements",
    );
    let mut current = zone.clone();
    let mut seen = BTreeSet::new();
    let mut complete = false;
    let mut failure = None;
    for _ in 0..4 {
        if !seen.insert(current.clone()) {
            break;
        }
        let step = (|| {
            let bytes = query(endpoint, deadline, active, &current, 47)?;
            let (next, types) = nsec(&bytes)?;
            if next.len() < zone.len() || next[next.len() - zone.len()..] != *zone {
                return Err(Error::InvalidResponse);
            }
            record(&mut result.details, &current, &next, &types)?;
            Ok::<_, Error>(next)
        })();
        match step {
            Ok(next) => {
                if next == *zone {
                    complete = true;
                    break;
                }
                current = next;
            }
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    if !seen.is_empty() && result.details.contains_key("Owner advertisements") {
        result.status = "observed".into();
        result.evidence="At most four correlated authoritative NSEC queries through the same explicitly selected DNS TCP peer and original zone budget. Returned next names stay inside the configured zone; they become DNS metadata questions only, never scan targets or connection destinations. Uncompressed next-name framing and canonical bounded type bitmaps are required. Observed intervals are unauthenticated advertisements, not validated DNSSEC, a complete namespace, trust or vulnerability evidence. No recursive lookup, signatures, address follow-up or broad enumeration".into();
        result.details.insert(
            "Observed loop returned to initial owner".into(),
            vec![complete.to_string()],
        );
    }
    if let Some(error) = failure {
        result.details.insert(
            "Remaining interval assessment".into(),
            vec![error.reason().into()],
        );
    }
    result
}
fn nsec3_walk(
    endpoint: Endpoint<'_>,
    zone: &Name,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut result = row(
        "native-dns-nsec3-intervals",
        "Explicit-zone bounded NSEC3 hashed interval advertisements",
    );
    let outcome = (|| {
        let bytes = query(endpoint, deadline, active, zone, 51)?;
        let (params, end) = parameters(&bytes)?;
        if bytes[1] != 0 || end != bytes.len() {
            return Err(Error::InvalidResponse);
        }
        result.details.insert(
            "Advertised NSEC3 parameters".into(),
            vec![format!(
                "SHA-1; {} additional iterations; {} salt bytes; salt discarded",
                params.iterations,
                params.salt.len()
            )],
        );
        let first = hashed(zone, &params)?;
        let mut current = first;
        let mut seen = BTreeSet::new();
        let mut complete = false;
        let mut opt_out = 0;
        for _ in 0..4 {
            if !seen.insert(current) {
                break;
            }
            let mut name = vec![base32(&current)];
            name.extend(zone.clone());
            let bytes = query(endpoint, deadline, active, &name, 50)?;
            let (next, types, opt) = nsec3(&bytes, &params)?;
            let mut next_name = vec![base32(&next)];
            next_name.extend(zone.clone());
            record(&mut result.details, &name, &next_name, &types)?;
            opt_out += usize::from(opt);
            if next == first {
                complete = true;
                break;
            }
            current = next;
        }
        result.details.insert(
            "Observed hashed loop returned to initial hash".into(),
            vec![complete.to_string()],
        );
        result.details.insert(
            "Opt-out flag advertisements".into(),
            vec![opt_out.to_string()],
        );
        Ok::<_, Error>(())
    })();
    if result.details.contains_key("Owner advertisements") {
        result.status = "observed".into();
        result.evidence="One exact authoritative apex NSEC3PARAM query and at most four same-peer hashed-owner questions within the explicit zone and original budget. Only SHA-1 with at most 250 additional iterations and 32 salt bytes is supported; flags, parameter consistency, 20-byte next hashes and canonical bounded type bitmaps are checked. Hashed interval advertisements do not reveal original names or prove validated DNSSEC, completeness, trust, vulnerability or policy compliance. Salt values are discarded. No dictionary cracking, signatures, recursive lookup, returned-address connection or scan target expansion".into();
    }
    if let Err(error) = outcome {
        result.details.insert(
            "Remaining hashed interval assessment".into(),
            vec![error.reason().into()],
        );
    }
    result
}
pub fn run(
    endpoint: Endpoint<'_>,
    zone: &Name,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    vec![
        nsec_walk(endpoint, zone, deadline, active),
        nsec3_walk(endpoint, zone, deadline, active),
    ]
}
#[cfg(test)]
#[path = "native_dns_nsec_tests.rs"]
mod tests;
