// SPDX-License-Identifier: AGPL-3.0-only
//! One explicitly enabled legacy monitor lookup. Advertised clients are never targets.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

const MAX_PACKETS: usize = 8;
const MAX_ENTRIES: usize = 48;
const MAX_BYTES: usize = 4096;
const ITEM_SIZE: usize = 72;

struct Packet<'a> {
    more: bool,
    error: u8,
    records: &'a [u8],
}
fn packet(bytes: &[u8], sequence: usize) -> Result<Packet<'_>, Error> {
    if bytes.len() < 8 || bytes.len() > 508 {
        return Err(Error::InvalidResponse);
    }
    let first = bytes[0];
    let error_count = u16::from_be_bytes([bytes[4], bytes[5]]);
    let size = u16::from_be_bytes([bytes[6], bytes[7]]);
    let error = (error_count >> 12) as u8;
    let count = usize::from(error_count & 0xfff);
    let more = first & 0x40 != 0;
    if first & !0x40 != 0x97
        || bytes[1] != sequence as u8
        || bytes[2..4] != [3, 42]
        || size & 0xf000 != 0
    {
        return Err(Error::InvalidResponse);
    }
    if error != 0 {
        if sequence != 0
            || more
            || ![1, 2, 3, 4, 7].contains(&error)
            || count != 0
            || size != 0
            || bytes.len() != 8
        {
            return Err(Error::InvalidResponse);
        }
    } else if size as usize != ITEM_SIZE
        || !(1..=6).contains(&count)
        || bytes.len() != 8 + count * ITEM_SIZE
    {
        return Err(Error::InvalidResponse);
    }
    Ok(Packet {
        more,
        error,
        records: &bytes[8..],
    })
}
fn number(bytes: &[u8]) -> u32 {
    u32::from_be_bytes(bytes.try_into().unwrap())
}
fn client(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() != ITEM_SIZE || !(1..=7).contains(&bytes[30]) || !(1..=4).contains(&bytes[31]) {
        return Err(Error::InvalidResponse);
    }
    // Historical ntpd encoded v6_flag in host order. Accept either representation
    // of exactly one, never infer the family from stale inactive address fields.
    let (source, destination) = match &bytes[32..36] {
        [0, 0, 0, 0] => (
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[16..20]).unwrap())),
            IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[20..24]).unwrap())),
        ),
        [1, 0, 0, 0] | [0, 0, 0, 1] => (
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&bytes[40..56]).unwrap(),
            )),
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&bytes[56..72]).unwrap(),
            )),
        ),
        _ => return Err(Error::InvalidResponse),
    };
    Ok(format!(
        "client={source}; source_port={}; destination={destination}; packets={}; last_seen_seconds={}; mode={}; version={}; destination_flags=0x{:08x}",
        u16::from_be_bytes([bytes[28], bytes[29]]),
        number(&bytes[12..16]),
        number(&bytes[4..8]),
        bytes[30],
        bytes[31],
        number(&bytes[24..28]),
    ))
}
fn report(entries: Vec<String>, packets: usize, outcome: String, error: Option<u8>) -> ResultRow {
    let observed = !entries.is_empty();
    let mut details = BTreeMap::from([
        (
            "Validated monitor packets".into(),
            vec![packets.to_string()],
        ),
        ("Inventory boundary".into(), vec![outcome]),
    ]);
    if observed {
        details.insert("Unverified client advertisements".into(), entries);
    }
    if let Some(code) = error {
        details.insert("Legacy monitor error".into(), vec![code.to_string()]);
    }
    ResultRow {
        id: "native-ntp-monlist".into(), title: "NTP legacy monitor client advertisements".into(),
        status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "One 48-byte NTPv2 mode7 implementation3 MON_GETLIST_1 request (opcode42) to the selected unicast UDP endpoint. At most eight strictly ordered response packets, 48 entries and 4096 response bytes, under one cancellation-aware deadline. Exact source address/port, response/version/mode, authentication absence, implementation/opcode, error, sequence/more, counts and 72-byte IPv4/IPv6 record framing are checked. Legacy host-order IPv6 flags are supported. No transaction nonce or authentication exists: client/destination addresses, counts and ages are unverified historical advertisements, never identity or reachability proof. Bounded or interrupted inventory remains incomplete; no modern MRU inventory or vulnerability/amplification conclusion. No retry, implementation fallback, spoofing, broadcast, stress, configuration change or returned-address follow-up.".into(),
        recommendation: "Restrict unintended legacy monitor disclosure and verify current NTP monitoring access policy".into(),
    }
}
pub fn query(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut transport = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut request = [0; 48];
    request[..4].copy_from_slice(&[0x17, 0, 3, 42]);
    transport.send(&request)?;
    let mut entries = Vec::new();
    let mut packets = 0;
    let mut bytes = 0usize;
    let mut outcome =
        "Packet cap reached with more responses advertised; incomplete inventory".to_owned();
    for sequence in 0..MAX_PACKETS {
        let received = (|| {
            let received = transport.receive()?;
            bytes = bytes.checked_add(received.len()).ok_or(Error::ByteLimit)?;
            if bytes > MAX_BYTES {
                return Err(Error::ByteLimit);
            }
            let parsed = packet(&received, sequence)?;
            if entries.len() + parsed.records.len() / ITEM_SIZE > MAX_ENTRIES {
                return Err(Error::ByteLimit);
            }
            let records = parsed
                .records
                .chunks_exact(ITEM_SIZE)
                .map(client)
                .collect::<Result<Vec<_>, _>>()?;
            Ok((parsed.more, parsed.error, records))
        })();
        match received {
            Ok((more, error, records)) => {
                packets += 1;
                if error != 0 {
                    return Ok(report(entries, packets, "Server rejected or has no legacy monitor data; no client inventory established".into(), Some(error)));
                }
                entries.extend(records);
                if !more {
                    outcome = "Terminal response received for this unauthenticated legacy snapshot; completeness beyond this exchange is unverified".into();
                    break;
                }
            }
            Err(Error::Cancelled) => return Err(Error::Cancelled),
            Err(error) if entries.is_empty() => return Err(error),
            Err(error) => {
                outcome = format!(
                    "Validated prior packets retained; incomplete inventory: {}",
                    error.reason()
                );
                break;
            }
        }
    }
    Ok(report(entries, packets, outcome, None))
}

#[cfg(test)]
#[path = "native_ntp_monitor_tests.rs"]
mod tests;
