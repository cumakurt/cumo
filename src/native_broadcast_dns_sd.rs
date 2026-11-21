// SPDX-License-Identifier: AGPL-3.0-only
//! Local DNS-SD / mDNS PTR meta-query broadcast; service-type advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-dns-service-discovery";
const TITLE: &str = "DNS service discovery broadcast";
const PORT: u16 = 5353;
const MDNS: Ipv4Addr = Ipv4Addr::new(224, 0, 0, 251);
const QUERY_ID: u16 = 0; // mDNS queries conventionally use transaction id 0

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DnsSdServiceType {
    pub name: String,
}

fn label(bytes: &mut Vec<u8>, text: &str) {
    let raw = text.as_bytes();
    bytes.push(raw.len() as u8);
    bytes.extend(raw);
}

fn meta_query() -> Vec<u8> {
    let mut bytes = QUERY_ID.to_be_bytes().to_vec();
    // flags=0, qdcount=1, an/ns/ar=0
    bytes.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for part in ["_services", "_dns-sd", "_udp", "local"] {
        label(&mut bytes, part);
    }
    bytes.push(0);
    bytes.extend([0, 12, 0, 1]); // PTR IN
    bytes
}

fn read_name(bytes: &[u8], at: &mut usize) -> Result<Vec<String>, &'static str> {
    let mut labels = Vec::new();
    let mut position = *at;
    let mut jumped = false;
    let mut guard = 0;
    loop {
        guard += 1;
        if guard > 64 || position >= bytes.len() {
            return Err("DNS-SD name is malformed");
        }
        let first = bytes[position];
        if first & 0xc0 == 0xc0 {
            if position + 1 >= bytes.len() {
                return Err("DNS-SD compression pointer is truncated");
            }
            let target = (((first as usize) & 0x3f) << 8) | bytes[position + 1] as usize;
            if target < 12 || target >= position {
                return Err("DNS-SD compression pointer is invalid");
            }
            if !jumped {
                *at = position + 2;
            }
            position = target;
            jumped = true;
            continue;
        }
        position += 1;
        if first == 0 {
            if !jumped {
                *at = position;
            }
            return Ok(labels);
        }
        if first > 63 || position + first as usize > bytes.len() {
            return Err("DNS-SD label length is invalid");
        }
        let end = position + first as usize;
        let label = std::str::from_utf8(&bytes[position..end])
            .map_err(|_| "DNS-SD label is not UTF-8")?
            .to_ascii_lowercase();
        if label.is_empty() || label.len() > 63 {
            return Err("DNS-SD label bounds were exceeded");
        }
        labels.push(label);
        position = end;
    }
}

pub(crate) fn parse_service_types(bytes: &[u8]) -> Result<Vec<DnsSdServiceType>, &'static str> {
    if bytes.len() < 12 || bytes.len() > 8192 {
        return Err("DNS-SD reply length is outside the supported bound");
    }
    let id = u16::from_be_bytes([bytes[0], bytes[1]]);
    if id != QUERY_ID {
        return Err("DNS-SD transaction id does not match the query");
    }
    let flags = u16::from_be_bytes([bytes[2], bytes[3]]);
    if flags & 0x8000 == 0 {
        return Err("DNS-SD reply QR bit is not set");
    }
    let qd = u16::from_be_bytes([bytes[4], bytes[5]]) as usize;
    let an = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    let ns = u16::from_be_bytes([bytes[8], bytes[9]]) as usize;
    let ar = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
    if qd + an + ns + ar == 0 || qd + an + ns + ar > 64 {
        return Err("DNS-SD section counts are outside the supported bound");
    }
    let mut at = 12;
    for _ in 0..qd {
        let _ = read_name(bytes, &mut at)?;
        if at + 4 > bytes.len() {
            return Err("DNS-SD question is truncated");
        }
        at += 4;
    }
    let mut services = Vec::new();
    let mut seen = BTreeSet::new();
    for _ in 0..(an + ns + ar) {
        let owner = read_name(bytes, &mut at)?;
        if at + 10 > bytes.len() {
            return Err("DNS-SD resource record header is truncated");
        }
        let rtype = u16::from_be_bytes([bytes[at], bytes[at + 1]]);
        let _class = u16::from_be_bytes([bytes[at + 2], bytes[at + 3]]);
        let rdlen = u16::from_be_bytes([bytes[at + 8], bytes[at + 9]]) as usize;
        at += 10;
        let end = at
            .checked_add(rdlen)
            .filter(|end| *end <= bytes.len())
            .ok_or("DNS-SD rdata overruns the datagram")?;
        if rtype == 12 {
            let mut rdata_at = at;
            let target = read_name(bytes, &mut rdata_at)?;
            if rdata_at != end {
                return Err("DNS-SD PTR rdata has trailing bytes");
            }
            // Meta-query answers point at service types such as _http._tcp.local.
            if target.len() == 3
                && target[2] == "local"
                && (target[1] == "_tcp" || target[1] == "_udp")
                && target[0].starts_with('_')
            {
                let name = target.join(".");
                if seen.insert(name.clone()) {
                    services.push(DnsSdServiceType { name });
                }
            } else if owner
                == ["_services", "_dns-sd", "_udp", "local"]
                    .into_iter()
                    .map(str::to_string)
                    .collect::<Vec<_>>()
            {
                // Accept PTR targets even when compression left owner as meta name.
                let name = target.join(".");
                if seen.insert(name.clone()) && name.contains("._") {
                    services.push(DnsSdServiceType { name });
                }
            }
        }
        at = end;
        if services.len() >= MAX_REPLIES {
            break;
        }
    }
    if services.is_empty() {
        return Err("DNS-SD reply contained no supported service-type PTR advertisements");
    }
    Ok(services)
}

pub(crate) fn rows_from_services(
    from: SocketAddr,
    services: &[DnsSdServiceType],
) -> Vec<ResultRow> {
    if services.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching DNS-SD service-type advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = services
        .iter()
        .take(MAX_REPLIES)
        .map(|svc| format!("{} type={}", from.ip(), svc.name))
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} DNS-SD service-type PTR advertisement(s) via one bounded mDNS meta-query; service names are advertisements only and were not followed as scan targets; no SRV/A/AAAA follow-up or application request was attempted",
            summaries.len()
        ),
        vec![("dns_sd_service_type_advertisements".into(), summaries)],
    )]
}

/// Runs the meta-query through an injectable reply collector. Production uses
/// [`native_broadcast_scope::collect_ipv4`]; tests supply a collector that never
/// touches the network so the outcome does not depend on local mDNS responders.
fn discover_with_collector<F>(scope: &mut Scope<'_>, collect: F) -> Vec<ResultRow>
where
    F: FnOnce(&mut Scope<'_>, SocketAddr, &[u8]) -> Result<Vec<(SocketAddr, Vec<u8>)>, String>,
{
    let destination = SocketAddr::new(IpAddr::V4(MDNS), PORT);
    match collect(scope, destination, &meta_query()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("DNS-SD meta-query was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut merged = Vec::new();
            let mut seen = BTreeSet::new();
            let mut source = None;
            for (from, bytes) in replies {
                let Ok(services) = parse_service_types(&bytes) else {
                    continue;
                };
                if source.is_none() {
                    source = Some(from);
                }
                for svc in services {
                    if seen.insert(svc.name.clone()) {
                        merged.push(svc);
                    }
                    if merged.len() >= MAX_REPLIES {
                        break;
                    }
                }
                if merged.len() >= MAX_REPLIES {
                    break;
                }
            }
            match source {
                Some(from) => rows_from_services(from, &merged),
                None => {
                    rows_from_services(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0), &[])
                }
            }
        }
    }
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    discover_with_collector(scope, native_broadcast_scope::collect_ipv4)
}

#[cfg(test)]
#[path = "native_broadcast_dns_sd_tests.rs"]
mod tests;
