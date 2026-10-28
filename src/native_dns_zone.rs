// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit-zone diagnostics pinned to one selected DNS peer; no scan expansion.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::{Duration, Instant},
};
pub(crate) type Name = Vec<Vec<u8>>;
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Value {
    Address(IpAddr),
    Mx(u16, Name),
    Txt(Vec<String>),
    Name(Name),
    Srv(u16, u16, u16, Name),
    Soa(Name, Name, [u32; 5]),
    Dnssec(Vec<u8>),
    Other,
}
#[derive(Debug, Clone)]
pub(crate) struct Rr {
    pub(crate) owner: Name,
    pub(crate) kind: u16,
    pub(crate) value: Value,
}
pub(crate) struct Reply {
    pub(crate) code: u8,
    pub(crate) authoritative: bool,
    pub(crate) answers: Vec<Rr>,
    ecs: Option<u8>,
}
pub fn validate_zone(zone: &str) -> Result<(), String> {
    if zone.is_empty() {
        return Ok(());
    }
    let zone = zone.strip_suffix('.').unwrap_or(zone);
    if zone.len() > 253
        || zone.parse::<IpAddr>().is_ok()
        || zone.split('.').count() < 2
        || zone.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(
            "DNS zone must be an explicit ASCII domain with at least two valid labels".into(),
        );
    }
    Ok(())
}
pub(crate) fn owner(zone: &str) -> Name {
    zone.trim_end_matches('.')
        .split('.')
        .map(|s| s.to_ascii_lowercase().into_bytes())
        .collect()
}
fn display(name: &Name) -> Result<String, Error> {
    if name.iter().any(|s| {
        s.is_empty()
            || s.iter()
                .any(|b| !b.is_ascii_alphanumeric() && !b"-_".contains(b))
    }) {
        return Err(Error::InvalidResponse);
    }
    Ok(name
        .iter()
        .map(|s| std::str::from_utf8(s).unwrap())
        .collect::<Vec<_>>()
        .join("."))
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
fn query(name: &Name, kind: u16, ecs: bool) -> Result<Vec<u8>, Error> {
    let mut out = vec![0; 12];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut out[..2]))
        .map_err(|_| Error::Connection)?;
    out[5] = 1;
    for label in name {
        if label.is_empty() || label.len() > 63 {
            return Err(Error::InvalidResponse);
        }
        out.push(label.len() as u8);
        out.extend(label);
    }
    out.push(0);
    out.extend(kind.to_be_bytes());
    out.extend([0, 1]);
    if ecs {
        out[11] = 1;
        out.extend([
            0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 11, 0, 8, 0, 7, 0, 1, 24, 0, 192, 0, 2,
        ]);
    }
    Ok(out)
}
fn parse(
    request: &[u8],
    bytes: &[u8],
    name: &Name,
    kind: u16,
    first: bool,
) -> Result<Reply, Error> {
    if bytes.len() < 12
        || bytes.len() > 8192
        || bytes[..2] != request[..2]
        || bytes[2] & 0xfa != 0x80
        || bytes[3] & 0x40 != 0
    {
        return Err(Error::InvalidResponse);
    }
    let questions = word(bytes, 4)?;
    if questions > 1 || (first && questions != 1) {
        return Err(Error::InvalidResponse);
    }
    let counts = [word(bytes, 6)?, word(bytes, 8)?, word(bytes, 10)?];
    if counts.iter().map(|n| usize::from(*n)).sum::<usize>() > 64 {
        return Err(Error::ByteLimit);
    }
    let mut at = 12;
    if questions == 1 {
        if crate::native_dnssd::name(bytes, &mut at)? != *name
            || word(bytes, at)? != kind
            || word(bytes, at + 2)? != 1
        {
            return Err(Error::InvalidResponse);
        }
        at += 4;
    }
    let mut answers = Vec::new();
    let mut ecs = None;
    let mut opt = false;
    for (section, count) in counts.into_iter().enumerate() {
        for _ in 0..count {
            let rrname = crate::native_dnssd::name(bytes, &mut at)?;
            let rrkind = word(bytes, at)?;
            let class = word(bytes, at + 2)?;
            let ttl = bytes.get(at + 4..at + 8).ok_or(Error::InvalidResponse)?;
            let size = usize::from(word(bytes, at + 8)?);
            at += 10;
            let end = at
                .checked_add(size)
                .filter(|e| *e <= bytes.len())
                .ok_or(Error::InvalidResponse)?;
            let value = if class == 1 {
                match rrkind {
                    1 if size == 4 => Value::Address(
                        Ipv4Addr::new(bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3])
                            .into(),
                    ),
                    28 if size == 16 => Value::Address(
                        Ipv6Addr::from(<[u8; 16]>::try_from(&bytes[at..end]).unwrap()).into(),
                    ),
                    1 | 28 => return Err(Error::InvalidResponse),
                    2 | 5 | 12 => {
                        let mut offset = at;
                        let value = crate::native_dnssd::name(bytes, &mut offset)?;
                        if offset != end {
                            return Err(Error::InvalidResponse);
                        }
                        display(&value)?;
                        Value::Name(value)
                    }
                    15 => {
                        if size < 3 {
                            return Err(Error::InvalidResponse);
                        }
                        let mut offset = at + 2;
                        let host = crate::native_dnssd::name(bytes, &mut offset)?;
                        if offset != end {
                            return Err(Error::InvalidResponse);
                        }
                        if !host.is_empty() {
                            display(&host)?;
                        }
                        Value::Mx(word(bytes, at)?, host)
                    }
                    16 => {
                        let mut offset = at;
                        let mut chunks = Vec::new();
                        while offset < end {
                            let size = usize::from(bytes[offset]);
                            offset += 1;
                            if offset + size > end || chunks.len() >= 16 {
                                return Err(Error::InvalidResponse);
                            }
                            let value = std::str::from_utf8(&bytes[offset..offset + size])
                                .map_err(|_| Error::InvalidResponse)?;
                            if value.chars().any(char::is_control) {
                                return Err(Error::InvalidResponse);
                            }
                            chunks.push(value.to_owned());
                            offset += size;
                        }
                        if chunks.is_empty() {
                            return Err(Error::InvalidResponse);
                        }
                        Value::Txt(chunks)
                    }
                    33 => {
                        if size < 7 {
                            return Err(Error::InvalidResponse);
                        }
                        let mut offset = at + 6;
                        let value = crate::native_dnssd::name(bytes, &mut offset)?;
                        if offset != end {
                            return Err(Error::InvalidResponse);
                        }
                        display(&value)?;
                        Value::Srv(
                            word(bytes, at)?,
                            word(bytes, at + 2)?,
                            word(bytes, at + 4)?,
                            value,
                        )
                    }
                    6 => {
                        let mut offset = at;
                        let primary = crate::native_dnssd::name(bytes, &mut offset)?;
                        let mailbox = crate::native_dnssd::name(bytes, &mut offset)?;
                        if offset + 20 != end {
                            return Err(Error::InvalidResponse);
                        }
                        display(&primary)?;
                        let mut numbers = [0; 5];
                        for (i, n) in numbers.iter_mut().enumerate() {
                            *n = u32::from_be_bytes(
                                bytes[offset + i * 4..offset + i * 4 + 4]
                                    .try_into()
                                    .unwrap(),
                            );
                        }
                        Value::Soa(primary, mailbox, numbers)
                    }
                    47 | 50 | 51 => Value::Dnssec(bytes[at..end].to_vec()),
                    _ => Value::Other,
                }
            } else {
                Value::Other
            };
            if rrkind == 41 {
                if opt || section != 2 || !rrname.is_empty() || ttl[..2] != [0, 0] {
                    return Err(Error::InvalidResponse);
                }
                opt = true;
                let mut offset = at;
                while offset < end {
                    let option = word(bytes, offset)?;
                    let length = usize::from(word(bytes, offset + 2)?);
                    offset += 4;
                    if offset + length > end {
                        return Err(Error::InvalidResponse);
                    }
                    if option == 8 {
                        let payload = &bytes[offset..offset + length];
                        if ecs.is_some()
                            || payload.len() != 7
                            || payload[..3] != [0, 1, 24]
                            || payload[3] > 24
                            || payload[4..] != [192, 0, 2]
                            || request[11] != 1
                        {
                            return Err(Error::InvalidResponse);
                        }
                        ecs = Some(payload[3]);
                    }
                    offset += length;
                }
            }
            if section == 0 && class == 1 {
                answers.push(Rr {
                    owner: rrname,
                    kind: rrkind,
                    value,
                });
            }
            at = end;
        }
    }
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(Reply {
        code: bytes[3] & 15,
        authoritative: bytes[2] & 4 != 0,
        answers,
        ecs,
    })
}
fn receive(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let length = session.exact(2)?;
    let size = usize::from(u16::from_be_bytes(length.try_into().unwrap()));
    if !(12..=8192).contains(&size) {
        return Err(Error::ByteLimit);
    }
    session.exact(size)
}
pub(crate) fn exchange(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    name: &Name,
    kind: u16,
    ecs: bool,
) -> Result<Reply, Error> {
    let request = query(name, kind, ecs)?;
    let mut session = Session::connect(
        endpoint,
        deadline.min(Instant::now() + Duration::from_millis(350)),
        active,
    )?;
    let mut framed = (request.len() as u16).to_be_bytes().to_vec();
    framed.extend(&request);
    session.send(&framed)?;
    parse(&request, &receive(&mut session)?, name, kind, true)
}
fn row(id: &str, title: &str) -> ResultRow {
    ResultRow{id:id.into(),title:title.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported result within the explicit selected-zone diagnostic budget; absence of evidence is not secure configuration".into(),..Default::default()}
}
fn observed(row: &mut ResultRow, details: BTreeMap<String, Vec<String>>) {
    row.status = "observed".into();
    row.details = details;
    row.evidence="Bounded fixed queries for an explicitly configured zone use only the pinned selected DNS TCP peer, nonrecursive RD=0 requests, random transaction IDs, exact questions and complete supported framing. Returned names and addresses are advertisements only; no returned-address connection, recursive lookup, target expansion, DNSSEC validation, global consistency, availability, trust or vulnerability conclusion follows".into();
}
fn reverse(address: IpAddr) -> Name {
    match address {
        IpAddr::V4(ip) => owner(&format!(
            "{}.{}.{}.{}.in-addr.arpa",
            ip.octets()[3],
            ip.octets()[2],
            ip.octets()[1],
            ip.octets()[0]
        )),
        IpAddr::V6(ip) => {
            let hex = format!("{:032x}", u128::from(ip));
            owner(&format!(
                "{}.ip6.arpa",
                hex.chars()
                    .rev()
                    .map(|c| c.to_string())
                    .collect::<Vec<_>>()
                    .join(".")
            ))
        }
    }
}
fn axfr(
    endpoint: Endpoint<'_>,
    zone: &Name,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let request = query(zone, 252, false)?;
    let mut session = Session::connect(
        endpoint,
        deadline.min(Instant::now() + Duration::from_millis(650)),
        active,
    )?;
    let mut framed = (request.len() as u16).to_be_bytes().to_vec();
    framed.extend(&request);
    session.send(&framed)?;
    let mut opening = None;
    let mut count = 0;
    let mut summary = Vec::new();
    let mut total = 0;
    for frame in 0..4 {
        let bytes = receive(&mut session)?;
        total += bytes.len();
        if total > 32768 {
            return Err(Error::ByteLimit);
        }
        let reply = parse(&request, &bytes, zone, 252, frame == 0)?;
        if reply.code != 0 {
            return Ok(BTreeMap::from([(
                "Transfer response".into(),
                vec![format!(
                    "DNS response code {}; no transfer inventory established",
                    reply.code
                )],
            )]));
        }
        if !reply.authoritative || reply.answers.is_empty() {
            return Err(Error::InvalidResponse);
        }
        let length = reply.answers.len();
        for (index, record) in reply.answers.into_iter().enumerate() {
            count += 1;
            if count > 128 || !record.owner.ends_with(zone) {
                return Err(Error::InvalidResponse);
            }
            if record.kind == 6 && record.owner == *zone {
                if !matches!(record.value, Value::Soa(..)) {
                    return Err(Error::InvalidResponse);
                }
                if let Some(first) = &opening {
                    if first != &record.value || index + 1 != length {
                        return Err(Error::InvalidResponse);
                    }
                    return Ok(BTreeMap::from([
                        (
                            "Transfer response".into(),
                            vec![format!(
                                "Matching opening/closing SOA records; {count} records in at most four frames; first 16 owner/type advertisements displayed"
                            )],
                        ),
                        ("Owner/type advertisements".into(), summary),
                    ]));
                }
                if count != 1 {
                    return Err(Error::InvalidResponse);
                }
                opening = Some(record.value);
            } else if opening.is_none() {
                return Err(Error::InvalidResponse);
            }
            if summary.len() < 16 {
                summary.push(format!("{} type {}", display(&record.owner)?, record.kind));
            }
        }
    }
    Err(Error::ByteLimit)
}
/// Selected-owner MX/TXT/CNAME inventory; aliases and advertised peers are inert.
pub fn records(
    endpoint: Endpoint<'_>,
    zone: &str,
    types: &[String],
    udp: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut result = row(
        "native-dns-record-inventory",
        "Selected DNS MX/TXT/CNAME advertisements",
    );
    if types.is_empty() || validate_zone(zone).is_err() || !endpoint.is_unicast() {
        return result;
    }
    let owner = owner(zone);
    let deadline = crate::native_wire::deadline(timeout);
    for kind in types {
        let code = match kind.as_str() {
            "MX" => 15,
            "TXT" => 16,
            "CNAME" => 5,
            _ => continue,
        };
        let outcome = (|| {
            let reply = if udp {
                let request = query(&owner, code, false)?;
                let mut wire =
                    crate::native_wire::Datagram::connect(endpoint, deadline, &mut *active)?;
                wire.send(&request)?;
                parse(&request, &wire.receive()?, &owner, code, true)?
            } else {
                exchange(endpoint, deadline, &mut *active, &owner, code, false)?
            };
            let mut values = vec![format!(
                "RCODE={}; returned answers do not establish global absence or authenticity",
                reply.code
            )];
            for record in reply
                .answers
                .into_iter()
                .filter(|r| r.owner == owner && r.kind == code)
                .take(16)
            {
                let value = match record.value {
                    Value::Mx(priority, host) => format!(
                        "priority={priority}; exchange={}",
                        if host.is_empty() {
                            ".".into()
                        } else {
                            display(&host)?
                        }
                    ),
                    Value::Txt(parts) => format!(
                        "TXT segments: {}",
                        serde_json::to_string(&parts).map_err(|_| Error::InvalidResponse)?
                    ),
                    Value::Name(host) => format!("CNAME={} (not followed)", display(&host)?),
                    _ => return Err(Error::InvalidResponse),
                };
                if value.len() > 512 {
                    return Err(Error::ByteLimit);
                }
                values.push(value);
            }
            Ok::<_, Error>(values)
        })();
        match outcome {
            Ok(values) => {
                result.status = "observed".into();
                result.details.insert(kind.clone(), values);
            }
            Err(error) => {
                result.details.insert(
                    kind.clone(),
                    vec![format!("Not assessed: {}", error.reason())],
                );
            }
        }
    }
    if result.status == "observed" {
        result.evidence = "Selected-owner, correlated nonrecursive DNS replies. Addresses and aliases are advertisements only; no returned server is contacted and no automatic target expansion occurs. Each type retains its independent outcome".into();
    }
    result
}

pub fn run(
    endpoint: Endpoint<'_>,
    zone: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if zone.is_empty() || validate_zone(zone).is_err() || !endpoint.is_unicast() {
        return vec![];
    }
    let zone = owner(zone);
    let deadline = crate::native_wire::deadline(timeout);
    let mut rows = Vec::new();
    let mut resolution = row(
        "native-dns-resolveall",
        "Explicit-zone address advertisements",
    );
    let mut addresses = Vec::new();
    let mut successful = 0;
    for kind in [1, 28] {
        if let Ok(reply) = exchange(endpoint, deadline, active, &zone, kind, false)
            && reply.code == 0
        {
            successful += 1;
            for rr in reply.answers {
                if rr.owner == zone
                    && rr.kind == kind
                    && let Value::Address(ip) = rr.value
                {
                    addresses.push(ip.to_string());
                }
            }
        }
    }
    if successful == 2 {
        observed(&mut resolution,BTreeMap::from([("A/AAAA advertisements".into(),addresses), ("Scope".into(),vec!["Exact owner only; CNAMEs are not followed; empty answers do not prove global absence".into()])]));
    }
    rows.push(resolution);
    let mut consistency = row(
        "native-dns-zone-check",
        "Selected DNS zone SOA/NS consistency",
    );
    if let (Ok(soa), Ok(ns)) = (
        exchange(endpoint, deadline, active, &zone, 6, false),
        exchange(endpoint, deadline, active, &zone, 2, false),
    ) && soa.code == 0
        && ns.code == 0
        && soa.authoritative
        && ns.authoritative
    {
        let primary = soa
            .answers
            .iter()
            .filter(|r| r.owner == zone && r.kind == 6)
            .collect::<Vec<_>>();
        let names = ns
            .answers
            .iter()
            .filter_map(|r| {
                if r.owner == zone && r.kind == 2 {
                    if let Value::Name(name) = &r.value {
                        Some(name)
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .collect::<Vec<_>>();
        if primary.len() == 1
            && !names.is_empty()
            && let Value::Soa(primary, _, numbers) = &primary[0].value
        {
            observed(
                &mut consistency,
                BTreeMap::from([
                    (
                        "SOA serial advertisement".into(),
                        vec![numbers[0].to_string()],
                    ),
                    (
                        "SOA primary listed in selected NS answer".into(),
                        vec![names.contains(&primary).to_string()],
                    ),
                    (
                        "Name-server advertisements".into(),
                        names
                            .into_iter()
                            .take(16)
                            .filter_map(|n| display(n).ok())
                            .collect(),
                    ),
                ]),
            );
        }
    }
    rows.push(consistency);
    let mut srv = row(
        "native-dns-srv-enum",
        "Explicit-zone fixed service advertisements",
    );
    let mut services = Vec::new();
    let mut completed = 0;
    for prefix in ["_ldap._tcp", "_kerberos._tcp", "_gc._tcp", "_kpasswd._tcp"] {
        let mut name = owner(prefix);
        name.extend(zone.clone());
        if let Ok(reply) = exchange(endpoint, deadline, active, &name, 33, false)
            && (reply.code == 0 || reply.code == 3)
        {
            completed += 1;
            for rr in reply.answers {
                if rr.owner == name
                    && rr.kind == 33
                    && let Value::Srv(priority, weight, port, target) = rr.value
                    && services.len() < 16
                    && let Ok(target) = display(&target)
                {
                    services.push(format!("{prefix}: priority {priority}, weight {weight}, port {port}, target {target}"));
                }
            }
        }
    }
    if completed > 0 {
        observed(
            &mut srv,
            BTreeMap::from([
                ("Service advertisements".into(), services),
                (
                    "Query coverage".into(),
                    vec![format!(
                        "{completed}/4 complete fixed-prefix replies; unreturned services are not proven absent"
                    )],
                ),
            ]),
        );
    }
    rows.push(srv);
    let mut ecs = row(
        "native-dns-ecs",
        "Documentation-prefix DNS client-subnet diagnostic",
    );
    if let Ok(reply) = exchange(endpoint, deadline, active, &zone, 1, true) {
        observed(&mut ecs,BTreeMap::from([("Selected response code".into(),vec![reply.code.to_string()]),("ECS response".into(),vec![reply.ecs.map_or_else(||"No supported echoed ECS option; support is not established".into(),|scope|format!("Validated echoed IPv4 192.0.2.0/24; scope prefix {scope}; documentation-prefix diagnostic only"))])]));
    }
    rows.push(ecs);
    let mut forward = row(
        "native-dns-fcrdns",
        "Selected DNS peer reverse/forward advertisements",
    );
    if let Ok(ptr) = exchange(
        endpoint,
        deadline,
        active,
        &reverse(endpoint.address.ip()),
        12,
        false,
    ) && ptr.code == 0
    {
        let names = ptr
            .answers
            .into_iter()
            .filter_map(|rr| {
                if rr.owner == reverse(endpoint.address.ip()) && rr.kind == 12 {
                    if let Value::Name(n) = rr.value {
                        Some(n)
                    } else {
                        None
                    }
                } else {
                    None
                }
            })
            .take(2)
            .collect::<Vec<_>>();
        let mut details = Vec::new();
        for name in names {
            let kind = if endpoint.address.is_ipv4() { 1 } else { 28 };
            if let Ok(reply) = exchange(endpoint, deadline, active, &name, kind, false)
                && reply.code == 0
            {
                let matches = reply.answers.iter().any(|rr| {
                    rr.owner == name
                        && rr.kind == kind
                        && rr.value == Value::Address(endpoint.address.ip())
                });
                details.push(format!(
                    "{}: selected address advertised in forward answer: {matches}",
                    display(&name).unwrap_or_default()
                ));
            }
        }
        if !details.is_empty() {
            observed(
                &mut forward,
                BTreeMap::from([("Selected-peer confirmation".into(), details)]),
            );
        }
    }
    rows.push(forward);
    let mut transfer = row(
        "native-dns-zone-transfer",
        "Explicit selected-zone bounded transfer assessment",
    );
    match axfr(endpoint, &zone, deadline, active) {
        Ok(details) => observed(&mut transfer, details),
        Err(error) => {
            transfer.evidence = format!(
                "Bounded selected-zone transfer not assessed: {}. At most four frames/128 records/32 KiB are accepted; missing matching SOA boundaries never establish a complete or empty transfer",
                error.reason()
            )
        }
    }
    rows.push(transfer);
    rows.extend(crate::native_dns_nsec::run(
        endpoint, &zone, deadline, active,
    ));
    rows
}
#[cfg(test)]
#[path = "native_dns_zone_tests.rs"]
mod tests;
