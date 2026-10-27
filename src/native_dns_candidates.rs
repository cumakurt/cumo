// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit bounded DNS candidate and IPv6 reverse scope queries to one pinned peer.
use crate::{
    native_dns_zone::{Name, Reply, Value, exchange, owner, validate_zone},
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::Ipv6Addr,
    time::{Duration, Instant},
};

const MAX_CANDIDATES: usize = 16;
pub fn validate_candidates(zone: &str, candidates: &[String]) -> Result<(), String> {
    if candidates.is_empty() {
        return Ok(());
    }
    validate_zone(zone)?;
    let zone = zone.trim_end_matches('.');
    if zone.is_empty() || candidates.len() > MAX_CANDIDATES {
        return Err(
            "DNS candidates require an explicit zone and at most 16 relative hostname candidates"
                .into(),
        );
    }
    let mut unique = BTreeSet::new();
    for label in candidates {
        if label.is_empty()
            || label.split('.').any(|part| {
                part.is_empty()
                    || part.len() > 63
                    || part.starts_with('-')
                    || part.ends_with('-')
                    || !part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || zone.len() + 1 + label.len() > 253
            || zone.len()
                + 1
                + label
                    .split_once('.')
                    .map_or(0, |(_, parent)| parent.len() + 1)
                + 24
                > 253
            || !unique.insert(label.to_ascii_lowercase())
        {
            return Err("DNS candidates must be unique relative ASCII hostnames within the DNS name length limit".into());
        }
    }
    Ok(())
}
fn ipv6_addresses(scope: &str) -> Result<Vec<Ipv6Addr>, String> {
    if scope.is_empty() {
        return Ok(vec![]);
    }
    let (literal, bits) = match scope.split_once('/') {
        Some((literal, bits)) => (
            literal,
            bits.parse::<u8>()
                .map_err(|_| "IPv6 reverse scope prefix must be /124 through /128")?,
        ),
        None => (scope, 128),
    };
    let ip = literal.parse::<Ipv6Addr>().map_err(
        |_| "IPv6 reverse scope requires an IPv6 literal or canonical /124 through /128 prefix",
    )?;
    if !(124..=128).contains(&bits) || ip.is_multicast() || ip.is_unspecified() {
        return Err(
            "IPv6 reverse scope must be a unicast literal or /124 through /128 prefix".into(),
        );
    }
    let count = 1u128 << (128 - bits);
    let base = u128::from(ip);
    if base & (count - 1) != 0 {
        return Err("IPv6 reverse scope prefix must have zero host bits".into());
    }
    Ok((0..count)
        .map(|offset| Ipv6Addr::from(base + offset))
        .collect())
}
pub fn validate_ipv6_scope(scope: &str) -> Result<(), String> {
    ipv6_addresses(scope).map(|_| ())
}
fn row(id: &str, title: &str) -> ResultRow {
    ResultRow { id:id.into(),title:title.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported selected-peer replies within the explicit bounded scope; absence of evidence does not establish absent names or secure configuration".into(),..Default::default() }
}
fn address_set(reply: Reply, name: &Name, kind: u16) -> Result<BTreeSet<String>, Error> {
    if !matches!(reply.code, 0 | 3)
        || (reply.code == 3 && !reply.answers.is_empty())
        || reply
            .answers
            .iter()
            .any(|rr| rr.owner == *name && rr.kind == 5)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(reply
        .answers
        .into_iter()
        .filter_map(|rr| {
            if rr.owner == *name
                && rr.kind == kind
                && let Value::Address(ip) = rr.value
            {
                Some(ip.to_string())
            } else {
                None
            }
        })
        .collect())
}
fn wildcard_names(zone: &Name) -> Result<[Name; 2], Error> {
    let mut random = [0u8; 24];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let names = std::array::from_fn(|index| {
        let label = random[index * 12..index * 12 + 12]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let mut name = vec![label.into_bytes()];
        name.extend(zone.clone());
        name
    });
    if names[0] == names[1] {
        return Err(Error::Connection);
    }
    Ok(names)
}
fn brute(
    endpoint: Endpoint<'_>,
    zone: &str,
    candidates: &[String],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut result = row(
        "native-dns-brute",
        "Explicit DNS candidate address enumeration",
    );
    let zone_name = owner(zone);
    let mut baselines = BTreeMap::new();
    for candidate in candidates {
        let mut parent = owner(candidate);
        parent.remove(0);
        parent.extend(zone_name.clone());
        if baselines.contains_key(&parent) {
            continue;
        }
        let controls = match wildcard_names(&parent) {
            Ok(names) => names,
            Err(error) => {
                result.evidence = error.reason().into();
                return result;
            }
        };
        if candidates.iter().any(|candidate| {
            let mut explicit = owner(candidate);
            explicit.extend(zone_name.clone());
            controls.contains(&explicit)
        }) {
            result.evidence = "Fresh wildcard control collided with an explicit candidate; no enumeration result established".into();
            return result;
        }
        let mut wildcard = [BTreeSet::new(), BTreeSet::new()];
        let mut controls_complete = [true; 2];
        let mut controls_positive = [0; 2];
        for (index, kind) in [1, 28].into_iter().enumerate() {
            for name in &controls {
                match exchange(endpoint, deadline, active, name, kind, false)
                    .and_then(|r| address_set(r, name, kind))
                {
                    Ok(addresses) => {
                        if !addresses.is_empty() {
                            controls_positive[index] += 1;
                        }
                        wildcard[index].extend(addresses);
                    }
                    Err(_) => controls_complete[index] = false,
                }
            }
        }
        baselines.insert(parent, (wildcard, controls_complete, controls_positive));
    }
    let mut completed = 0;
    let mut advertisements = vec![];
    for candidate in candidates {
        let mut name = owner(candidate);
        name.extend(zone_name.clone());
        let (wildcard, controls_complete, controls_positive) = &baselines[&name[1..]];
        for (index, kind) in [1, 28].into_iter().enumerate() {
            if let Ok(addresses) = exchange(endpoint, deadline, active, &name, kind, false)
                .and_then(|r| address_set(r, &name, kind))
            {
                completed += 1;
                for address in addresses {
                    let classification = if !controls_complete[index] {
                        "wildcard controls incomplete"
                    } else if wildcard[index].contains(&address) {
                        "matches a wildcard control"
                    } else if controls_positive[index] > 0 {
                        "wildcard present; distinct address remains ambiguous"
                    } else {
                        "not observed in either wildcard control"
                    };
                    advertisements.push(format!(
                        "{}.{} type {kind}: {address}; {classification}",
                        candidate.to_ascii_lowercase(),
                        zone.trim_end_matches('.').to_ascii_lowercase()
                    ));
                }
            }
        }
    }
    if completed > 0 {
        result.status = "observed".into();
        result.evidence="Only operator-supplied relative hostname candidates were queried through the pinned DNS TCP peer with RD=0. Two fresh random control names per distinct candidate parent are queried for each address family to screen wildcard advertisements. Addresses are advertisements only; CNAMEs are not followed, controls cannot exclude dynamic wildcards, and no returned endpoint is contacted or added as a target".into();
    }
    result
        .details
        .insert("Candidate address advertisements".into(), advertisements);
    result.details.insert("Query coverage".into(),vec![format!("{completed}/{} candidate A/AAAA replies; at most 96 total queries including four controls per distinct parent",candidates.len()*2)]);
    result.details.insert(
        "Wildcard controls".into(),
        baselines
            .iter()
            .flat_map(|(parent, (wildcard, complete, positive))| {
                let parent = parent
                    .iter()
                    .map(|p| String::from_utf8_lossy(p))
                    .collect::<Vec<_>>()
                    .join(".");
                ["A", "AAAA"].into_iter().enumerate().map(move |(i, kind)| {
                    format!(
                        "{parent} {kind}: complete={}; positive={}/2; observed addresses={}",
                        complete[i],
                        positive[i],
                        wildcard[i].len()
                    )
                })
            })
            .collect(),
    );
    result
}
fn reverse_name(ip: Ipv6Addr) -> Name {
    owner(&format!(
        "{}.ip6.arpa",
        format!("{:032x}", u128::from(ip))
            .chars()
            .rev()
            .map(|c| c.to_string())
            .collect::<Vec<_>>()
            .join(".")
    ))
}
fn reverse(
    endpoint: Endpoint<'_>,
    addresses: &[Ipv6Addr],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut result = row(
        "native-dns-ip6-arpa-scan",
        "Explicit bounded IPv6 reverse enumeration",
    );
    let mut completed = 0;
    let mut advertisements = vec![];
    for ip in addresses {
        let name = reverse_name(*ip);
        if let Ok(reply) = exchange(endpoint, deadline, active, &name, 12, false)
            && matches!(reply.code, 0 | 3)
            && (reply.code != 3 || reply.answers.is_empty())
        {
            completed += 1;
            for rr in reply.answers {
                if rr.owner == name
                    && rr.kind == 12
                    && let Value::Name(target) = rr.value
                {
                    let target = target
                        .iter()
                        .map(|label| String::from_utf8_lossy(label))
                        .collect::<Vec<_>>()
                        .join(".");
                    advertisements.push(format!("{ip}: {target}"));
                }
            }
        }
    }
    if completed > 0 {
        result.status = "observed".into();
        result.evidence="Exact PTR questions cover only the operator-supplied IPv6 literal or canonical /124 through /128 prefix (at most 16 addresses) through one pinned DNS TCP peer with RD=0. Returned names remain advertisements and are never resolved or scanned. This bounded leaf enumeration does not implement response-code pruning or discovery of larger IPv6 reverse trees".into();
    }
    result
        .details
        .insert("PTR advertisements".into(), advertisements);
    result.details.insert(
        "Query coverage".into(),
        vec![format!(
            "{completed}/{} explicit-scope PTR replies; empty answers do not prove global absence",
            addresses.len()
        )],
    );
    result
}
pub fn run(
    endpoint: Endpoint<'_>,
    zone: &str,
    candidates: &[String],
    ipv6_scope: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !endpoint.is_unicast() || validate_candidates(zone, candidates).is_err() {
        return vec![];
    }
    let addresses = match ipv6_addresses(ipv6_scope) {
        Ok(addresses) => addresses,
        Err(_) => return vec![],
    };
    let deadline = crate::native_wire::deadline(timeout);
    let mut results = vec![];
    if !candidates.is_empty() {
        results.push(brute(endpoint, zone, candidates, deadline, active));
    }
    if !addresses.is_empty() {
        results.push(reverse(endpoint, &addresses, deadline, active));
    }
    results
}
#[cfg(test)]
#[path = "native_dns_candidates_tests.rs"]
mod tests;
