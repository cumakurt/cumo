// SPDX-License-Identifier: AGPL-3.0-only
//! Local BJNP printer identity broadcast discovery; advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-bjnp-discover";
const TITLE: &str = "BJNP printer/scanner broadcast discovery";
const PORT: u16 = 8611;
const SEQUENCE: u16 = 0xC0DE;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BjnpIdentity {
    pub manufacturer: String,
    pub model: String,
    pub description: Option<String>,
    pub firmware: Option<String>,
}

fn request() -> Vec<u8> {
    let mut bytes = b"BJNP".to_vec();
    bytes.extend([1, 0x30, 0, 0]); // printer identity
    bytes.extend(SEQUENCE.to_be_bytes());
    bytes.extend([0, 0]);
    bytes.extend(0u32.to_be_bytes());
    bytes
}

pub(crate) fn parse_identity(bytes: &[u8], sequence: u16) -> Result<BjnpIdentity, &'static str> {
    if !(18..=4096).contains(&bytes.len())
        || &bytes[..4] != b"BJNP"
        || bytes[4] != (1 | 0x80)
        || bytes[5] != 0x30
        || bytes[6..8] != [0, 0]
        || bytes[8..10] != sequence.to_be_bytes()
        || bytes[10..12] != [0, 0]
    {
        return Err("BJNP framing or sequence does not match the identity request");
    }
    let outer = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
    let inner = u16::from_be_bytes(bytes[16..18].try_into().unwrap()) as usize;
    if outer != bytes.len() - 16 || inner != bytes.len() - 16 {
        return Err("BJNP identity length fields are inconsistent");
    }
    let identity = bytes[18..].strip_suffix(&[0]).unwrap_or(&bytes[18..]);
    let text = std::str::from_utf8(identity).map_err(|_| "BJNP identity is not UTF-8")?;
    if text.chars().any(char::is_control) || !text.ends_with(';') {
        return Err("BJNP identity text is malformed");
    }
    let mut fields = BTreeMap::new();
    let mut count = 0;
    for field in text[..text.len() - 1].split(';') {
        count += 1;
        if count > 64 {
            return Err("BJNP identity exceeds the attribute bound");
        }
        let (key, value) = field
            .split_once(':')
            .ok_or("BJNP identity attribute lacks a key/value separator")?;
        let key = key.trim();
        let value = value.trim();
        if key.is_empty() || value.is_empty() || key.len() > 64 || value.len() > 512 {
            return Err("BJNP identity attribute bounds were exceeded");
        }
        let known = match key.to_ascii_uppercase().as_str() {
            "MFG" | "MANUFACTURER" => "manufacturer",
            "MDL" | "MODEL" => "model",
            "DES" | "DESCRIPTION" => "description",
            "VER" => "firmware",
            _ => continue,
        };
        if fields.insert(known, value.to_owned()).is_some() {
            return Err("BJNP identity contains a duplicate selected attribute");
        }
    }
    Ok(BjnpIdentity {
        manufacturer: fields
            .remove("manufacturer")
            .ok_or("BJNP identity lacks manufacturer")?,
        model: fields.remove("model").ok_or("BJNP identity lacks model")?,
        description: fields.remove("description"),
        firmware: fields.remove("firmware"),
    })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, BjnpIdentity)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching BJNP identity advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, id)| {
            format!(
                "{} manufacturer={} model={} description={} firmware={}",
                from.ip(),
                id.manufacturer,
                id.model,
                id.description.as_deref().unwrap_or("not advertised"),
                id.firmware.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} BJNP printer identity advertisement(s) via one bounded local broadcast; peer addresses and IEEE 1284 fields are advertisements only and were not followed as scan targets; no print/scan job or session was attempted",
            summaries.len()
        ),
        vec![("bjnp_identity_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("BJNP broadcast probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(identity) = parse_identity(&bytes, SEQUENCE) else {
                    continue;
                };
                if !seen.insert(from.ip()) {
                    continue;
                }
                peers.push((from, identity));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_bjnp_tests.rs"]
mod tests;
