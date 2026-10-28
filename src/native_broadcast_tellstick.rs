// SPDX-License-Identifier: AGPL-3.0-only
//! Local TellStick UDP discovery broadcast; product advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-tellstick-discover";
const TITLE: &str = "TellStick discovery broadcast";
const PORT: u16 = 30303;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TellstickAdvertisement {
    pub product: String,
    pub identity: Option<String>,
}

fn request() -> Vec<u8> {
    // Historical TellStick discovery probe is a single ASCII 'D'.
    b"D".to_vec()
}

pub(crate) fn parse_reply(bytes: &[u8]) -> Result<TellstickAdvertisement, &'static str> {
    if bytes.is_empty() || bytes.len() > 512 {
        return Err("TellStick discovery reply length is outside the supported bound");
    }
    let text = std::str::from_utf8(bytes).map_err(|_| "TellStick discovery reply is not UTF-8")?;
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\r')
    {
        return Err("TellStick discovery reply contains unexpected control bytes");
    }
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    let product = lines
        .next()
        .ok_or("TellStick discovery reply lacks a product line")?
        .to_owned();
    if product.len() > 128 || !product.is_ascii() {
        return Err("TellStick product line is malformed");
    }
    // Accept TellStick / Telldus product family names.
    let lower = product.to_ascii_lowercase();
    if !(lower.contains("tellstick") || lower.contains("telldus")) {
        return Err("TellStick product line is not a recognized TellStick/Telldus advertisement");
    }
    let identity = lines
        .next()
        .filter(|line| line.len() <= 128 && line.is_ascii())
        .map(str::to_owned);
    Ok(TellstickAdvertisement { product, identity })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, TellstickAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching TellStick advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{} product={} identity={}",
                from.ip(),
                adv.product,
                adv.identity.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} TellStick discovery advertisement(s) via one bounded local broadcast; product and identity strings are advertisements only and were not followed as scan targets; no device command or configuration change was attempted",
            summaries.len()
        ),
        vec![("tellstick_discovery_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("TellStick discovery probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(adv) = parse_reply(&bytes) else {
                    continue;
                };
                if !seen.insert(from.ip()) {
                    continue;
                }
                peers.push((from, adv));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_tellstick_tests.rs"]
mod tests;
