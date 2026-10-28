// SPDX-License-Identifier: AGPL-3.0-only
//! Generic bounded UDP broadcast capture helper; advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_DATAGRAM, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeSet, net::SocketAddr, time::Instant};

const ID: &str = "native-broadcast-listener";
const TITLE: &str = "Generic broadcast listener";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BroadcastAdvertisement {
    pub from: SocketAddr,
    pub length: usize,
}

/// Capture up to `MAX_REPLIES` UDP datagrams on an interface-scoped broadcast socket.
pub(crate) fn capture(scope: &mut Scope<'_>) -> Result<Vec<BroadcastAdvertisement>, String> {
    if !(scope.active)() {
        return Err("cancelled".into());
    }
    let socket = native_broadcast_scope::open_broadcast(scope)?;
    let deadline = Instant::now() + scope.window;
    let mut ads = Vec::new();
    let mut seen = BTreeSet::new();
    let mut buffer = [0u8; MAX_DATAGRAM];
    while Instant::now() < deadline && ads.len() < MAX_REPLIES {
        if !(scope.active)() {
            return Err("cancelled".into());
        }
        match socket.recv_from(&mut buffer) {
            Ok((size, from)) => {
                if size == 0 || size > MAX_DATAGRAM {
                    continue;
                }
                if !seen.insert((from.ip().to_string(), from.port(), size)) {
                    continue;
                }
                ads.push(BroadcastAdvertisement { from, length: size });
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(error) => return Err(error.to_string()),
        }
    }
    Ok(ads)
}

pub(crate) fn rows_from_advertisements(ads: &[BroadcastAdvertisement]) -> Vec<ResultRow> {
    if ads.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No UDP broadcast advertisements within the bounded capture window",
        )];
    }
    let summaries: Vec<String> = ads
        .iter()
        .take(MAX_REPLIES)
        .map(|ad| format!("{} len={}", ad.from, ad.length))
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Captured {} UDP broadcast advertisement(s) via one bounded interface-scoped listen window; source addresses are advertisements only and were not followed as scan targets; no solicit, credential, write or third-party query was attempted",
            summaries.len()
        ),
        vec![("broadcast_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    match capture(scope) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("Broadcast listener was not started: {reason}"),
        )],
        Ok(ads) => rows_from_advertisements(&ads),
    }
}

#[cfg(test)]
#[path = "native_broadcast_listener_tests.rs"]
mod tests;
