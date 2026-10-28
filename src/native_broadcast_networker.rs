// SPDX-License-Identifier: AGPL-3.0-only
//! Local EMC NetWorker RPC discovery broadcast on UDP/7938; advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-networker-discover";
const TITLE: &str = "NetWorker discovery broadcast";
const PORT: u16 = 7938;
const XID: u32 = 0x4E57_0001; // 'NW' tag
const PROGRAM: u32 = 390_103; // NetWorker nsrexecd

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NetworkerAdvertisement {
    pub xid: u32,
    pub accept_stat: u32,
    pub program: u32,
}

fn put_u32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend(value.to_be_bytes());
}

fn request() -> Vec<u8> {
    // Sun RPC CALL, rpcvers=2, prog=390103, vers=2, proc=0 (NULL), AUTH_NULL.
    let mut bytes = Vec::with_capacity(40);
    put_u32(&mut bytes, XID);
    put_u32(&mut bytes, 0); // CALL
    put_u32(&mut bytes, 2); // rpcvers
    put_u32(&mut bytes, PROGRAM);
    put_u32(&mut bytes, 2); // vers
    put_u32(&mut bytes, 0); // NULL
    put_u32(&mut bytes, 0); // cred flavor
    put_u32(&mut bytes, 0); // cred len
    put_u32(&mut bytes, 0); // verf flavor
    put_u32(&mut bytes, 0); // verf len
    bytes
}

fn read_u32(bytes: &[u8], at: &mut usize) -> Result<u32, &'static str> {
    if *at + 4 > bytes.len() {
        return Err("NetWorker RPC reply is truncated");
    }
    let value = u32::from_be_bytes(bytes[*at..*at + 4].try_into().unwrap());
    *at += 4;
    Ok(value)
}

pub(crate) fn parse_reply(bytes: &[u8]) -> Result<NetworkerAdvertisement, &'static str> {
    if bytes.len() < 24 || bytes.len() > 1024 {
        return Err("NetWorker RPC reply length is outside the supported bound");
    }
    let mut at = 0;
    let xid = read_u32(bytes, &mut at)?;
    if xid != XID {
        return Err("NetWorker RPC xid does not match the request");
    }
    let msg_type = read_u32(bytes, &mut at)?;
    if msg_type != 1 {
        return Err("NetWorker RPC message type is not REPLY");
    }
    let reply_stat = read_u32(bytes, &mut at)?;
    if reply_stat != 0 {
        return Err("NetWorker RPC reply_stat is not MSG_ACCEPTED");
    }
    let _verf_flavor = read_u32(bytes, &mut at)?;
    let verf_len = read_u32(bytes, &mut at)? as usize;
    if verf_len > 64 || at + verf_len > bytes.len() {
        return Err("NetWorker RPC verifier length is invalid");
    }
    at += verf_len;
    // Align opaque to 4 bytes.
    let pad = (4 - (verf_len % 4)) % 4;
    if at + pad > bytes.len() {
        return Err("NetWorker RPC verifier padding is truncated");
    }
    at += pad;
    let accept_stat = read_u32(bytes, &mut at)?;
    // SUCCESS(0) or PROG_UNAVAIL/PROG_MISMATCH still identify a NetWorker RPC endpoint.
    if accept_stat > 5 {
        return Err("NetWorker RPC accept_stat is unsupported");
    }
    Ok(NetworkerAdvertisement {
        xid,
        accept_stat,
        program: PROGRAM,
    })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, NetworkerAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching NetWorker RPC advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{} program={} accept_stat={} xid={:#x}",
                from.ip(),
                adv.program,
                adv.accept_stat,
                adv.xid
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} NetWorker nsrexecd RPC advertisement(s) via one bounded NULL call broadcast; peer addresses are advertisements only and were not followed as scan targets; no backup job, auth or filesystem operation was attempted",
            summaries.len()
        ),
        vec![("networker_rpc_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("NetWorker discovery probe was not sent: {reason}"),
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
#[path = "native_broadcast_networker_tests.rs"]
mod tests;
