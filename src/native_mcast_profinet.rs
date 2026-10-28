// SPDX-License-Identifier: AGPL-3.0-only
//! Multicast PROFINET DCP Identify over UDP; device name/vendor advertisements only.
//!
//! Sends one DCP Identify.req payload to the site-local UDP multicast group used
//! for connectionless PROFINET discovery helpers. Distinct from unicast EPM
//! (`native-profinet-cm-lookup`). True link-layer DCP (EtherType 0x8892) is not used.
use crate::{
    native_broadcast_scope::{self, MAX_DATAGRAM, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-multicast-profinet-discovery";
const TITLE: &str = "Multicast PROFINET discovery";
const PORT: u16 = 34964;
const GROUP: Ipv4Addr = Ipv4Addr::new(239, 255, 255, 250);
const FRAME_ID_IDENTIFY_REQ: [u8; 2] = [0xFE, 0xFE];
const FRAME_ID_IDENTIFY_RES: [u8; 2] = [0xFE, 0xFF];
const XID: [u8; 4] = [0xC0, 0xC0, 0x50, 0x0C];
const MAX_REPLY: usize = 1500;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ProfinetAdvertisement {
    pub xid: [u8; 4],
    pub name_of_station: Option<String>,
    pub device_vendor: Option<String>,
}

pub(crate) fn request() -> Vec<u8> {
    // DCP Identify.req: FrameID, ServiceID=Identify(5), ServiceType=Request(0),
    // Xid, ResponseDelay=0, DCPDataLength=4, AllSelector block.
    let mut bytes = Vec::with_capacity(16);
    bytes.extend(FRAME_ID_IDENTIFY_REQ);
    bytes.push(0x05);
    bytes.push(0x00);
    bytes.extend(XID);
    bytes.extend([0x00, 0x00]); // ResponseDelay
    bytes.extend([0x00, 0x04]); // DCPDataLength
    bytes.extend([0xFF, 0xFF, 0x00, 0x00]); // All / All, length 0
    bytes
}

fn read_block_string(option: u8, suboption: u8, value: &[u8]) -> Option<String> {
    if !matches!((option, suboption), (2, 1) | (2, 2)) {
        return None;
    }
    if value.is_empty() || value.len() > 240 {
        return None;
    }
    if !value.is_ascii() || value.iter().any(|b| b.is_ascii_control()) {
        return None;
    }
    std::str::from_utf8(value).ok().map(str::to_owned)
}

pub(crate) fn parse_identify_response(bytes: &[u8]) -> Result<ProfinetAdvertisement, &'static str> {
    if bytes.len() < 12 || bytes.len() > MAX_REPLY || bytes.len() > MAX_DATAGRAM {
        return Err("PROFINET Identify response length is outside the supported bound");
    }
    if bytes[0..2] != FRAME_ID_IDENTIFY_RES {
        return Err("PROFINET FrameID is not Identify.res");
    }
    if bytes[2] != 0x05 {
        return Err("PROFINET ServiceID is not Identify");
    }
    if bytes[3] & 0x01 == 0 {
        return Err("PROFINET ServiceType is not a response");
    }
    let mut xid = [0u8; 4];
    xid.copy_from_slice(&bytes[4..8]);
    if xid != XID {
        return Err("PROFINET Xid does not match the Identify request");
    }
    let data_length = u16::from_be_bytes([bytes[10], bytes[11]]) as usize;
    if 12 + data_length != bytes.len() {
        return Err("PROFINET DCPDataLength does not match the datagram");
    }
    let mut offset = 12;
    let mut name_of_station = None;
    let mut device_vendor = None;
    let mut count = 0;
    while offset + 4 <= bytes.len() {
        count += 1;
        if count > 32 {
            return Err("PROFINET DCP block count exceeds the bound");
        }
        let option = bytes[offset];
        let suboption = bytes[offset + 1];
        let block_length = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        offset += 4;
        let end = offset
            .checked_add(block_length)
            .filter(|end| *end <= bytes.len())
            .ok_or("PROFINET DCP block overruns the datagram")?;
        let value = &bytes[offset..end];
        offset = end;
        if let Some(text) = read_block_string(option, suboption, value) {
            match (option, suboption) {
                (2, 2) if name_of_station.is_none() => name_of_station = Some(text),
                (2, 1) if device_vendor.is_none() => device_vendor = Some(text),
                _ => {}
            }
        }
        if block_length % 2 == 1 && offset < bytes.len() && bytes[offset] == 0 {
            offset += 1;
        }
    }
    if offset != bytes.len() {
        return Err("PROFINET Identify response has trailing bytes");
    }
    if name_of_station.is_none() && device_vendor.is_none() {
        return Err("PROFINET Identify response lacks name or vendor advertisements");
    }
    Ok(ProfinetAdvertisement {
        xid,
        name_of_station,
        device_vendor,
    })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, ProfinetAdvertisement)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching PROFINET Identify advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{} name={} vendor={}",
                from.ip(),
                adv.name_of_station.as_deref().unwrap_or("not advertised"),
                adv.device_vendor.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} PROFINET DCP Identify advertisement(s) via one bounded UDP multicast solicit to 239.255.255.250:34964; name and vendor fields are advertisements only and were not followed as scan targets; no cyclic IO, write or connection establishment was attempted",
            summaries.len()
        ),
        vec![("profinet_identify_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(GROUP), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("PROFINET multicast discovery probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(adv) = parse_identify_response(&bytes) else {
                    continue;
                };
                let key = (
                    from.ip(),
                    adv.name_of_station.clone().unwrap_or_default(),
                    adv.device_vendor.clone().unwrap_or_default(),
                );
                if !seen.insert(key) {
                    continue;
                }
                peers.push((from, adv));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_mcast_profinet_tests.rs"]
mod tests;
