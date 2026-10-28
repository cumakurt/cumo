// SPDX-License-Identifier: AGPL-3.0-only
//! Local DHCPDISCOVER broadcast; offer/ack advertisements only (no lease commit).
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-dhcp-discover";
const TITLE: &str = "DHCP discovery broadcast";
const PORT: u16 = 67;
const FIXED_SIZE: usize = 240;
const MAX_REPLY_SIZE: usize = 1500;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const XID: [u8; 4] = [0xC0, 0xC0, 0x50, 0x01];
const CHADDR: [u8; 6] = [0x02, 0x00, 0x00, 0x50, 0x01, 0x01];

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DhcpOffer {
    pub message_type: u8,
    pub offered: Ipv4Addr,
    pub server: Option<Ipv4Addr>,
    pub mask: Option<Ipv4Addr>,
    pub domain: Option<String>,
}

fn request() -> Vec<u8> {
    let mut bytes = vec![0; 236];
    bytes[0] = 1; // BOOTREQUEST
    bytes[1] = 1; // Ethernet
    bytes[2] = 6;
    bytes[4..8].copy_from_slice(&XID);
    bytes[28..34].copy_from_slice(&CHADDR);
    bytes.extend_from_slice(&MAGIC_COOKIE);
    bytes.extend([53, 1, 1]); // DHCPDISCOVER
    bytes.extend([55, 4, 1, 3, 6, 15]); // parameter request list
    bytes.push(255);
    bytes.resize(300, 0);
    bytes
}

pub(crate) fn parse_offer(reply: &[u8]) -> Result<DhcpOffer, &'static str> {
    if reply.len() < FIXED_SIZE || reply.len() > MAX_REPLY_SIZE {
        return Err("DHCP reply length is outside the supported bound");
    }
    if reply[0] != 2 || reply[1] != 1 || reply[2] != 6 {
        return Err("DHCP reply BOOTP header is not a supported BOOTREPLY");
    }
    if reply[4..8] != XID {
        return Err("DHCP reply transaction id does not match the request");
    }
    if reply[28..34] != CHADDR {
        return Err("DHCP reply client hardware address does not match the request");
    }
    if reply[236..240] != MAGIC_COOKIE {
        return Err("DHCP reply magic cookie is missing");
    }
    let offered = Ipv4Addr::new(reply[16], reply[17], reply[18], reply[19]);
    let mut message_type = 0u8;
    let mut server = None;
    let mut mask = None;
    let mut domain = None;
    let mut offset = FIXED_SIZE;
    let mut ended = false;
    let mut count = 0;
    while offset < reply.len() {
        let code = reply[offset];
        offset += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            ended = true;
            break;
        }
        count += 1;
        if count > 64 || offset >= reply.len() {
            return Err("DHCP option stream is malformed");
        }
        let length = reply[offset] as usize;
        offset += 1;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= reply.len())
            .ok_or("DHCP option overruns the datagram")?;
        let value = &reply[offset..end];
        offset = end;
        match code {
            53 if value.len() == 1 && message_type == 0 => message_type = value[0],
            54 if value.len() == 4 && server.is_none() => {
                server = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]));
            }
            1 if value.len() == 4 && mask.is_none() => {
                mask = Some(Ipv4Addr::new(value[0], value[1], value[2], value[3]));
            }
            15 if domain.is_none()
                && !value.is_empty()
                && value.len() <= 128
                && value.is_ascii()
                && value.iter().all(|b| !b.is_ascii_control()) =>
            {
                domain = Some(
                    String::from_utf8(value.to_vec())
                        .map_err(|_| "DHCP domain name option is not UTF-8")?,
                );
            }
            _ => {}
        }
    }
    if !ended {
        return Err("DHCP option stream lacks the end option");
    }
    if !matches!(message_type, 2 | 5) {
        return Err("DHCP message type is neither DHCPOFFER nor DHCPACK");
    }
    Ok(DhcpOffer {
        message_type,
        offered,
        server,
        mask,
        domain,
    })
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, DhcpOffer)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching DHCP offer advertisements within the bounded window",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, offer)| {
            format!(
                "{} type={} offered={} server={} mask={} domain={}",
                from.ip(),
                offer.message_type,
                offer.offered,
                offer
                    .server
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "not advertised".into()),
                offer
                    .mask
                    .map(|ip| ip.to_string())
                    .unwrap_or_else(|| "not advertised".into()),
                offer.domain.as_deref().unwrap_or("not advertised")
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} DHCP offer/ack advertisement(s) via one bounded DHCPDISCOVER broadcast; offered addresses and options are advertisements only and were not followed as scan targets; no DHCPREQUEST/commit, renew, release or decline was attempted",
            summaries.len()
        ),
        vec![("dhcp_offer_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("DHCP discovery probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(offer) = parse_offer(&bytes) else {
                    continue;
                };
                let key = offer.server.unwrap_or_else(|| match from.ip() {
                    IpAddr::V4(ip) => ip,
                    IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
                });
                if !seen.insert(key) {
                    continue;
                }
                peers.push((from, offer));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_dhcp_tests.rs"]
mod tests;
