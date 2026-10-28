// SPDX-License-Identifier: AGPL-3.0-only
//! DHCPv6 Solicit/Advertise advertisement parsing.
//!
//! DHCPv6 discovery uses the All_DHCP_Relay_Agents_and_Servers IPv6 multicast
//! group (ff02::1:2 UDP/547), which cannot be expressed through `collect_ipv4`.
//! Discovery stays honestly `not_assessed` until an IPv6 multicast helper lands;
//! fixtures still validate Advertise message shapes for later promotion.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::net::Ipv6Addr;

const ID: &str = "native-broadcast-dhcp6-discover";
const TITLE: &str = "DHCPv6 discovery broadcast";
const PENDING_REASON: &str =
    "DHCPv6 Solicit uses IPv6 multicast ff02::1:2:547 outside the UDP collect_ipv4 helper";

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)] // Exercised by fixtures until an IPv6 multicast helper exists.
pub(crate) struct Dhcp6Advertise {
    pub transaction_id: [u8; 3],
    pub server_duid: Vec<u8>,
    pub preference: Option<u8>,
}

/// Build a minimal DHCPv6 Solicit (msg-type 1) with client DUID-LL and elapsed-time.
#[allow(dead_code)] // Exercised by fixtures until an IPv6 multicast helper exists.
pub(crate) fn solicit_request(transaction_id: [u8; 3]) -> Vec<u8> {
    let mut bytes = vec![1]; // Solicit
    bytes.extend(transaction_id);
    // Option Client Identifier (1), DUID-LL (type 3), hwtype Ethernet, fixed MAC
    bytes.extend([0, 1, 0, 10, 0, 3, 0, 1, 0x02, 0x00, 0x00, 0x50, 0x06, 0x01]);
    // Option Elapsed Time (8)
    bytes.extend([0, 8, 0, 2, 0, 0]);
    // Option ORO (6): request DNS recursive name server (23) and domain list (24)
    bytes.extend([0, 6, 0, 4, 0, 23, 0, 24]);
    bytes
}

#[allow(dead_code)] // Exercised by fixtures until an IPv6 multicast helper exists.
pub(crate) fn parse_advertise(
    bytes: &[u8],
    transaction_id: [u8; 3],
) -> Result<Dhcp6Advertise, &'static str> {
    if bytes.len() < 4 || bytes.len() > 1500 {
        return Err("DHCPv6 Advertise length is outside the supported bound");
    }
    if bytes[0] != 2 {
        return Err("DHCPv6 message type is not Advertise");
    }
    if bytes[1..4] != transaction_id {
        return Err("DHCPv6 transaction id does not match the Solicit");
    }
    let mut offset = 4;
    let mut server_duid = None;
    let mut preference = None;
    let mut count = 0;
    while offset + 4 <= bytes.len() {
        count += 1;
        if count > 64 {
            return Err("DHCPv6 option stream exceeds the option bound");
        }
        let code = u16::from_be_bytes([bytes[offset], bytes[offset + 1]]);
        let length = u16::from_be_bytes([bytes[offset + 2], bytes[offset + 3]]) as usize;
        offset += 4;
        let end = offset
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or("DHCPv6 option overruns the datagram")?;
        let value = &bytes[offset..end];
        offset = end;
        match code {
            2 if server_duid.is_none() => {
                if !(2..=128).contains(&value.len()) {
                    return Err("DHCPv6 server DUID length is unsupported");
                }
                server_duid = Some(value.to_vec());
            }
            7 if preference.is_none() => {
                if value.len() != 1 {
                    return Err("DHCPv6 preference option is malformed");
                }
                preference = Some(value[0]);
            }
            _ => {}
        }
    }
    if offset != bytes.len() {
        return Err("DHCPv6 Advertise has trailing bytes");
    }
    Ok(Dhcp6Advertise {
        transaction_id,
        server_duid: server_duid.ok_or("DHCPv6 Advertise lacks a server identifier")?,
        preference,
    })
}

#[allow(dead_code)] // Exercised by fixtures until an IPv6 multicast helper exists.
pub(crate) fn rows_from_advertisements(peers: &[(Ipv6Addr, Dhcp6Advertise)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching DHCPv6 Advertise advertisements were supplied",
        )];
    }
    let summaries: Vec<String> = peers
        .iter()
        .take(MAX_REPLIES)
        .map(|(from, adv)| {
            format!(
                "{from} server_duid_len={} preference={}",
                adv.server_duid.len(),
                adv.preference
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "not advertised".into())
            )
        })
        .collect();
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} DHCPv6 Advertise advertisement(s); server identifiers are advertisements only and were not followed as scan targets; no Request/Renew/Release or address commit was attempted",
            summaries.len()
        ),
        vec![("dhcp6_advertise_advertisements".into(), summaries)],
    )]
}

pub fn discover(_scope: &mut Scope<'_>) -> Vec<ResultRow> {
    vec![native_broadcast_scope::unassessed(
        ID,
        TITLE,
        PENDING_REASON,
    )]
}

#[cfg(test)]
#[path = "native_broadcast_dhcp6_tests.rs"]
mod tests;
