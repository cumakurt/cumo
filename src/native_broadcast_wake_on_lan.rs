// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded Wake-on-LAN magic packet on an explicit interface (no third-party).
use crate::{
    native_broadcast_scope::{self, Scope},
    protocol_checks::ResultRow,
};
use std::net::{Ipv4Addr, SocketAddr};

const ID: &str = "native-broadcast-wake-on-lan";
const TITLE: &str = "Wake-on-LAN magic packet";

pub fn validate_mac(mac: &str) -> Result<[u8; 6], String> {
    let cleaned: String = mac.chars().filter(|ch| ch.is_ascii_hexdigit()).collect();
    if cleaned.len() != 12 {
        return Err(
            "Wake-on-LAN MAC requires six octets in xx:xx:xx:xx:xx:xx or xx-xx-xx-xx-xx-xx form"
                .into(),
        );
    }
    let mut out = [0u8; 6];
    for (index, chunk) in cleaned.as_bytes().chunks(2).enumerate() {
        let pair = std::str::from_utf8(chunk).map_err(|_| "MAC hex is invalid")?;
        out[index] = u8::from_str_radix(pair, 16).map_err(|_| "MAC hex is invalid")?;
    }
    Ok(out)
}

pub fn magic_packet(mac: [u8; 6]) -> [u8; 102] {
    let mut packet = [0xff; 102];
    for block in packet[6..].chunks_mut(6) {
        block.copy_from_slice(&mac);
    }
    packet
}

pub fn rows_from_send(mac: &str) -> ResultRow {
    native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Sent one Wake-on-LAN magic UDP datagram for MAC {}; no repeated flood or third-party query was attempted",
            mac
        ),
        vec![("wake_on_lan_mac".into(), vec![mac.into()])],
    )
}

pub fn send_once(
    scope: &mut Scope<'_>,
    mac: &str,
    broadcast: Ipv4Addr,
) -> Result<ResultRow, String> {
    native_broadcast_scope::require_interface(scope.interface)?;
    let mac_bytes = validate_mac(mac)?;
    if !(scope.active)() {
        return Err("cancelled".into());
    }
    let socket = native_broadcast_scope::open_broadcast(scope)?;
    let destination = SocketAddr::from((broadcast, 9));
    socket
        .send_to(&magic_packet(mac_bytes), destination)
        .map_err(|error| error.to_string())?;
    Ok(rows_from_send(mac))
}

pub fn discover(scope: &mut Scope<'_>, mac: &str, broadcast: Option<Ipv4Addr>) -> Vec<ResultRow> {
    if mac.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "Wake-on-LAN requires wake_on_lan_mac operator input with local_broadcast_discovery",
        )];
    }
    match send_once(scope, mac, broadcast.unwrap_or(Ipv4Addr::BROADCAST)) {
        Ok(row) => vec![row],
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("Magic packet was not sent: {reason}"),
        )],
    }
}

#[cfg(test)]
#[path = "native_broadcast_wake_on_lan_tests.rs"]
mod tests;
