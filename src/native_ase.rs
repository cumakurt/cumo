// SPDX-License-Identifier: AGPL-3.0-only
//! Directed ASE status metadata; never player identities, credentials or returned-port connections.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{collections::BTreeSet, time::Duration};
struct Cursor<'a> {
    bytes: &'a [u8],
}
impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Result<u8, Error> {
        let byte = *self.bytes.first().ok_or(Error::InvalidResponse)?;
        self.bytes = &self.bytes[1..];
        Ok(byte)
    }
    fn string(&mut self) -> Result<&'a [u8], Error> {
        let length = usize::from(self.byte()?)
            .checked_sub(1)
            .ok_or(Error::InvalidResponse)?;
        let value = self.bytes.get(..length).ok_or(Error::InvalidResponse)?;
        self.bytes = &self.bytes[length..];
        Ok(value)
    }
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if text.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(text.into())
}
fn number(bytes: &[u8]) -> Result<u16, Error> {
    if bytes.is_empty() || bytes.len() > 5 || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Error::InvalidResponse);
    }
    std::str::from_utf8(bytes)
        .unwrap()
        .parse()
        .map_err(|_| Error::InvalidResponse)
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "ASE server advertisement".into(),
        name: name.into(),
        value,
    }
}
fn roster(mut cursor: Cursor<'_>) -> Result<usize, Error> {
    let mut count = 0;
    while !cursor.bytes.is_empty() {
        if count >= 1024 {
            return Err(Error::ByteLimit);
        }
        let flags = cursor.byte()?;
        if flags & !63 != 0 {
            return Err(Error::InvalidResponse);
        }
        for bit in 0..6 {
            if flags & (1 << bit) != 0 {
                let _discarded = cursor.string()?;
            }
        }
        count += 1;
    }
    Ok(count)
}
fn decode(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    if bytes.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    let mut cursor = Cursor {
        bytes: bytes.strip_prefix(b"EYE1").ok_or(Error::InvalidResponse)?,
    };
    let game = text(cursor.string()?)?;
    let port = number(cursor.string()?)?;
    let name = text(cursor.string()?)?;
    let game_type = text(cursor.string()?)?;
    let map = text(cursor.string()?)?;
    let version = text(cursor.string()?)?;
    let password = match cursor.string()? {
        b"0" => "Not advertised as password-protected; effective access unassessed",
        b"1" => "Advertised as password-protected; effective access unassessed",
        _ => return Err(Error::InvalidResponse),
    };
    let players = number(cursor.string()?)?;
    let capacity = number(cursor.string()?)?;
    if game.is_empty()
        || name.is_empty()
        || version.is_empty()
        || port == 0
        || capacity == 0
        || players > capacity
    {
        return Err(Error::InvalidResponse);
    }
    let mut settings = BTreeSet::new();
    loop {
        let key = cursor.string()?;
        if key.is_empty() {
            break;
        }
        if settings.len() >= 64 || !settings.insert(key) {
            return Err(Error::InvalidResponse);
        }
        let _discarded = cursor.string()?;
    }
    let mut records = vec![
        record("game", game),
        record("game_port_advertisement", port.to_string()),
        record("server_name", name),
        record("game_type", game_type),
        record("map", map),
        record("version_advertisement", version),
        record("password_flag_advertisement", password.into()),
        record("player_count_advertisement", players.to_string()),
        record("capacity_advertisement", capacity.to_string()),
        record("discarded_setting_count", settings.len().to_string()),
    ];
    match roster(cursor) {
        Ok(count) => {
            records.push(record("parsed_roster_record_count", count.to_string()));
            records.push(record("roster_coverage",format!("{count} complete roster records; {players} players advertised; snapshots may differ; all names, teams, skins, scores, pings and times discarded, no complete/current roster or gameplay proof")));
        }
        Err(error) => records.push(record(
            "roster_assessment",
            format!(
                "Not assessed: {}; complete server advertisements retained; no further query",
                error.reason()
            ),
        )),
    }
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        if endpoint.tls || !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut socket =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        socket.send(b"s")?;
        decode(&socket.receive()?)
    })();
    match result{Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"ASE".into(),records,evidence:"One directed connected UDP status query under a bounded cancellable deadline; complete EYE1 base fields and length prefixes including their own byte are required. Typed port/count/password advertisements and a complete bounded unique settings table are validated. Settings contents and roster identities/statistics are discarded. A malformed later roster remains explicitly unassessed without erasing complete server advertisements. The reply has no transaction nonce; pinned peer/framing is not authenticated identity. No broadcast, source spoofing, master discovery, game connection, credential/rcon, player-specific query, configuration change or returned-port/address request is sent. Advertisements do not prove software/OS identity, effective authentication or vulnerability exposure".into()},Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"ASE (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete supported bounded ASE server advertisement; silence, truncation or unsupported framing does not establish an empty inventory, port state or secure configuration".into()}}
}
#[cfg(test)]
#[path = "native_ase_tests.rs"]
mod tests;
