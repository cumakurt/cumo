// SPDX-License-Identifier: AGPL-3.0-only
//! Pinned Quake control metadata, with bounded player statistics and discarded identities.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::time::Duration;
struct Server {
    name: String,
    level: String,
    address: String,
    players: u8,
    capacity: u8,
    version: u8,
}
fn packet(body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x80, 0];
    bytes.extend(((body.len() + 4) as u16).to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}
fn body(bytes: &[u8], opcode: u8) -> Result<&[u8], Error> {
    if bytes.len() < 5
        || bytes.len() > 2048
        || bytes[..2] != [0x80, 0]
        || u16::from_be_bytes([bytes[2], bytes[3]]) as usize != bytes.len()
        || bytes[4] != opcode
    {
        return Err(Error::InvalidResponse);
    }
    Ok(&bytes[5..])
}
fn string<'a>(bytes: &'a [u8], cursor: &mut usize) -> Result<&'a [u8], Error> {
    let rest = bytes.get(*cursor..).ok_or(Error::InvalidResponse)?;
    let end = rest
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::InvalidResponse)?;
    if end > 256 {
        return Err(Error::ByteLimit);
    }
    let text = &rest[..end];
    *cursor += end + 1;
    Ok(text)
}
fn display(bytes: &[u8]) -> Result<String, Error> {
    let text = std::str::from_utf8(bytes)
        .map(str::to_owned)
        .unwrap_or_else(|_| bytes.iter().map(|byte| char::from(*byte)).collect());
    if text.chars().any(char::is_control) || text.len() > 512 {
        return Err(Error::InvalidResponse);
    }
    Ok(text)
}
fn server(bytes: &[u8]) -> Result<Server, Error> {
    let body = body(bytes, 0x83)?;
    let mut cursor = 0;
    let address = display(string(body, &mut cursor)?)?;
    let name = display(string(body, &mut cursor)?)?;
    let level = display(string(body, &mut cursor)?)?;
    if cursor + 3 != body.len()
        || name.is_empty()
        || level.is_empty()
        || address.parse::<std::net::SocketAddr>().is_err()
    {
        return Err(Error::InvalidResponse);
    }
    let players = body[cursor];
    let capacity = body[cursor + 1];
    let version = body[cursor + 2];
    if capacity == 0 || players > capacity || !(1..=3).contains(&version) {
        return Err(Error::InvalidResponse);
    }
    Ok(Server {
        name,
        level,
        address,
        players,
        capacity,
        version,
    })
}
fn player(bytes: &[u8], index: u8) -> Result<String, Error> {
    let body = body(bytes, 0x84)?;
    if body.first() != Some(&index) {
        return Err(Error::InvalidResponse);
    }
    let mut cursor = 1;
    // Validate text encoding/framing, but discard names and client endpoint contents.
    display(string(body, &mut cursor)?)?;
    let fixed = body
        .get(cursor..cursor + 12)
        .ok_or(Error::InvalidResponse)?;
    cursor += 12;
    let colors = u32::from_le_bytes(fixed[..4].try_into().map_err(|_| Error::InvalidResponse)?);
    let frags = i32::from_le_bytes(fixed[4..8].try_into().map_err(|_| Error::InvalidResponse)?);
    let seconds = i32::from_le_bytes(
        fixed[8..12]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    display(string(body, &mut cursor)?)?;
    if cursor != body.len() || colors > 255 || colors >> 4 > 13 || colors & 15 > 13 || seconds < 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(format!(
        "ordinal={index}; frags={frags}; connection_seconds={seconds}; shirt_color={}; pants_color={}",
        colors >> 4,
        colors & 15
    ))
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "Quake1 server metadata".into(),
        name: name.into(),
        value,
    }
}
fn collect(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<Record>, Error> {
    if endpoint.tls {
        return Err(Error::InvalidResponse);
    }
    let mut session = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&packet(b"\x02QUAKE\0\x03"))?;
    let server = server(&session.receive()?)?;
    let mut records = vec![
        record("server_name", server.name),
        record("level_name", server.level),
        record("listen_address_advertisement", server.address),
        record(
            "players_advertisement",
            format!("{}/{}", server.players, server.capacity),
        ),
        record("wire_version_advertisement", server.version.to_string()),
    ];
    let attempted = server.players.min(16);
    let mut completed = 0;
    for index in 0..attempted {
        let result = session
            .send(&packet(&[3, index]))
            .and_then(|_| session.receive())
            .and_then(|bytes| player(&bytes, index));
        match result {
            Ok(value) => {
                completed += 1;
                records.push(record("player_statistics_advertisement", value));
            }
            Err(error) => {
                records.push(record(
                    "player_assessment",
                    format!(
                        "Stopped at ordinal {index}: {}; later player requests not attempted",
                        error.reason()
                    ),
                ));
                break;
            }
        }
    }
    records.push(record("player_coverage",format!("{completed} validated replies; {} advertised players; at most 16 queried; names and client addresses discarded; roster may change between requests",server.players)));
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    match collect(endpoint,timeout,active){
        Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"Quake1".into(),records,evidence:"One pinned complete Quake server-info control reply followed by at most 16 ordinal-correlated player-statistic requests under one bounded cancellable deadline. Exact control flags, lengths, opcodes and supported typed fields are validated. Server-info has no transaction nonce; connected-peer framing is not authenticated identity. Partial player errors preserve server advertisements with explicit coverage. Player names/client addresses are discarded. No game connection, rcon, master lookup, credentials, control write or returned-address request is sent. Ads do not establish OS, installed version, authorization or CVE applicability".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"Quake1 (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete supported server-info control reply; silence or unsupported/malformed data does not establish an empty inventory, port state or security".into()},
    }
}
#[cfg(test)]
#[path = "native_quake1_tests.rs"]
mod tests;
