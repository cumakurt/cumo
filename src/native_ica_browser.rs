// SPDX-License-Identifier: AGPL-3.0-only
//! Unicast ICA Browser inventories. Advertised addresses are never contacted.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
#[cfg(test)]
#[path = "native_ica_browser_tests.rs"]
mod tests;
const SIGNATURE: [u8; 4] = [2, 0xfd, 0xa8, 0xe3];
fn request(command: u8, applications: bool) -> Vec<u8> {
    let length = match command {
        0x30 => 30,
        0x36 => 32,
        _ => 42,
    };
    let mut bytes = vec![0; length];
    bytes[..2].copy_from_slice(&(length as u16).to_le_bytes());
    bytes[2] = 1;
    bytes[3] = command;
    bytes[4..8].copy_from_slice(&SIGNATURE);
    if command == 0x32 {
        bytes[28] = if applications { 0x21 } else { 1 };
        bytes[30] = 2;
    }
    bytes
}
fn validate(bytes: &[u8], command: u8, minimum: usize) -> Result<(), Error> {
    if bytes.len() < minimum
        || bytes.len() > 8192
        || u16::from_le_bytes([bytes[0], bytes[1]]) as usize != bytes.len()
        || bytes[2] != 1
        || bytes[3] != command
        || bytes[4..8] != SIGNATURE
    {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
fn names(bytes: &[u8]) -> Result<(bool, Vec<String>), Error> {
    validate(bytes, 0x33, 40)?;
    if bytes[30] > 1 {
        return Err(Error::InvalidResponse);
    }
    let mut values = Vec::new();
    let mut remaining = &bytes[40..];
    while !remaining.is_empty() {
        let end = remaining
            .iter()
            .position(|b| *b == 0)
            .ok_or(Error::InvalidResponse)?;
        if end == 0 || end > 255 {
            return Err(Error::InvalidResponse);
        }
        let value = std::str::from_utf8(&remaining[..end]).map_err(|_| Error::InvalidResponse)?;
        if value.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        values.push(value.to_owned());
        if values.len() > 128 {
            return Err(Error::ByteLimit);
        }
        remaining = &remaining[end + 1..];
    }
    Ok((bytes[30] == 1, values))
}
pub fn query(
    endpoint: Endpoint<'_>,
    applications: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() || endpoint.tls {
        return Err(Error::InvalidResponse);
    }
    let mut socket = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    // Master discovery is used only as a protocol handshake. Its address cannot redirect this socket.
    socket.send(&request(0x30, applications))?;
    validate(&socket.receive()?, 0x31, 30)?;
    if applications {
        socket.send(&request(0x36, true))?;
        validate(&socket.receive()?, 0x37, 30)?;
    }
    socket.send(&request(0x32, applications))?;
    let mut packets = BTreeSet::new();
    let mut inventory = BTreeSet::new();
    for _ in 0..32 {
        let bytes = socket.receive()?;
        let (last, entries) = names(&bytes)?;
        if !packets.insert(bytes) {
            return Err(Error::InvalidResponse);
        }
        inventory.extend(entries);
        if inventory.len() > 128 {
            return Err(Error::ByteLimit);
        }
        if last {
            let kind = if applications { "apps" } else { "servers" };
            let mut details = BTreeMap::new();
            details.insert(
                if applications {
                    "applications"
                } else {
                    "servers"
                }
                .into(),
                inventory.into_iter().collect(),
            );
            return Ok(ResultRow {
                id: format!("native-citrix-enum-{kind}"), title: format!("ICA Browser {kind} inventory"), status: "observed".into(), severity: "info".into(),
                evidence: "Received bounded unicast ICA Browser inventory through its final-packet flag; UDP loss or reordering may omit entries; advertised addresses were not followed".into(),
                recommendation: "Review published inventory and restrict browser access to authorized networks".into(), details,
            });
        }
    }
    Err(Error::ByteLimit)
}
