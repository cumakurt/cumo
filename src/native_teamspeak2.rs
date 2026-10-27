// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded anonymous TeamSpeak 2 login for advertised version metadata.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
#[cfg(test)]
#[path = "native_teamspeak2_tests.rs"]
mod tests;
fn checksum(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for (offset, byte) in bytes.iter().enumerate() {
        let byte = if (16..20).contains(&offset) { 0 } else { *byte };
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb88320u32 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}
fn put_string(packet: &mut [u8], offset: usize, value: &[u8]) {
    packet[offset] = value.len() as u8;
    packet[offset + 1..offset + 1 + value.len()].copy_from_slice(value);
}
fn login() -> Vec<u8> {
    let mut bytes = vec![0; 180];
    bytes[..4].copy_from_slice(&[0xf4, 0xbe, 3, 0]);
    bytes[12..16].copy_from_slice(&1u32.to_le_bytes());
    put_string(&mut bytes, 20, b"cumo");
    put_string(&mut bytes, 50, b"native");
    for (offset, number) in [(80, 2u16), (82, 0), (84, 32), (86, 60)] {
        bytes[offset..offset + 2].copy_from_slice(&number.to_le_bytes());
    }
    // Anonymous mode with empty account and server-password fields.
    bytes[89] = 1;
    put_string(&mut bytes, 150, b"inventory");
    let crc = checksum(&bytes);
    bytes[16..20].copy_from_slice(&crc.to_le_bytes());
    bytes
}
fn string(bytes: &[u8], offset: usize) -> Result<String, Error> {
    let field = bytes
        .get(offset..offset + 30)
        .ok_or(Error::InvalidResponse)?;
    let length = field[0] as usize;
    if length > 29 {
        return Err(Error::InvalidResponse);
    }
    let value = std::str::from_utf8(&field[1..1 + length]).map_err(|_| Error::InvalidResponse)?;
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value.to_owned())
}
// Supported login reply: fixed 436-byte body and server sequence 2 for our sequence-1 request.
fn metadata(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if bytes.len() != 436
        || bytes[..8] != [0xf4, 0xbe, 4, 0, 0, 0, 0, 0]
        || u32::from_le_bytes(bytes[12..16].try_into().unwrap()) != 2
        || checksum(bytes) != u32::from_le_bytes(bytes[16..20].try_into().unwrap())
    {
        return Err(Error::InvalidResponse);
    }
    let name = string(bytes, 20)?;
    let platform = string(bytes, 50)?;
    let mut details = BTreeMap::new();
    if name.is_empty() {
        details.insert("version".into(), vec!["2 (limited advertisement)".into()]);
    } else {
        if platform.is_empty() {
            return Err(Error::InvalidResponse);
        }
        let version = (80..88)
            .step_by(2)
            .map(|at| u16::from_le_bytes([bytes[at], bytes[at + 1]]).to_string())
            .collect::<Vec<_>>()
            .join(".");
        details.insert("server_name".into(), vec![name]);
        details.insert("platform".into(), vec![platform]);
        details.insert("version".into(), vec![version]);
    }
    Ok(details)
}
/// Requires the caller's explicit opt-in to an anonymous guest login.
pub fn query(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() || endpoint.tls {
        return Err(Error::InvalidResponse);
    }
    let mut socket = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    socket.send(&login())?;
    let details = metadata(&socket.receive()?)?;
    Ok(ResultRow {id:"native-teamspeak2-version".into(),title:"TeamSpeak 2 version advertisement".into(),status:"observed".into(),severity:"info".into(),details,
        evidence:"Received a CRC-validated TeamSpeak 2 login reply from the pinned endpoint after one anonymous guest metadata request".into(),
        recommendation:"Review advertised version and guest access policy; the advertisement does not establish authorization or vulnerability status".into()})
}
