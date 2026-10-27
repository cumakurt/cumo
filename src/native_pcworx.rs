// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed PC Worx identification requests; no process-memory access or PLC control.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
#[cfg(test)]
#[path = "native_pcworx_tests.rs"]
mod tests;
fn frame(command: u8, sequence: u16, session: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1, command];
    bytes.extend(((12 + payload.len()) as u16).to_be_bytes());
    bytes.extend(sequence.to_be_bytes());
    bytes.extend([0, 0, 0, 0, 0, session]);
    bytes.extend(payload);
    bytes
}
fn receive(session: &mut Session<'_>, command: u8) -> Result<Vec<u8>, Error> {
    let header = session.exact(4)?;
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    if header[0] != 0x81 || header[1] != command || !(12..=4096).contains(&length) {
        return Err(Error::InvalidResponse);
    }
    let mut bytes = header;
    bytes.extend(session.exact(length - 4)?);
    Ok(bytes)
}
fn text(bytes: &[u8], start: usize, limit: usize) -> Result<String, Error> {
    let region = bytes
        .get(start..bytes.len().min(limit))
        .ok_or(Error::InvalidResponse)?;
    let end = region
        .iter()
        .position(|b| *b == 0)
        .ok_or(Error::InvalidResponse)?;
    if end == 0 {
        return Err(Error::InvalidResponse);
    }
    let value = std::str::from_utf8(&region[..end]).map_err(|_| Error::InvalidResponse)?;
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value.to_owned())
}
fn identity(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut details = BTreeMap::new();
    for (key, start, end) in [
        ("plc_type", 30, 66),
        ("firmware_version", 66, 79),
        ("firmware_date", 79, 91),
        ("firmware_time", 91, 100),
        ("model_number", 152, 216),
    ] {
        details.insert(key.into(), vec![text(bytes, start, end)?]);
    }
    Ok(details)
}
pub fn query(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() || endpoint.tls {
        return Err(Error::InvalidResponse);
    }
    let mut socket = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut hello = frame(1, 0, 3, b"\0\x0cIBETH01N0_M\0");
    hello[8..10].copy_from_slice(&[0x78, 0x80]);
    socket.send(&hello)?;
    let welcome = receive(&mut socket, 1)?;
    let session_id = *welcome.get(17).ok_or(Error::InvalidResponse)?;
    let mut setup = frame(5, 1, session_id, &[0, 0, 0, 6, 0, 4, 2, 0x95, 0, 0]);
    setup[8..10].copy_from_slice(&[0x78, 0x80]);
    socket.send(&setup)?;
    receive(&mut socket, 5)?;
    socket.send(&frame(6, 2, session_id, &[4, 0]))?;
    let response = receive(&mut socket, 6)?;
    Ok(ResultRow { id:"native-pcworx-info".into(),title:"PC Worx device identification".into(),status:"observed".into(),severity:"info".into(),
        details:identity(&response)?,evidence:"Completed fixed PC Worx session setup and device identification; no PLC control or memory request was sent".into(),
        recommendation:"Restrict engineering protocol access to authorized management networks".into() })
}
