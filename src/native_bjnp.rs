// SPDX-License-Identifier: AGPL-3.0-only
//! Directed identity queries only; no print/scan jobs, sessions, status polling or writes.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{collections::BTreeMap, io::Read, time::Duration};
#[derive(Clone, Copy)]
pub enum Device {
    Printer,
    Scanner,
}
impl Device {
    fn code(self) -> u8 {
        match self {
            Self::Printer => 1,
            Self::Scanner => 2,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Printer => "Printer",
            Self::Scanner => "Scanner",
        }
    }
}
fn request(device: Device, sequence: u16) -> Vec<u8> {
    let body = if matches!(device, Device::Scanner) {
        4u32
    } else {
        0
    };
    let mut bytes = b"BJNP".to_vec();
    bytes.extend([device.code(), 0x30, 0, 0]);
    bytes.extend(sequence.to_be_bytes());
    bytes.extend([0, 0]);
    bytes.extend(body.to_be_bytes());
    bytes.resize(16 + body as usize, 0);
    bytes
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "BJNP identity advertisement".into(),
        name: name.into(),
        value,
    }
}
fn parse(bytes: &[u8], device: Device, sequence: u16) -> Result<Vec<Record>, Error> {
    if !(18..=4096).contains(&bytes.len())
        || &bytes[..4] != b"BJNP"
        || bytes[4] != (device.code() | 0x80)
        || bytes[5] != 0x30
        || bytes[6..8] != [0, 0]
        || bytes[8..10] != sequence.to_be_bytes()
        || bytes[10..12] != [0, 0]
        || u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize != bytes.len() - 16
        || u16::from_be_bytes(bytes[16..18].try_into().unwrap()) as usize != bytes.len() - 16
    {
        return Err(Error::InvalidResponse);
    }
    let identity = bytes[18..].strip_suffix(&[0]).unwrap_or(&bytes[18..]);
    let text = std::str::from_utf8(identity).map_err(|_| Error::InvalidResponse)?;
    if text.chars().any(char::is_control) || !text.ends_with(';') {
        return Err(Error::InvalidResponse);
    }
    let mut fields = BTreeMap::new();
    let mut count = 0;
    for field in text[..text.len() - 1].split(';') {
        count += 1;
        if count > 64 {
            return Err(Error::ByteLimit);
        }
        let (key, value) = field.split_once(':').ok_or(Error::InvalidResponse)?;
        let key = key.trim();
        let value = value.trim();
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' '))
            || value.len() > 512
        {
            return Err(Error::InvalidResponse);
        }
        let known = match key.to_ascii_uppercase().as_str() {
            "MFG" | "MANUFACTURER" => "manufacturer",
            "MDL" | "MODEL" => "model",
            "DES" | "DESCRIPTION" => "description",
            "VER" => "firmware",
            "CMD" | "COMMAND SET" | "COMMANDSET" => "command_set",
            _ => continue,
        };
        if value.is_empty() || fields.insert(known, value.to_owned()).is_some() {
            return Err(Error::InvalidResponse);
        }
    }
    if !fields.contains_key("manufacturer") || !fields.contains_key("model") {
        return Err(Error::InvalidResponse);
    }
    let mut records = vec![record("device_profile", device.name().into())];
    records.extend(
        fields
            .into_iter()
            .map(|(name, value)| record(&format!("{name}_advertisement"), value)),
    );
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    device: Device,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        if endpoint.tls || !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut nonce = [0; 2];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut nonce))
            .map_err(|_| Error::Crypto)?;
        let sequence = u16::from_be_bytes(nonce);
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&request(device, sequence))?;
        for _ in 0..8 {
            if let Ok(records) = parse(&session.receive()?, device, sequence) {
                return Ok(records);
            }
        }
        Err(Error::InvalidResponse)
    })();
    match result {
        Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"BJNP".into(),records,evidence:"One directed pinned BJNP identity request with a fresh 16-bit sequence and complete magic/device/opcode/sequence/session/outer-length/identity-length validation. Selected IEEE 1284 manufacturer/model/description/firmware/command advertisements are retained; serials, owners, location and unknown attributes are discarded. A complete supported reply is protocol evidence, not authenticated vendor, installed OS, firmware authenticity, job authorization or vulnerability proof. No print/scan job, job ownership, session allocation, status polling, broadcast, multicast or returned-target request is sent".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"BJNP (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete supported identity reply; silence, malformed data, unsupported framing or failure does not establish a closed port, empty device inventory or secure policy".into()},
    }
}
#[cfg(test)]
#[path = "native_bjnp_tests.rs"]
mod tests;
