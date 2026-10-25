// SPDX-License-Identifier: AGPL-3.0-only
//! Directed discovery metadata only; no broadcast, adoption, authentication or target expansion.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{
    collections::BTreeSet,
    net::Ipv4Addr,
    time::{Duration, Instant},
};
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "Ubiquiti discovery advertisement".into(),
        name: name.into(),
        value,
    }
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    if bytes.is_empty() || bytes.len() > 256 {
        return Err(Error::InvalidResponse);
    }
    let value = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if value.chars().any(char::is_control) || value.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}
fn mac(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() != 6 || bytes[0] & 1 != 0 || bytes.iter().all(|byte| *byte == 0) {
        return Err(Error::InvalidResponse);
    }
    Ok(bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":"))
}
fn parse(bytes: &[u8], version: u8) -> Result<Vec<Record>, Error> {
    if !(4..=8192).contains(&bytes.len())
        || bytes[0] != version
        || !matches!((version, bytes[1]), (1, 0) | (2, 6 | 9 | 11))
        || usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) != bytes.len() - 4
    {
        return Err(Error::InvalidResponse);
    }
    let mut at = 4;
    let mut count = 0;
    let mut seen = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    let mut macs = BTreeSet::new();
    let mut records = vec![record("protocol_profile", format!("v{version}"))];
    let mut firmware = false;
    let mut model = false;
    while at < bytes.len() {
        count += 1;
        if count > 128 {
            return Err(Error::ByteLimit);
        }
        let header = bytes.get(at..at + 3).ok_or(Error::InvalidResponse)?;
        let tag = header[0];
        let length = usize::from(u16::from_be_bytes([header[1], header[2]]));
        at += 3;
        let value = bytes.get(at..at + length).ok_or(Error::InvalidResponse)?;
        at += length;
        if matches!(tag, 3 | 10 | 11 | 12 | 20 | 21 | 22 | 27) && !seen.insert(tag) {
            return Err(Error::InvalidResponse);
        }
        match tag {
            1 => {
                macs.insert(mac(value)?);
            }
            2 => {
                if value.len() != 10 {
                    return Err(Error::InvalidResponse);
                }
                let hardware = mac(&value[..6])?;
                let ip = Ipv4Addr::new(value[6], value[7], value[8], value[9]);
                macs.insert(hardware.clone());
                addresses.insert(format!("{hardware}; IPv4={ip}"));
            }
            3 => {
                records.push(record("firmware_advertisement", text(value)?));
                firmware = true;
            }
            10 => {
                let seconds =
                    u32::from_be_bytes(value.try_into().map_err(|_| Error::InvalidResponse)?);
                records.push(record("uptime_seconds_advertisement", seconds.to_string()));
            }
            11 => records.push(record("hostname_advertisement", text(value)?)),
            12 => {
                records.push(record("platform_advertisement", text(value)?));
                model = true;
            }
            20 if version == 1 => {
                records.push(record("model_advertisement", text(value)?));
                model = true;
            }
            21 if version == 2 => {
                records.push(record("model_advertisement", text(value)?));
                model = true;
            }
            22 if version == 2 => records.push(record(
                "minimum_controller_version_advertisement",
                text(value)?,
            )),
            27 if version == 2 => {
                records.push(record("software_version_advertisement", text(value)?))
            }
            // SSIDs, accounts, salts, challenges, serials and unknown extension bodies are discarded.
            _ => {}
        }
    }
    if !firmware || !model || macs.is_empty() {
        return Err(Error::InvalidResponse);
    }
    for hardware in macs.iter().take(16) {
        records.push(record("hardware_address_advertisement", hardware.clone()));
    }
    for address in addresses.iter().take(16) {
        records.push(record("interface_address_advertisement", address.clone()));
    }
    records.push(record("inventory_coverage",format!("{} unique hardware addresses; {} unique interface addresses; at most 16 of each displayed; unknown TLV bodies discarded",macs.len(),addresses.len())));
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let overall = crate::native_wire::deadline(timeout);
    let mut errors = Vec::new();
    let unsupported = endpoint.tls || !endpoint.is_unicast();
    for version in [1, 2] {
        let result = (|| {
            if unsupported {
                return Err(Error::InvalidResponse);
            }
            let deadline = (Instant::now() + Duration::from_millis(650)).min(overall);
            let mut session = Datagram::connect(endpoint, deadline, &mut *active)?;
            session.send(&[version, if version == 1 { 0 } else { 8 }, 0, 0])?;
            for _ in 0..8 {
                if let Ok(records) = parse(&session.receive()?, version) {
                    return Ok(records);
                }
            }
            Err(Error::InvalidResponse)
        })();
        match result {
            Ok(records)=>return UdpObservation {port:endpoint.address.port(),status:"responded".into(),protocol:"Ubiquiti discovery".into(),records,evidence:"Directed pinned UDP discovery with complete version/opcode/length/TLV validation and required firmware, model/platform and hardware-address advertisements. One v1 request and optional single v2 fallback use separate connected sockets and one cancellable overall deadline. This protocol has no request nonce: same-peer framing is not cryptographic identity or proof of vendor, installed OS, firmware authenticity, adoption state, authentication policy or a vulnerability. Advertised addresses are never contacted. No broadcast, multicast, authentication, adoption, configuration change, traffic capture or returned-target expansion is performed".into()},
            Err(error)=>{errors.push(record("profile_assessment",format!("v{version}: {}",error.reason())));if matches!(error,Error::Cancelled) || unsupported {break;}}
        }
    }
    UdpObservation {port:endpoint.address.port(),status:"unknown".into(),protocol:"Ubiquiti discovery (unverified)".into(),records:errors,evidence:"No complete supported directed discovery response; silence, denial, malformed or unsupported replies do not establish a closed port, empty inventory or secure policy".into()}
}
#[cfg(test)]
#[path = "native_ubiquiti_tests.rs"]
mod tests;
