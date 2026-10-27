// SPDX-License-Identifier: AGPL-3.0-only
//! Pre-login RDP layer and standard-security method enumeration (MS-RDPBCGR).
use crate::{
    native_der::{Der, tlv, unsigned},
    native_rdp::{Negotiation, negotiation, negotiation_request},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
const LAYERS: [(u32, &str); 6] = [
    (0, "Standard RDP"),
    (1, "TLS"),
    (2, "CredSSP"),
    (4, "RDSTLS"),
    (8, "CredSSP early authorization"),
    (16, "RDS AAD"),
];
const METHODS: [(u32, &str); 4] = [
    (1, "RC4 40-bit"),
    (2, "RC4 128-bit"),
    (8, "RC4 56-bit"),
    (16, "FIPS"),
];
fn frame(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = session.exact(4)?;
    if bytes[..2] != [3, 0] {
        return Err(Error::InvalidResponse);
    }
    let size = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if !(7..=16384).contains(&size) {
        return Err(Error::ByteLimit);
    }
    bytes.extend(session.exact(size - 4)?);
    Ok(bytes)
}
fn per_length(length: usize) -> Vec<u8> {
    if length < 128 {
        vec![length as u8]
    } else {
        (0x8000u16 | length as u16).to_be_bytes().to_vec()
    }
}
fn domain(values: [u32; 8]) -> Vec<u8> {
    let mut body = Vec::new();
    for value in values {
        let bytes = value.to_be_bytes();
        let first = bytes.iter().position(|byte| *byte != 0).unwrap_or(3);
        let mut integer = bytes[first..].to_vec();
        if integer[0] & 128 != 0 {
            integer.insert(0, 0);
        }
        body.extend(tlv(2, &integer));
    }
    tlv(0x30, &body)
}
fn connect_initial(method: u32) -> Vec<u8> {
    let mut core = vec![0; 216];
    core[..4].copy_from_slice(&[1, 0xc0, 216, 0]);
    core[4..8].copy_from_slice(&0x00080004u32.to_le_bytes());
    core[8..10].copy_from_slice(&1280u16.to_le_bytes());
    core[10..12].copy_from_slice(&800u16.to_le_bytes());
    core[12..16].copy_from_slice(&[1, 0xca, 3, 0xaa]);
    core[20..24].copy_from_slice(&2600u32.to_le_bytes());
    for (index, character) in "Cumo".encode_utf16().enumerate() {
        core[24 + index * 2..26 + index * 2].copy_from_slice(&character.to_le_bytes());
    }
    core[56..60].copy_from_slice(&4u32.to_le_bytes());
    core[64..68].copy_from_slice(&12u32.to_le_bytes());
    core[132..138].copy_from_slice(&[1, 0xca, 1, 0, 0, 0]);
    core[140..146].copy_from_slice(&[24, 0, 7, 0, 1, 0]);
    let mut blocks = core;
    blocks.extend([2, 0xc0, 12, 0]);
    blocks.extend(method.to_le_bytes());
    blocks.extend([0; 4]);
    blocks.extend([3, 0xc0, 8, 0, 0, 0, 0, 0]); // No virtual channels or device/clipboard redirection.
    let mut conference = vec![0, 8, 0, 16, 0, 1, 0xc0, 0];
    conference.extend(b"Duca");
    conference.extend(per_length(blocks.len()));
    conference.extend(blocks);
    let mut gcc = vec![0, 5, 0, 20, 124, 0, 1];
    gcc.extend(per_length(conference.len()));
    gcc.extend(conference);
    let mut body = vec![4, 1, 1, 4, 1, 1, 1, 1, 255];
    body.extend(domain([34, 2, 0, 1, 0, 1, 65535, 2]));
    body.extend(domain([1, 1, 1, 1, 0, 1, 1056, 2]));
    body.extend(domain([65535, 64535, 65535, 1, 0, 1, 65535, 2]));
    body.extend(tlv(4, &gcc));
    let ber = tlv(0x66, &body); // APPLICATION 101 uses the high-tag prefix 0x7f65.
    let mut mcs = vec![0x7f, 0x65];
    mcs.extend(&ber[1..]);
    let mut packet = vec![3, 0];
    packet.extend(((mcs.len() + 7) as u16).to_be_bytes());
    packet.extend([2, 0xf0, 128]);
    packet.extend(mcs);
    packet
}
fn read_per_length(bytes: &[u8], at: &mut usize) -> Result<usize, Error> {
    let first = *bytes.get(*at).ok_or(Error::InvalidResponse)?;
    *at += 1;
    if first & 128 == 0 {
        Ok(first as usize)
    } else {
        let second = *bytes.get(*at).ok_or(Error::InvalidResponse)?;
        *at += 1;
        Ok((((first & 127) as usize) << 8) | second as usize)
    }
}
fn certificate_framing(bytes: &[u8]) -> Result<(), Error> {
    let word = |at: usize| -> Result<u32, Error> {
        Ok(u32::from_le_bytes(
            bytes
                .get(at..at + 4)
                .ok_or(Error::InvalidResponse)?
                .try_into()
                .unwrap(),
        ))
    };
    match word(0)? & 0x7fff_ffff {
        1 => {
            // MS-RDPBCGR 2.2.1.4.3.1.1: proprietary RSA certificate.
            if bytes.len() < 36
                || word(4)? != 1
                || word(8)? != 1
                || bytes[12..14] != [6, 0]
                || bytes[16..20] != *b"RSA1"
            {
                return Err(Error::InvalidResponse);
            }
            let key_size = word(20)? as usize;
            let bits = word(24)? as usize;
            let public_size = u16::from_le_bytes([bytes[14], bytes[15]]) as usize;
            if !(512..=16384).contains(&bits)
                || !bits.is_multiple_of(8)
                || key_size != bits / 8 + 8
                || public_size != key_size + 20
                || word(28)? as usize != bits / 8 - 1
                || word(32)? < 3
            {
                return Err(Error::InvalidResponse);
            }
            let end = 16 + public_size;
            if bytes.get(end - 8..end) != Some(&[0; 8][..]) {
                return Err(Error::InvalidResponse);
            }
            let signature = bytes.get(end..end + 4).ok_or(Error::InvalidResponse)?;
            let size = u16::from_le_bytes([signature[2], signature[3]]) as usize;
            if signature[..2] != [8, 0]
                || size != 72
                || end + 4 + size != bytes.len()
                || !bytes.ends_with(&[0; 8])
            {
                return Err(Error::InvalidResponse);
            }
        }
        2 => {
            // X.509 chain, followed by 8 + 4*count bytes of protocol padding.
            let count = word(4)? as usize;
            if !(2..=200).contains(&count) {
                return Err(Error::InvalidResponse);
            }
            let mut at = 8;
            for _ in 0..count {
                let size = word(at)? as usize;
                at += 4;
                if !(1..=12000).contains(&size) {
                    return Err(Error::InvalidResponse);
                }
                let der = bytes.get(at..at + size).ok_or(Error::InvalidResponse)?;
                crate::native_certificate::rsa_key(der)?;
                at += size;
            }
            if at + 8 + 4 * count != bytes.len() {
                return Err(Error::InvalidResponse);
            }
        }
        _ => return Err(Error::InvalidResponse),
    }
    Ok(())
}
fn security_response(packet: &[u8], offered: u32) -> Result<(u32, u32), Error> {
    if packet.len() < 10
        || packet[..2] != [3, 0]
        || u16::from_be_bytes([packet[2], packet[3]]) as usize != packet.len()
        || packet[4..9] != [2, 0xf0, 128, 0x7f, 0x66]
    {
        return Err(Error::InvalidResponse);
    }
    // Reuse bounded definite-length DER for the BER length and ordered fields.
    let mut framed = vec![0x30];
    framed.extend(&packet[9..]);
    let mut outer = Der {
        bytes: &framed,
        at: 0,
    };
    let mut fields = Der {
        bytes: outer.expected(0x30)?,
        at: 0,
    };
    outer.done()?;
    if unsigned(fields.expected(0x0a)?)? != 0 {
        return Err(Error::InvalidResponse);
    }
    unsigned(fields.expected(2)?)?;
    let mut params = Der {
        bytes: fields.expected(0x30)?,
        at: 0,
    };
    for _ in 0..8 {
        unsigned(params.expected(2)?)?;
    }
    params.done()?;
    let gcc = fields.expected(4)?;
    fields.done()?;
    if !gcc.starts_with(&[0, 5, 0, 20, 124, 0, 1]) {
        return Err(Error::InvalidResponse);
    }
    let mut at = 7;
    read_per_length(gcc, &mut at)?; // MS-RDPBCGR: this outer PER length is ignored by peers.
    let response = gcc.get(at..at + 6).ok_or(Error::InvalidResponse)?;
    if response[0] != 0x14 || response[3..] != [1, 1, 0] {
        return Err(Error::InvalidResponse);
    }
    at += 6;
    if gcc.get(at..at + 7) != Some(&[1, 0xc0, 0, b'M', b'c', b'D', b'n'][..]) {
        return Err(Error::InvalidResponse);
    }
    at += 7;
    let size = read_per_length(gcc, &mut at)?;
    if at + size != gcc.len() {
        return Err(Error::InvalidResponse);
    }
    let mut selected = None;
    let mut core = false;
    let mut seen = std::collections::BTreeSet::new();
    while at < gcc.len() {
        let header = gcc.get(at..at + 4).ok_or(Error::InvalidResponse)?;
        let kind = u16::from_le_bytes([header[0], header[1]]);
        let length = u16::from_le_bytes([header[2], header[3]]) as usize;
        if length < 4 || !seen.insert(kind) {
            return Err(Error::InvalidResponse);
        }
        let block = gcc.get(at..at + length).ok_or(Error::InvalidResponse)?;
        at += length;
        if kind == 0x0c01 {
            if ![8, 12, 16].contains(&length) {
                return Err(Error::InvalidResponse);
            }
            core = true;
        }
        if kind != 0x0c02 {
            continue;
        }
        if length < 12 {
            return Err(Error::InvalidResponse);
        }
        let method = u32::from_le_bytes(block[4..8].try_into().unwrap());
        let level = u32::from_le_bytes(block[8..12].try_into().unwrap());
        if ![0, 1, 2, 8, 16].contains(&method)
            || level > 4
            || (method == 0) != (level == 0)
            || method != 0 && method != offered
            || (level == 4) != (method == 16)
        {
            return Err(Error::InvalidResponse);
        }
        if method == 0 {
            if length != 12 {
                return Err(Error::InvalidResponse);
            }
        } else {
            if length < 20 {
                return Err(Error::InvalidResponse);
            }
            let random = u32::from_le_bytes(block[12..16].try_into().unwrap()) as usize;
            let cert = u32::from_le_bytes(block[16..20].try_into().unwrap()) as usize;
            if random != 32 || !(4..=12000).contains(&cert) || 20 + random + cert != length {
                return Err(Error::InvalidResponse);
            }
            certificate_framing(&block[52..])?;
        }
        selected = Some((method, level));
    }
    if !core {
        return Err(Error::InvalidResponse);
    }
    selected.ok_or(Error::InvalidResponse)
}
fn layer(
    endpoint: Endpoint<'_>,
    until: Instant,
    offered: u32,
    active: &mut dyn FnMut() -> bool,
) -> Result<String, Error> {
    let mut session = Session::connect(endpoint, until, active)?;
    session.send(&negotiation_request(offered))?;
    let reply = negotiation(&frame(&mut session)?, offered)?;
    match reply {
        Negotiation::Legacy | Negotiation::Selected { protocol: 0, .. } if offered == 0 => {
            Ok("Standard RDP explicitly selected".into())
        }
        Negotiation::Selected { protocol, .. } if protocol != 0 && protocol == offered => {
            session.start_tls(endpoint.host)?;
            Ok(format!(
                "protocol {protocol}; same-connection TLS handshake completed; higher authentication not attempted"
            ))
        }
        Negotiation::Rejected(code) => Ok(format!(
            "explicit negotiation rejection 0x{code:08x}; not an acceptance"
        )),
        _ => Err(Error::InvalidResponse),
    }
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = crate::native_wire::failed(
        "native-rdp-enum-encryption",
        "RDP security layer and encryption-method enumeration",
        Error::InvalidResponse,
    );
    row.evidence="Fresh selected-peer/interface-pinned sessions individually offer Standard RDP, TLS, CredSSP, RDSTLS, CredSSP early authorization and RDS AAD. Enhanced acceptance requires an actual same-connection TLS handshake. Standard-security offers individually test RC4 40/56/128-bit and FIPS using bounded MCS/GCC exchange and exact Server Security Data selection/framing. Stops before channel attachment, Security Exchange, credentials, login or input. Selections are pre-login advertisements, not certificate trust, authenticated access, successful bulk encryption or CVE proof. Silence and incomplete/rejected exchanges remain inconclusive".into();
    row.recommendation="Remove obsolete standard-security methods and require trusted TLS with appropriate NLA/access policy".into();
    if endpoint.tls || !endpoint.is_unicast() {
        return vec![row];
    }
    let deadline = Instant::now()
        + timeout
            .saturating_mul(6)
            .clamp(Duration::from_millis(1), Duration::from_secs(10));
    let mut layers = Vec::new();
    let mut methods = Vec::new();
    let mut accepted = 0;
    let mut weak = false;
    for (offer, name) in LAYERS {
        if !active() || Instant::now() >= deadline {
            break;
        }
        let until = (Instant::now() + Duration::from_millis(650)).min(deadline);
        match layer(endpoint, until, offer, active) {
            Ok(value) => {
                if !value.starts_with("explicit negotiation rejection") {
                    accepted += 1;
                }
                layers.push(format!("{name}: {value}"));
            }
            Err(error) => layers.push(format!("{name}: inconclusive: {}", error.reason())),
        }
    }
    for (offer, name) in METHODS {
        if !active() || Instant::now() >= deadline {
            break;
        }
        let until = (Instant::now() + Duration::from_millis(650)).min(deadline);
        let result = (|| {
            let mut session = Session::connect(endpoint, until, active)?;
            session.send(&negotiation_request(0))?;
            match negotiation(&frame(&mut session)?, 0)? {
                Negotiation::Legacy | Negotiation::Selected { protocol: 0, .. } => (),
                _ => return Err(Error::InvalidResponse),
            }
            session.send(&connect_initial(offer))?;
            security_response(&frame(&mut session)?, offer)
        })();
        match result {
            Ok((method, level)) => {
                accepted += 1;
                weak |= method == 0 || method == 1 || method == 8;
                methods.push(format!(
                    "{name}: selected_method=0x{method:08x}; encryption_level={level}"
                ));
            }
            Err(error) => methods.push(format!("{name}: inconclusive: {}", error.reason())),
        }
    }
    row.status = if weak {
        "risk_indicator"
    } else if accepted > 0 {
        "observed"
    } else {
        "not_assessed"
    }
    .into();
    row.severity = if weak { "medium" } else { "info" }.into();
    row.details = BTreeMap::from([
        ("Security layer attempts".into(), layers),
        ("Standard encryption attempts".into(), methods),
        (
            "Coverage".into(),
            vec![format!(
                "planned_layers=6; planned_methods=4; accepted_observations={accepted}; deadline and cancellation may leave attempts incomplete"
            )],
        ),
    ]);
    vec![row]
}
#[cfg(test)]
#[path = "native_rdp_encryption_tests.rs"]
mod tests;
