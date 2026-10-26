// SPDX-License-Identifier: AGPL-3.0-only
//! A single credential-free Back Orifice PING; no plugin, file or state action.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};

const ID: &str = "native-backorifice-info";
const TITLE: &str = "Back Orifice PING version advertisement";

/// Published Back Orifice packet prefix. A reply is only accepted when the
/// decrypted datagram starts with this exact value.
const MAGIC: &[u8; 8] = b"*!*QWTY?";
const PING: u8 = 0x01;
/// Magic (8) + declared size (4) + packet identifier (4) + type (1).
const HEADER: usize = 17;
/// Two empty argument strings contribute one NUL terminator each.
const REQUEST_SIZE: usize = HEADER + 2;
/// The reference obfuscation implementation stops after 256 bytes, so longer
/// datagrams cannot be decoded faithfully and are treated as bounded failures.
const MAX_REPLY: usize = 256;
/// No-password initial seed used by the published client.
const SEED: u32 = 31337;

const EVIDENCE: &str = "One connected selected-peer UDP PING datagram on the pinned endpoint only, using the documented 19-byte magic/size/packet-id/type framing and the no-password obfuscation seed with a fresh random 32-bit packet identifier. One reply is accepted only after decryption to the exact magic, a declared size that fits the datagram, the echoed packet identifier, packet type PING and a complete !PONG!version!hostname! structure; at most 256 bytes are decrypted, with no retries and no password. The version remains an unverified self-advertisement and does not prove installed software, patch level, ownership, authentication state or a vulnerability; the host identifier, packet identifier and payload are discarded. No SYSINFO, process, network, redirect, share, application or plugin command, plugin execution, file/registry/process action, configuration write, ping flood or returned-peer connection occurs. Ignored PING, password requirements, alternate reply ports or malformed replies remain unassessed";

const RECOMMENDATION: &str = "Confirm that this Back Orifice listener is intended and authorized; remove or isolate it and independently verify software identity";

/// The reference client advances the 24-bit LCG before deriving the key byte
/// used for that position, and uses the same stream for both directions.
fn obfuscate(bytes: &[u8]) -> Vec<u8> {
    let mut seed = SEED;
    bytes
        .iter()
        .map(|byte| {
            seed = seed.wrapping_mul(214_013).wrapping_add(2_531_011) & 0x00ff_ffff;
            byte ^ (seed >> 16) as u8
        })
        .collect()
}

fn request(identifier: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(REQUEST_SIZE);
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&(REQUEST_SIZE as u32).to_le_bytes());
    bytes.extend_from_slice(&identifier.to_le_bytes());
    bytes.push(PING);
    bytes.extend_from_slice(&[0, 0]);
    obfuscate(&bytes)
}

/// Fresh per-run identifier. The published unfragmented packet header uses
/// this field to match a reply to a previously sent request.
fn packet_identifier() -> Result<u32, Error> {
    let mut bytes = [0u8; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Connection)?;
    Ok(u32::from_le_bytes(bytes))
}

fn word(bytes: &[u8], at: usize) -> Result<u32, Error> {
    let value = bytes.get(at..at + 4).ok_or(Error::InvalidResponse)?;
    Ok(u32::from_le_bytes(
        value.try_into().map_err(|_| Error::InvalidResponse)?,
    ))
}

/// Returns only the advertised version; the hostname and raw payload are
/// intentionally not retained.
fn parse(reply: &[u8], identifier: u32) -> Result<String, Error> {
    if reply.len() > MAX_REPLY {
        return Err(Error::ByteLimit);
    }
    if reply.len() < HEADER {
        return Err(Error::InvalidResponse);
    }
    let packet = obfuscate(reply);
    if packet.get(..MAGIC.len()) != Some(&MAGIC[..]) {
        return Err(Error::InvalidResponse);
    }
    let declared = word(&packet, 8)? as usize;
    if declared <= HEADER || declared > packet.len() {
        return Err(Error::InvalidResponse);
    }
    // Header-ID semantics: https://www.oocities.org/thestarman3/avt/bo/boproto.html
    // Packet IDs are little-endian and must belong to this PING. A valid
    // no-password PONG from an earlier exchange is still an unrelated reply.
    if word(&packet, 12)? != identifier || packet[HEADER - 1] != PING {
        return Err(Error::InvalidResponse);
    }
    let payload = &packet[HEADER..declared];
    let end = payload
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |index| index + 1);
    let payload = &payload[..end];
    if payload.is_empty() || !payload.iter().all(|byte| (0x20..=0x7e).contains(byte)) {
        return Err(Error::InvalidResponse);
    }
    let text = std::str::from_utf8(payload).map_err(|_| Error::InvalidResponse)?;
    let body = text.strip_prefix("!PONG!").ok_or(Error::InvalidResponse)?;
    let (version, rest) = body.split_once('!').ok_or(Error::InvalidResponse)?;
    let hostname = rest.strip_suffix('!').ok_or(Error::InvalidResponse)?;
    if hostname.contains('!')
        || hostname.len() > 256
        || version.is_empty()
        || version.len() > 32
        || !version
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'!')
    {
        return Err(Error::InvalidResponse);
    }
    Ok(version.to_owned())
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Back Orifice PING observation not assessed: {reason}. No file, registry, process, plugin, redirect or configuration action and no returned-peer connection was attempted; the absence of a valid PONG does not establish that the service is absent, patched or secure"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn observed(version: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([
            ("Version advertisement".into(), vec![version.into()]),
            (
                "Packet handling".into(),
                vec![
                    "One 19-byte PING request; one bounded reply; hostname and packet identifier discarded"
                        .into(),
                ],
            ),
        ]),
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    identifier: u32,
) -> Result<String, Error> {
    let mut session = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&request(identifier))?;
    parse(&session.receive()?, identifier)
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return vec![unassessed(
            "No packet was sent because the selected endpoint is not a unicast address or requires TLS",
        )];
    }
    let identifier = match packet_identifier() {
        Ok(identifier) => identifier,
        Err(error) => {
            return vec![unassessed(&format!(
                "No packet was sent: {}",
                error.reason()
            ))];
        }
    };
    match exchange(endpoint, timeout, active, identifier) {
        Ok(version) => vec![observed(&version)],
        Err(Error::Cancelled) => vec![],
        Err(error) => vec![unassessed(error.reason())],
    }
}

/// Directed-UDP adapter: one row becomes the observation's records while the
/// protocol/evidence stay consistent with a positive or unassessed outcome.
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> crate::advanced::UdpObservation {
    let port = endpoint.address.port();
    let Some(row) = run(endpoint, timeout, active).into_iter().next() else {
        return crate::advanced::UdpObservation {
            port,
            status: "unknown".into(),
            protocol: "Back Orifice probe".into(),
            evidence: "UDP inventory cancelled before sending a probe".into(),
            records: Vec::new(),
        };
    };
    if row.status == "observed" {
        let records = row
            .details
            .into_iter()
            .map(|(name, values)| crate::advanced::Record {
                kind: "native-backorifice-info".into(),
                name,
                value: values.join("; "),
            })
            .collect();
        crate::advanced::UdpObservation {
            port,
            status: "responded".into(),
            protocol: "Back Orifice PING advertisement".into(),
            evidence: row.evidence,
            records,
        }
    } else {
        crate::advanced::UdpObservation {
            port,
            status: "unknown".into(),
            protocol: "Back Orifice probe".into(),
            evidence: row.evidence,
            records: Vec::new(),
        }
    }
}

#[cfg(test)]
#[path = "native_backorifice_tests.rs"]
mod tests;
