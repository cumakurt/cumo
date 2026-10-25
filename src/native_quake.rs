// SPDX-License-Identifier: AGPL-3.0-only
//! One challenged Quake3 status query. No game session, rcon or player-name storage.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{collections::BTreeMap, io::Read, time::Duration};
fn request(challenge: &str) -> Vec<u8> {
    let mut bytes = vec![255; 4];
    bytes.extend(format!("getstatus {challenge}\n").as_bytes());
    bytes
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "Quake3 server metadata".into(),
        name: name.into(),
        value,
    }
}
fn number(bytes: &[u8]) -> Result<u32, Error> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Error::InvalidResponse);
    }
    std::str::from_utf8(bytes)
        .ok()
        .and_then(|value| value.parse().ok())
        .ok_or(Error::InvalidResponse)
}
fn display(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() > 512 {
        return Err(Error::ByteLimit);
    }
    let value = std::str::from_utf8(bytes)
        .map(str::to_owned)
        .unwrap_or_else(|_| bytes.iter().map(|byte| char::from(*byte)).collect());
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn parse(bytes: &[u8], challenge: &str) -> Result<Vec<Record>, Error> {
    if bytes.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    let body = bytes
        .strip_prefix(b"\xff\xff\xff\xffstatusResponse\n")
        .ok_or(Error::InvalidResponse)?;
    if !body.ends_with(b"\n") || body.contains(&0) {
        return Err(Error::InvalidResponse);
    }
    let end = body
        .iter()
        .position(|byte| *byte == b'\n')
        .ok_or(Error::InvalidResponse)?;
    if end > 4096 {
        return Err(Error::ByteLimit);
    }
    let info = body[..end]
        .strip_prefix(b"\\")
        .ok_or(Error::InvalidResponse)?;
    let pairs = info.split(|byte| *byte == b'\\').collect::<Vec<_>>();
    if !pairs.len().is_multiple_of(2) || pairs.len() > 128 {
        return Err(Error::InvalidResponse);
    }
    let mut fields = BTreeMap::new();
    for pair in pairs.chunks_exact(2) {
        let key = std::str::from_utf8(pair[0]).map_err(|_| Error::InvalidResponse)?;
        if key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || pair[1].len() > 512
            || pair[1].iter().any(|byte| byte.is_ascii_control())
            || fields.insert(key, pair[1]).is_some()
        {
            return Err(Error::InvalidResponse);
        }
    }
    if fields.get("challenge").copied() != Some(challenge.as_bytes()) {
        return Err(Error::InvalidResponse);
    }
    let mut records = Vec::new();
    for key in ["sv_hostname", "mapname", "gamename", "game", "version"] {
        if let Some(value) = fields.get(key) {
            records.push(record(key, display(value)?));
        }
    }
    for key in [
        "protocol",
        "sv_maxclients",
        "g_gametype",
        "gametype",
        "sv_privateClients",
    ] {
        if let Some(value) = fields.get(key) {
            let value = number(value)?;
            if key == "sv_maxclients" && value > 256 {
                return Err(Error::InvalidResponse);
            }
            records.push(record(key, value.to_string()));
        }
    }
    for key in ["g_needpass", "g_passworded", "sv_pure"] {
        if let Some(value) = fields.get(key) {
            let value = number(value)?;
            if value > 1 {
                return Err(Error::InvalidResponse);
            }
            records.push(record(key, value.to_string()));
        }
    }
    let players = &body[end + 1..];
    let mut rows = 0usize;
    for line in players.split_inclusive(|byte| *byte == b'\n') {
        if !line.ends_with(b"\n") || line.len() > 1024 {
            return Err(Error::InvalidResponse);
        }
        let line = &line[..line.len() - 1];
        if line.is_empty() {
            return Err(Error::InvalidResponse);
        }
        let score_end = line
            .iter()
            .position(|b| *b == b' ')
            .ok_or(Error::InvalidResponse)?;
        let ping_start = score_end + 1;
        let ping_end = ping_start
            + line[ping_start..]
                .iter()
                .position(|b| *b == b' ')
                .ok_or(Error::InvalidResponse)?;
        for scalar in [&line[..score_end], &line[ping_start..ping_end]] {
            let text = std::str::from_utf8(scalar).map_err(|_| Error::InvalidResponse)?;
            if text.is_empty()
                || !text
                    .bytes()
                    .enumerate()
                    .all(|(index, byte)| byte.is_ascii_digit() || index == 0 && byte == b'-')
                || text.parse::<i32>().is_err()
            {
                return Err(Error::InvalidResponse);
            }
        }
        let name = &line[ping_end + 1..];
        if name.len() < 2 || name.first() != Some(&b'"') || name.last() != Some(&b'"') {
            return Err(Error::InvalidResponse);
        }
        rows += 1;
        if rows > 256 {
            return Err(Error::ByteLimit);
        }
    }
    records.push(record("received_player_rows",format!("{rows}; names, scores and pings discarded; this does not establish a complete live-player inventory")));
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        if endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let mut random = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Connection)?;
        let challenge = random
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        session.send(&request(&challenge))?;
        for _ in 0..8 {
            let bytes = session.receive()?;
            if let Ok(records) = parse(&bytes, &challenge) {
                return Ok(records);
            }
        }
        Err(Error::InvalidResponse)
    })();
    match result{Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"Quake3".into(),records,evidence:"One status query with an echoed fresh diagnostic challenge from the selected connected UDP peer; complete bounded server-info pairs and status-row framing are required. Only allowlisted advertisements and a received-row count are retained. Text is UTF-8 where valid, otherwise Latin-1; color sequences remain inert text. No player names, credentials, returned endpoints, game session, rcon command, master lookup or matching TCP-port inference was used. Advertisements do not establish authentication policy, product identity or CVE applicability".into()},Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"Quake3 (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete matching supported status reply; silence, malformed or unsupported responses do not establish port state, security or an empty inventory".into()}}
}
#[cfg(test)]
#[path = "native_quake_tests.rs"]
mod tests;
