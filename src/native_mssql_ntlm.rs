// SPDX-License-Identifier: AGPL-3.0-only
//! TDS pre-login and one credential-free NTLM Type-1/Type-2; never Type-3 or SQL.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
type Details = BTreeMap<String, Vec<String>>;
pub(crate) const PRELOGIN: &[u8] = &[0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 1, 0, 0, 0, 0, 0, 2];
pub(crate) fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, 1];
    bytes.extend(((body.len() + 8) as u16).to_be_bytes());
    bytes.extend([0, 0, 1, 0]);
    bytes.extend(body);
    bytes
}
pub(crate) fn read(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut body = Vec::new();
    let mut spid = None;
    for _ in 0..8 {
        let header = session.exact(8)?;
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        if header[0] != 4
            || header[1] & !1 != 0
            || !(8..=16384).contains(&length)
            || spid.is_some_and(|value| value != [header[4], header[5]])
        {
            return Err(Error::InvalidResponse);
        }
        spid = Some([header[4], header[5]]);
        if length - 8 > 16384 - body.len() {
            return Err(Error::ByteLimit);
        }
        body.extend(session.exact(length - 8)?);
        // PacketID and Window are ignored as specified by MS-TDS; the connection pins the peer.
        if header[1] == 1 {
            return Ok(body);
        }
    }
    Err(Error::ByteLimit)
}
pub(crate) fn prelogin(body: &[u8]) -> Result<(Details, bool), Error> {
    let mut cursor = 0;
    let mut fields = BTreeMap::new();
    loop {
        let token = *body.get(cursor).ok_or(Error::InvalidResponse)?;
        cursor += 1;
        if token == 255 {
            break;
        }
        if fields.len() >= 16 || (fields.is_empty() && token != 0) {
            return Err(Error::InvalidResponse);
        }
        let descriptor = body.get(cursor..cursor + 4).ok_or(Error::InvalidResponse)?;
        cursor += 4;
        let start = u16::from_be_bytes([descriptor[0], descriptor[1]]) as usize;
        let length = u16::from_be_bytes([descriptor[2], descriptor[3]]) as usize;
        if start.checked_add(length).is_none_or(|end| end > body.len())
            || fields.insert(token, start..start + length).is_some()
        {
            return Err(Error::InvalidResponse);
        }
    }
    let mut ranges = fields
        .values()
        .filter(|range| !range.is_empty())
        .cloned()
        .collect::<Vec<_>>();
    ranges.sort_by_key(|range| range.start);
    let mut end = cursor;
    for range in ranges {
        if range.start != end {
            return Err(Error::InvalidResponse);
        }
        end = range.end;
    }
    if end != body.len() {
        return Err(Error::InvalidResponse);
    }
    let version = &body[fields.get(&0).ok_or(Error::InvalidResponse)?.clone()];
    let encryption = &body[fields.get(&1).ok_or(Error::InvalidResponse)?.clone()];
    if version.len() != 6 || encryption.len() != 1 || encryption[0] > 3 {
        return Err(Error::InvalidResponse);
    }
    // Do not attempt another mechanism when a server requires federated authentication.
    let mut allowed = encryption == [2];
    if let Some(range) = fields.get(&6) {
        let value = &body[range.clone()];
        if value.len() != 1 || value[0] > 1 {
            return Err(Error::InvalidResponse);
        }
        allowed &= value == [0];
    }
    if let Some(range) = fields.get(&2) {
        let value = &body[range.clone()];
        if value != [0] {
            allowed = false;
        }
    }
    let mut details = Details::from([
        (
            "Pre-login version advertisement".into(),
            vec![format!(
                "{}.{}.{}; sub-build {}",
                version[0],
                version[1],
                u16::from_be_bytes([version[2], version[3]]),
                u16::from_be_bytes([version[4], version[5]])
            )],
        ),
        (
            "Pre-login encryption response".into(),
            vec![format!(
                "{}; client offered only the no-inner-TLS diagnostic profile; this does not establish the server's TLS capabilities",
                encryption[0]
            )],
        ),
    ]);
    if !allowed {
        details.insert("NTLM assessment".into(), vec!["Not assessed: selected encryption/instance/authentication profile unsupported; no LOGIN7, credential or plaintext fallback after a TLS requirement".into()]);
    }
    Ok((details, allowed))
}
fn login() -> Vec<u8> {
    // No workstation/domain, user, password, database, attach-file, client MAC or client OS version.
    let mut negotiate = vec![0; 32];
    negotiate[..8].copy_from_slice(b"NTLMSSP\0");
    negotiate[8..12].copy_from_slice(&1u32.to_le_bytes());
    negotiate[12..16].copy_from_slice(&0xa0888205u32.to_le_bytes());
    negotiate[20..24].copy_from_slice(&32u32.to_le_bytes());
    negotiate[28..32].copy_from_slice(&32u32.to_le_bytes());
    let mut body = vec![0; 94];
    let length = (body.len() + negotiate.len()) as u32;
    body[..4].copy_from_slice(&length.to_le_bytes());
    body[4..8].copy_from_slice(&0x74000004u32.to_le_bytes());
    body[8..12].copy_from_slice(&4096u32.to_le_bytes());
    body[24] = 0x10; // Disable dump/load capability; no initial database/language change requested.
    body[25] = 0x80; // Integrated security, without an authenticated identity.
    for at in [36, 40, 44, 48, 52, 60, 64, 68, 78, 82, 86] {
        body[at..at + 2].copy_from_slice(&94u16.to_le_bytes());
    }
    body[80..82].copy_from_slice(&(negotiate.len() as u16).to_le_bytes());
    body.extend(negotiate);
    frame(0x10, &body)
}
fn error_number(bytes: &[u8]) -> Result<u32, Error> {
    if bytes.len() < 14 {
        return Err(Error::InvalidResponse);
    }
    let number = u32::from_le_bytes(bytes[..4].try_into().unwrap());
    let mut cursor = 6;
    for width in [2, 1, 1] {
        let count = if width == 2 {
            let header = bytes
                .get(cursor..cursor + 2)
                .ok_or(Error::InvalidResponse)?;
            usize::from(u16::from_le_bytes(header.try_into().unwrap()))
        } else {
            usize::from(*bytes.get(cursor).ok_or(Error::InvalidResponse)?)
        };
        cursor += width;
        let value = bytes
            .get(cursor..cursor + count * 2)
            .ok_or(Error::InvalidResponse)?;
        if char::decode_utf16(
            value
                .chunks_exact(2)
                .map(|unit| u16::from_le_bytes(unit.try_into().unwrap())),
        )
        .any(|value| value.is_err())
        {
            return Err(Error::InvalidResponse);
        }
        cursor += count * 2;
    }
    if cursor + 4 != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(number)
}
enum Reply {
    Challenge(Details),
    Rejection(u32),
}
fn challenge(body: &[u8]) -> Result<Reply, Error> {
    if body.len() < 3 {
        return Err(Error::InvalidResponse);
    }
    let length = usize::from(u16::from_le_bytes([body[1], body[2]]));
    let token = body.get(3..3 + length).ok_or(Error::InvalidResponse)?;
    match body[0] {
        0xed if body.len() == 3 + length => Ok(Reply::Challenge(crate::native_ntlm::parse(token)?)),
        0xaa => {
            let remaining = &body[3 + length..];
            if !remaining.is_empty() && (remaining.len() != 13 || remaining[0] != 0xfd) {
                return Err(Error::InvalidResponse);
            }
            Ok(Reply::Rejection(error_number(token)?))
        }
        _ => Err(Error::InvalidResponse),
    }
}
fn row(details: Details, observed: bool) -> ResultRow {
    ResultRow { id: "native-mssql-ntlm-info".into(), title: "TDS NTLM pre-authentication target advertisements".into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "One pinned TDS pre-login and, only after an explicit supported no-inner-TLS response, one TDS 7.4 LOGIN7 carrying credential-free NTLM Type-1. Required option offsets/lengths, unique table fields, bounded TDS packet assembly and complete SSPI/Type-2 framing are validated. The diagnostic Type-1 supplies no workstation, domain or client OS version; LOGIN7 supplies no user/password/database/attach-file. A TLS/unsupported profile requirement stops before LOGIN7; observed outer TLS is preserved. Pre-login observations survive later failure. Type-2 names/version/time remain advertisements; challenge bytes, error text and tokens are discarded. No Type-3, completed login, query/batch/RPC, database/object inventory, browser/named-pipe discovery, credential fallback or returned-target request occurs. This does not establish installed OS, domain membership, effective authentication, patch state or vulnerability status. Wrapped TLS/other SSPI profiles remain unassessed".into(),
        recommendation: "Review intended integrated-authentication metadata exposure; verify target identity and encryption policy independently".into() }
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&frame(0x12, PRELOGIN))?;
    let (mut details, allowed) = prelogin(&read(&mut session)?)?;
    if !allowed {
        return Ok(row(details, false));
    }
    let result = (|| {
        session.send(&login())?;
        challenge(&read(&mut session)?)
    })();
    let observed = match result {
        Ok(Reply::Challenge(values)) => {
            details.extend(values);
            true
        }
        Ok(Reply::Rejection(number)) => {
            details.insert(
                "LOGIN7 error number advertisement".into(),
                vec![number.to_string()],
            );
            false
        }
        Err(error) => {
            details.insert(
                "NTLM assessment".into(),
                vec![format!(
                    "Not assessed: {}; pre-login retained; no further authentication request",
                    error.reason()
                )],
            );
            false
        }
    };
    Ok(row(details, observed))
}
#[cfg(test)]
#[path = "native_mssql_ntlm_tests.rs"]
mod tests;
