// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded selected-endpoint RPC NULL identification and confirmed rusers names.
use crate::{
    native_rpc::{self, Xdr},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const PROGRAMS: [(u32, u32, &str); 6] = [
    (100000, 4, "RPC mapper"),
    (100002, 3, "Remote user information"),
    (100003, 3, "NFS"),
    (100005, 3, "Mount protocol"),
    (100021, 4, "Network lock manager"),
    (100024, 1, "Network status monitor"),
];
pub(crate) fn request(id: u32, program: u32, version: u32, procedure: u32) -> Vec<u8> {
    [id, 0, 2, program, version, procedure, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect()
}
#[derive(Debug, PartialEq)]
pub(crate) enum Reply<'a> {
    Success(&'a [u8]),
    Unavailable,
    Version(u32, u32),
    Denied(u32),
    Failed,
}
pub(crate) fn envelope(id: u32, bytes: &[u8]) -> Result<Reply<'_>, Error> {
    if bytes.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let mut xdr = Xdr { bytes, at: 0 };
    if xdr.number() != Ok(id) || xdr.number() != Ok(1) {
        return Err(Error::InvalidResponse);
    }
    let result = match xdr.number()? {
        0 => {
            if xdr.number()? != 0 || !xdr.opaque(0)?.is_empty() {
                return Err(Error::InvalidResponse);
            }
            match xdr.number()? {
                0 => return Ok(Reply::Success(&bytes[xdr.at..])),
                1 | 3 => Reply::Unavailable,
                2 => {
                    let low = xdr.number()?;
                    let high = xdr.number()?;
                    if low == 0 || low > high {
                        return Err(Error::InvalidResponse);
                    }
                    Reply::Version(low, high)
                }
                4 | 5 => Reply::Failed,
                _ => return Err(Error::InvalidResponse),
            }
        }
        1 => match xdr.number()? {
            0 => {
                let low = xdr.number()?;
                let high = xdr.number()?;
                if low > high {
                    return Err(Error::InvalidResponse);
                }
                Reply::Failed
            }
            1 => Reply::Denied(xdr.number()?),
            _ => return Err(Error::InvalidResponse),
        },
        _ => return Err(Error::InvalidResponse),
    };
    xdr.finished()?;
    Ok(result)
}
fn names(version: u32, bytes: &[u8]) -> Result<Vec<String>, Error> {
    let mut xdr = Xdr { bytes, at: 0 };
    let count = xdr.number()?;
    if count > 100 {
        return Err(Error::ByteLimit);
    }
    let mut result = Vec::new();
    let mut unique = BTreeSet::new();
    for _ in 0..count {
        let (user, terminal, kind, idle) = match version {
            3 => {
                let user = xdr.text(32)?.to_owned();
                let terminal = xdr.text(32)?.to_owned();
                xdr.text(257)?; // Remote hostname is deliberately discarded.
                let kind = xdr.number()?;
                xdr.number()?;
                let idle = xdr.number()?;
                if kind > 9 {
                    return Err(Error::InvalidResponse);
                }
                (user, terminal, Some(kind), idle)
            }
            2 => {
                let terminal = legacy(xdr.opaque(8)?)?;
                let user = legacy(xdr.opaque(8)?)?;
                legacy(xdr.opaque(16)?)?;
                xdr.number()?;
                let idle = xdr.number()?;
                (user, terminal, None, idle)
            }
            _ => return Err(Error::InvalidResponse),
        };
        if user.is_empty() || terminal.is_empty() {
            return Err(Error::InvalidResponse);
        }
        let encoded=serde_json::to_string(&serde_json::json!({"advertised_user":user,"terminal":terminal,"record_type":kind,"idle_minutes":idle})).map_err(|_|Error::InvalidResponse)?;
        if encoded.len() > 512 {
            return Err(Error::ByteLimit);
        }
        if unique.insert(encoded.clone()) && result.len() < 16 {
            result.push(encoded);
        }
    }
    xdr.finished()?;
    Ok(result)
}
fn legacy(bytes: &[u8]) -> Result<String, Error> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    if bytes[end..].iter().any(|b| *b != 0) {
        return Err(Error::InvalidResponse);
    }
    let text = std::str::from_utf8(&bytes[..end]).map_err(|_| Error::InvalidResponse)?;
    if text.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(text.into())
}
fn exchange(
    session: &mut Session<'_>,
    id: u32,
    program: u32,
    version: u32,
    procedure: u32,
) -> Result<Vec<u8>, Error> {
    let request = request(id, program, version, procedure);
    let mut packet = ((request.len() as u32) | 0x8000_0000)
        .to_be_bytes()
        .to_vec();
    packet.extend(request);
    session.send(&packet)?;
    native_rpc::tcp_reply(session)
}
fn identify(
    mut call: impl FnMut(u32, u32, u32, u32) -> Result<Vec<u8>, Error>,
    id: u32,
) -> Result<(Vec<String>, Option<u32>), Error> {
    let mut xid = id;
    let mut profiles = Vec::new();
    let mut rusers = None;
    for (program, version, name) in PROGRAMS {
        let bytes = call(xid, program, version, 0)?;
        let reply = envelope(xid, &bytes)?;
        xid = xid.wrapping_add(1);
        let confirmed = match reply {
            Reply::Success([]) => Some(version),
            Reply::Success(_) => return Err(Error::InvalidResponse),
            Reply::Version(low, high) => {
                // One bounded retry at a known supported profile, never iterate a
                // peer-supplied interval or infer support from the advertisement.
                let candidate = if matches!(program, 100000 | 100002) && low <= 2 && high >= 2 {
                    2
                } else {
                    profiles.push(format!(
                        "{name} ({program}): version interval {low}..{high} advertised; unconfirmed"
                    ));
                    continue;
                };
                let bytes = call(xid, program, candidate, 0)?;
                let reply = envelope(xid, &bytes)?;
                xid = xid.wrapping_add(1);
                match reply {
                    Reply::Success([]) => Some(candidate),
                    Reply::Unavailable | Reply::Version(_, _) => None,
                    _ => return Err(Error::InvalidResponse),
                }
            }
            Reply::Unavailable => None,
            Reply::Denied(code) => {
                profiles.push(format!("RPC authentication rejected with numeric status {code}; remaining identification suppressed"));
                break;
            }
            Reply::Failed => return Err(Error::InvalidResponse),
        };
        if let Some(version) = confirmed {
            profiles.push(format!(
                "{name}; program {program}; version {version}; complete correlated NULL success"
            ));
            if program == 100002 {
                rusers = Some(version);
            }
            break;
        }
    }
    Ok((profiles, rusers))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut result = Vec::new();
    let outcome = (|| {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let id = native_rpc::nonce()?;
        let (profiles, rusers) = identify(
            |id, p, v, procedure| exchange(&mut session, id, p, v, procedure),
            id,
        )?;
        let confirmed = profiles
            .iter()
            .any(|p| p.contains("complete correlated NULL success"));
        result.push(ResultRow{id:"native-rpc-program-identification".into(),title:"RPC selected-endpoint program identification".into(),status:if confirmed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details:BTreeMap::from([("Selected program results".into(),profiles)]),evidence:"At most six fixed program NULL profiles and two known-version retries on the selected pinned TCP endpoint, sharing one cancellable deadline and transport byte budget. Complete fresh-XID replies and empty NULL results are required. No returned mapper endpoint, authentication token, registration change, file, lock or management operation is used. Version intervals are unverified advertisements; absent results do not establish global service absence".into(),..Default::default()});
        if let Some(version) = rusers {
            let xid = id.wrapping_add(32);
            let bytes = exchange(&mut session, xid, 100002, version, 2)?;
            let row=match envelope(xid,&bytes)? {
                Reply::Success(body)=>ResultRow{id:"native-rpc-rusers".into(),title:"RPC remote-user session advertisements".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([("Advertised sessions (first 16; JSON)".into(),names(version,body)?)]),evidence:"One NAMES request on the same pinned endpoint after correlated rusers NULL success. Complete bounded version 2/3 XDR, at most 100 parsed entries and first 16 distinct projections. Remote hostnames and login times discarded. Advertised users/terminals/idle minutes do not prove current identity, authentication policy or exploitable access. No ALLNAMES, login, returned host request or session operation".into(),..Default::default()},
                _=>crate::native_wire::failed("native-rpc-rusers","RPC remote-user session advertisements",Error::InvalidResponse),
            };
            result.push(row);
        }
        Ok::<(), Error>(())
    })();
    if let Err(error) = outcome {
        let (id, title) = if result.is_empty() {
            (
                "native-rpc-program-identification",
                "RPC selected-endpoint program identification",
            )
        } else {
            (
                "native-rpc-rusers",
                "RPC remote-user session advertisements",
            )
        };
        result.push(crate::native_wire::failed(id, title, error));
    }
    result
}
#[cfg(test)]
#[path = "native_rpc_programs_tests.rs"]
mod tests;
