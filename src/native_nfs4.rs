// SPDX-License-Identifier: AGPL-3.0-only
//! Two read-only NFSv4.0 root compounds. No mount protocol, files, stateids or sessions.
use crate::{
    native_rpc::{self, Xdr},
    native_rpc_programs::{self, Reply},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Instant,
};
type Details = BTreeMap<String, Vec<String>>;
const SPACE: &[u32] = &[21, 22, 23, 42, 43, 44];
const ENTRY: &[u32] = &[1, 4];
fn number(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend(value.to_be_bytes());
}
fn opaque(bytes: &mut Vec<u8>, value: &[u8]) {
    number(bytes, value.len() as u32);
    bytes.extend(value);
    bytes.resize(bytes.len() + (4 - value.len() % 4) % 4, 0);
}
fn bitmap(bytes: &mut Vec<u8>, attributes: &[u32]) {
    let count = attributes.iter().max().map_or(0, |last| last / 32 + 1);
    number(bytes, count);
    for word in 0..count {
        number(
            bytes,
            attributes
                .iter()
                .filter(|a| **a / 32 == word)
                .fold(0, |mask, a| mask | 1 << (a % 32)),
        );
    }
}
fn request(id: u32, tag: &str, directory: bool) -> Vec<u8> {
    let mut bytes = native_rpc_programs::request(id, 100003, 4, 1);
    opaque(&mut bytes, tag.as_bytes());
    number(&mut bytes, 0);
    number(&mut bytes, 2);
    number(&mut bytes, 24); // PUTROOTFH: server namespace root, not a local filesystem path.
    if directory {
        number(&mut bytes, 26);
        bytes.extend([0; 16]); // Initial cookie and verifier.
        number(&mut bytes, 4096);
        number(&mut bytes, 8192);
        bitmap(&mut bytes, ENTRY);
    } else {
        number(&mut bytes, 9);
        bitmap(&mut bytes, SPACE);
    }
    let mut framed = ((bytes.len() as u32) | 0x8000_0000).to_be_bytes().to_vec();
    framed.extend(bytes);
    framed
}
fn wide(xdr: &mut Xdr<'_>) -> Result<u64, Error> {
    Ok((u64::from(xdr.number()?) << 32) | u64::from(xdr.number()?))
}
fn boolean(xdr: &mut Xdr<'_>) -> Result<bool, Error> {
    match xdr.number()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidResponse),
    }
}
fn attributes(xdr: &mut Xdr<'_>, allowed: &[u32]) -> Result<BTreeMap<u32, u64>, Error> {
    let words = xdr.number()?;
    if words > 2 {
        return Err(Error::InvalidResponse);
    }
    let mut requested = Vec::new();
    for word in 0..words {
        let bits = xdr.number()?;
        for bit in 0..32 {
            if bits & (1 << bit) != 0 {
                let index = word * 32 + bit;
                if !allowed.contains(&index) {
                    return Err(Error::InvalidResponse);
                }
                requested.push(index);
            }
        }
    }
    let mut values = Xdr {
        bytes: xdr.opaque(128)?,
        at: 0,
    };
    let mut result = BTreeMap::new();
    for index in requested {
        let value = if index == 1 {
            let kind = values.number()?;
            if !(1..=9).contains(&kind) {
                return Err(Error::InvalidResponse);
            }
            u64::from(kind)
        } else {
            wide(&mut values)?
        };
        result.insert(index, value);
    }
    values.finished()?;
    Ok(result)
}
#[derive(Debug, PartialEq)]
enum Outcome {
    Observed(Details),
    Denied(u32),
}
fn parse(id: u32, tag: &str, directory: bool, bytes: &[u8]) -> Result<Outcome, Error> {
    let payload = match native_rpc_programs::envelope(id, bytes)? {
        Reply::Success(payload) => payload,
        _ => return Err(Error::InvalidResponse),
    };
    let mut xdr = Xdr {
        bytes: payload,
        at: 0,
    };
    let overall = xdr.number()?;
    if xdr.text(64)? != tag {
        return Err(Error::InvalidResponse);
    }
    let count = xdr.number()?;
    if count == 0 {
        if overall == 0 {
            return Err(Error::InvalidResponse);
        }
        xdr.finished()?;
        return Ok(Outcome::Denied(overall));
    }
    if count > 2 || xdr.number()? != 24 {
        return Err(Error::InvalidResponse);
    }
    let root = xdr.number()?;
    if root != 0 {
        if count != 1 || overall != root {
            return Err(Error::InvalidResponse);
        }
        xdr.finished()?;
        return Ok(Outcome::Denied(root));
    }
    if count != 2 || xdr.number()? != if directory { 26 } else { 9 } {
        return Err(Error::InvalidResponse);
    }
    let status = xdr.number()?;
    if status != overall {
        return Err(Error::InvalidResponse);
    }
    if status != 0 {
        xdr.finished()?;
        return Ok(Outcome::Denied(status));
    }
    let details = if directory {
        if payload.len() - xdr.at > 8192 {
            return Err(Error::ByteLimit);
        }
        wide(&mut xdr)?; // Opaque eight-byte cookie verifier discarded, never reused.
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        let mut cookies = BTreeSet::new();
        let mut count = 0;
        while boolean(&mut xdr)? {
            if count == 64 {
                return Err(Error::ByteLimit);
            }
            count += 1;
            let cookie = wide(&mut xdr)?;
            if cookie <= 2 || !cookies.insert(cookie) {
                return Err(Error::InvalidResponse);
            }
            let name = xdr.text(255)?;
            if name.is_empty()
                || matches!(name, "." | "..")
                || name.contains('/')
                || !seen.insert(name.to_owned())
            {
                return Err(Error::InvalidResponse);
            }
            let attrs = attributes(&mut xdr, ENTRY)?;
            if entries.len() < 16 {
                let entry=serde_json::to_string(&serde_json::json!({"advertised_name":name,"type_code":attrs.get(&1),"size_bytes":attrs.get(&4)})).map_err(|_|Error::InvalidResponse)?;
                if entry.len() > 512 {
                    return Err(Error::ByteLimit);
                }
                entries.push(entry);
            }
        }
        let eof = boolean(&mut xdr)?;
        BTreeMap::from([
            ("Root first-page entries".into(), entries),
            (
                "Listing scope".into(),
                vec![format!(
                    "{count} entries parsed; first 16 displayed; server EOF advertisement {eof}; no continuation or child lookup"
                )],
            ),
        ])
    } else {
        let values = attributes(&mut xdr, SPACE)?;
        if values.is_empty() {
            return Err(Error::InvalidResponse);
        }
        let names = [
            (21, "Available file slots"),
            (22, "Free file slots"),
            (23, "Total file slots"),
            (42, "Available bytes for this anonymous context"),
            (43, "Free bytes"),
            (44, "Total bytes"),
        ];
        names
            .into_iter()
            .map(|(index, name)| {
                (
                    name.into(),
                    vec![
                        values
                            .get(&index)
                            .map_or_else(|| "Not returned".into(), u64::to_string),
                    ],
                )
            })
            .collect()
    };
    xdr.finished()?;
    Ok(Outcome::Observed(details))
}
fn identity(directory: bool) -> (&'static str, &'static str) {
    if directory {
        (
            "native-nfs4-root-list",
            "NFSv4 root first-page directory metadata",
        )
    } else {
        (
            "native-nfs4-space",
            "NFSv4 root filesystem capacity advertisements",
        )
    }
}
fn row(directory: bool, outcome: Outcome) -> ResultRow {
    let (id, title) = identity(directory);
    let (status, details) = match outcome {
        Outcome::Observed(details) => ("observed", details),
        Outcome::Denied(code) => (
            "not_assessed",
            BTreeMap::from([(
                "Server status".into(),
                vec![format!(
                    "NFSv4 numeric status {code}; no authentication retry or alternate path attempted"
                )],
            )]),
        ),
    };
    ResultRow{id:id.into(),title:title.into(),status:status.into(),severity:"info".into(),details,evidence:"Selected-peer NFSv4.0 COMPOUND with AUTH_NONE, fresh RPC XID and echoed compound tag, exactly PUTROOTFH followed by GETATTR or initial READDIR. Strict result operation/status order, XDR lengths/padding, requested attribute subset and complete record framing are required. Capacity is user-context metadata for the server namespace root, not a verified disk inventory. Listing parses at most 64 entries and displays first 16 names/type/size advertisements from one page; cookies/verifiers are discarded. No MOUNT, client-ID/session creation, OPEN, READ file content, LOOKUP traversal, continuation, filehandle retention, credentials, write, lock or returned host/referral connection occurs. Protocol advertisements and anonymous visibility do not establish verified host identity, global authorization, physical filesystem layout or vulnerability".into(),recommendation:"Review intended anonymous root metadata visibility and independently verify export, authentication and namespace policy".into()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut result = Vec::new();
    let outcome = (|| {
        if !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut session = Session::connect(endpoint, deadline, active)?;
        let first = native_rpc::nonce()?;
        for directory in [false, true] {
            let id = first.wrapping_add(u32::from(directory));
            let tag = format!("cumo-{id:08x}");
            session.send(&request(id, &tag, directory))?;
            let parsed = parse(id, &tag, directory, &native_rpc::tcp_reply(&mut session)?)?;
            let denied = matches!(parsed, Outcome::Denied(_));
            result.push(row(directory, parsed));
            if denied {
                break;
            }
        }
        Ok::<(), Error>(())
    })();
    let error = outcome.err().unwrap_or(Error::InvalidResponse);
    while result.len() < 2 {
        let (id, title) = identity(!result.is_empty());
        result.push(crate::native_wire::failed(id, title, error));
    }
    result
}
#[cfg(test)]
#[path = "native_nfs4_tests.rs"]
mod tests;
