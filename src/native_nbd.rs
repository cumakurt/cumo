// SPDX-License-Identifier: AGPL-3.0-only
//! NBD handshake/LIST/INFO metadata; never enters block transmission.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const OPTIONS: u64 = 0x49484156454f5054;
const REPLIES: u64 = 0x0003e889045565a9;
type Details = BTreeMap<String, Vec<String>>;
pub(crate) fn recognizes(bytes: &[u8]) -> bool {
    if bytes.len() < 16 || &bytes[..8] != b"NBDMAGIC" {
        return false;
    }
    let Ok(magic) = bytes[8..16].try_into().map(u64::from_be_bytes) else {
        return false;
    };
    match magic {
        OPTIONS => bytes.len() >= 18,
        0x0000420281861253 => bytes.len() >= 152 && bytes[28..152].iter().all(|byte| *byte == 0),
        _ => false,
    }
}
fn int(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() > 256 {
        return Err(Error::ByteLimit);
    }
    let value = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}
fn send(session: &mut Session<'_>, option: u32, body: &[u8]) -> Result<(), Error> {
    let mut bytes = OPTIONS.to_be_bytes().to_vec();
    bytes.extend(option.to_be_bytes());
    bytes.extend((body.len() as u32).to_be_bytes());
    bytes.extend(body);
    session.send(&bytes)
}
fn reply(session: &mut Session<'_>, option: u32) -> Result<(u32, Vec<u8>), Error> {
    let header = session.exact(20)?;
    if header[..8] != REPLIES.to_be_bytes() || int(&header, 8)? != option {
        return Err(Error::InvalidResponse);
    }
    let size = int(&header, 16)? as usize;
    if size > 4096 {
        return Err(Error::ByteLimit);
    }
    Ok((int(&header, 12)?, session.exact(size)?))
}
enum Listing {
    Names(Vec<String>),
    Error(u32),
}
fn list(session: &mut Session<'_>) -> Result<Listing, Error> {
    send(session, 3, &[])?;
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    for _ in 0..17 {
        let (kind, body) = reply(session, 3)?;
        match kind {
            1 if body.is_empty() => return Ok(Listing::Names(names)),
            2 => {
                let size = int(&body, 0)? as usize;
                if size > 256 || names.len() >= 16 {
                    return Err(Error::ByteLimit);
                }
                let name = text(body.get(4..4 + size).ok_or(Error::InvalidResponse)?)?;
                if !seen.insert(name.clone()) {
                    return Err(Error::InvalidResponse);
                }
                names.push(name);
                // Optional human-readable descriptions are deliberately discarded.
            }
            kind if kind & 0x80000000 != 0 => return Ok(Listing::Error(kind)),
            _ => return Err(Error::InvalidResponse),
        }
    }
    Err(Error::ByteLimit)
}
fn info(session: &mut Session<'_>, name: &str) -> Result<Vec<String>, Error> {
    let mut body = (name.len() as u32).to_be_bytes().to_vec();
    body.extend(name.as_bytes());
    body.extend([0, 1, 0, 0]); // One requested NBD_INFO_EXPORT.
    send(session, 6, &body)?;
    let mut values = Vec::new();
    let mut export = false;
    let mut seen = BTreeSet::new();
    for _ in 0..8 {
        let (kind, body) = reply(session, 6)?;
        match kind {
            1 if body.is_empty() && export => return Ok(values),
            3 => {
                let kind = u16::from_be_bytes(
                    body.get(..2)
                        .ok_or(Error::InvalidResponse)?
                        .try_into()
                        .map_err(|_| Error::InvalidResponse)?,
                );
                if kind <= 3 && !seen.insert(kind) {
                    return Err(Error::InvalidResponse);
                }
                match kind {
                    0 => {
                        if body.len() != 12 {
                            return Err(Error::InvalidResponse);
                        }
                        let size = u64::from_be_bytes(
                            body[2..10].try_into().map_err(|_| Error::InvalidResponse)?,
                        );
                        let flags = u16::from_be_bytes(
                            body[10..12]
                                .try_into()
                                .map_err(|_| Error::InvalidResponse)?,
                        );
                        if flags & 1 == 0 {
                            return Err(Error::InvalidResponse);
                        }
                        values.push(format!("Export bytes={size}; transmission flags=0x{flags:04x}; read-only advertised={}",flags&2!=0));
                        export = true;
                    }
                    1 => {
                        let canonical = text(&body[2..])?;
                        values.push(if canonical==name {"Canonical name matches requested export"} else {"Canonical name differs from request; value discarded and not followed"}.into());
                    }
                    2 => (),
                    3 => {
                        if body.len() != 14 {
                            return Err(Error::InvalidResponse);
                        }
                        let (min, preferred, max) =
                            (int(&body, 2)?, int(&body, 6)?, int(&body, 10)?);
                        if !min.is_power_of_two()
                            || !preferred.is_power_of_two()
                            || min > 65536
                            || preferred < min
                            || max < preferred
                        {
                            return Err(Error::InvalidResponse);
                        }
                        values.push(format!(
                            "Advertised block-size min/preferred/max: {min}/{preferred}/{max}"
                        ));
                    }
                    _ => (), // Unknown bounded information types are ignored as required by the protocol.
                }
            }
            kind if kind & 0x80000000 != 0 => {
                return Ok(vec![format!(
                    "INFO option status 0x{kind:08x}; no export properties assessed"
                )]);
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    Err(Error::ByteLimit)
}
fn inventory(session: &mut Session<'_>) -> Result<Details, Error> {
    let header = session.exact(16)?;
    if &header[..8] != b"NBDMAGIC" {
        return Err(Error::InvalidResponse);
    }
    let magic = u64::from_be_bytes(header[8..].try_into().map_err(|_| Error::InvalidResponse)?);
    if magic == 0x0000420281861253 {
        let bytes = session.exact(136)?;
        if bytes[12..].iter().any(|b| *b != 0) {
            return Err(Error::InvalidResponse);
        }
        let size = u64::from_be_bytes(bytes[..8].try_into().map_err(|_| Error::InvalidResponse)?);
        return Ok(Details::from([
            (
                "Handshake".into(),
                vec!["Oldstyle; passive default-export advertisement only".into()],
            ),
            (
                "Default export".into(),
                vec![format!("bytes={size}; flags=0x{:08x}", int(&bytes, 8)?)],
            ),
        ]));
    }
    if magic != OPTIONS {
        return Err(Error::InvalidResponse);
    }
    let flags = u16::from_be_bytes(
        session
            .exact(2)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    let mut details = Details::from([(
        "Handshake".into(),
        vec![format!("Newstyle; flags=0x{flags:04x}")],
    )]);
    if flags & 1 == 0 {
        details.insert("Assessment".into(),vec!["Non-fixed newstyle lacks the supported metadata options; no export selection or transmission was attempted".into()]);
        return Ok(details);
    }
    session.send(&(1u32 | u32::from(flags & 2)).to_be_bytes())?;
    let mut names = match list(session)? {
        Listing::Names(names) => {
            details.insert("Listed export count".into(), vec![names.len().to_string()]);
            details.insert("Export name advertisements".into(), names.clone());
            names
        }
        Listing::Error(code) => {
            details.insert(
                "LIST assessment".into(),
                vec![format!(
                    "Option status 0x{code:08x}; catalog not assessed, not an empty export list"
                )],
            );
            if code != 0x80000001 {
                send(session, 2, &[])?;
                let (kind, body) = reply(session, 2)?;
                if kind != 1 || !body.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                return Ok(details);
            }
            Vec::new()
        }
    };
    if !names.iter().any(String::is_empty) {
        names.insert(0, String::new());
    }
    let mut outcomes = Vec::new();
    for name in names {
        let label = if name.is_empty() {
            "<default export>"
        } else {
            &name
        };
        match info(session, &name) {
            Ok(values) => {
                for value in values {
                    outcomes.push(format!("{label}: {value}"));
                }
            }
            Err(error) => {
                outcomes.push(format!(
                    "{label}: {}; remaining metadata not assessed",
                    error.reason()
                ));
                details.insert("Export metadata".into(), outcomes);
                return Ok(details); // Framing/deadline failure prevents further option or block requests.
            }
        }
    }
    details.insert("Export metadata".into(), outcomes);
    send(session, 2, &[])?;
    let (kind, body) = reply(session, 2)?;
    if kind != 1 || !body.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(details)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let details = inventory(&mut session)?;
    Ok(ResultRow{id:"native-nbd-info".into(),title:"Network block device metadata".into(),status:"observed".into(),severity:"info".into(),details,evidence:"Pinned bounded oldstyle/default or fixed-newstyle LIST/INFO negotiation only. At most 16 listed names plus a default-export metadata query; every option reply is correlated and complete. LIST failures and INFO outcomes remain explicit; an empty list does not establish that no exports exist. Descriptions and error text were discarded. ABORT ends complete fixed-newstyle negotiation. No EXPORT_NAME, GO, transmission, block read/write, device attachment, authentication, protocol STARTTLS fallback or returned-target operation was attempted. Names, sizes and flags are unverified advertisements".into(),recommendation:"Review intentional export metadata disclosure, transport policy and actual authorization separately; no block access was tested".into()})
}
#[cfg(test)]
#[path = "native_nbd_tests.rs"]
mod tests;
