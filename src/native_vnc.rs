// SPDX-License-Identifier: AGPL-3.0-only
//! RFB version/security advertisements; no authentication, ClientInit or framebuffer.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
fn version(bytes: &[u8]) -> Result<(u16, u16), Error> {
    if bytes.len() != 12
        || &bytes[..4] != b"RFB "
        || bytes[7] != b'.'
        || bytes[11] != b'\n'
        || !bytes[4..7]
            .iter()
            .chain(bytes[8..11].iter())
            .all(u8::is_ascii_digit)
    {
        return Err(Error::InvalidResponse);
    }
    let major = std::str::from_utf8(&bytes[4..7])
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(Error::InvalidResponse)?;
    let minor = std::str::from_utf8(&bytes[8..11])
        .ok()
        .and_then(|text| text.parse().ok())
        .ok_or(Error::InvalidResponse)?;
    if major != 3 || minor < 3 {
        return Err(Error::InvalidResponse);
    }
    Ok((major, minor))
}
fn security_name(kind: u32) -> &'static str {
    match kind {
        1 => "None (advertised only)",
        2 => "VNC Authentication",
        5 => "RA2",
        6 => "RA2ne",
        16 => "Tight",
        18 => "TLS",
        19 => "VeNCrypt",
        20 => "SASL",
        22 => "XVP",
        30 => "ARD",
        256 => "Plain",
        257 => "TLSNone",
        258 => "TLSVnc",
        259 => "TLSPlain",
        260 => "X509None",
        261 => "X509Vnc",
        262 => "X509Plain",
        263 => "TLSSASL",
        264 => "X509SASL",
        265 => "Ident",
        266 => "TLSIdent",
        267 => "X509Ident",
        _ => "unmapped numeric type",
    }
}
fn vencrypt(session: &mut Session<'_>) -> Result<Vec<String>, Error> {
    let version = session.exact(2)?;
    if version != [0, 2] {
        return Err(Error::InvalidResponse);
    }
    session.send(&[0, 2])?;
    if session.exact(1)? != [0] {
        return Err(Error::InvalidResponse);
    }
    let count = usize::from(session.exact(1)?[0]);
    if !(1..=64).contains(&count) {
        return Err(Error::InvalidResponse);
    }
    let bytes = session.exact(count * 4)?;
    let mut seen = BTreeSet::new();
    let mut values = Vec::new();
    for bytes in bytes.chunks_exact(4) {
        let kind = u32::from_be_bytes(bytes.try_into().map_err(|_| Error::InvalidResponse)?);
        if kind == 0 || kind == 19 || !seen.insert(kind) {
            return Err(Error::InvalidResponse);
        }
        values.push(format!("{kind}: {} (not selected)", security_name(kind)));
    }
    Ok(values)
}
fn denial(session: &mut Session<'_>) -> Result<(), Error> {
    let length = u32::from_be_bytes(
        session
            .exact(4)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ) as usize;
    if length > 4096 {
        return Err(Error::ByteLimit);
    }
    let _reason = session.exact(length)?;
    Ok(())
}
fn row(details: BTreeMap<String, Vec<String>>, complete: bool) -> ResultRow {
    ResultRow{id:"native-vnc-info".into(),title:"VNC security capability inventory".into(),status:if complete{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned RFB version/security-list exchange supporting 3.3, 3.7 and 3.8 negotiation. Only an explicitly advertised VeNCrypt security envelope may be selected to list its 0.2 subtypes; no authentication subtype is selected. Complete bounded lists are required; partial VeNCrypt assessment remains explicit alongside completed base metadata. None/TLS/X509 labels are advertisements, not effective access, encryption/trust or CVE proof. No credentials, authentication response, ClientInit, desktop name, framebuffer, clipboard or input request was sent".into(),recommendation:"Review exposed security advertisements and independently validate authentication, TLS trust and intended network access".into()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let result = (|| {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let (major, minor) = version(&session.exact(12)?)?;
        let selected = if minor >= 8 {
            8
        } else if minor >= 7 {
            7
        } else {
            3
        };
        let mut details = BTreeMap::from([
            (
                "Server version advertisement".into(),
                vec![format!("{major}.{minor}")],
            ),
            (
                "Negotiated RFB version".into(),
                vec![format!("3.{selected}")],
            ),
        ]);
        session.send(format!("RFB 003.{selected:03}\n").as_bytes())?;
        let types = if selected == 3 {
            let kind = u32::from_be_bytes(
                session
                    .exact(4)?
                    .try_into()
                    .map_err(|_| Error::InvalidResponse)?,
            );
            if kind == 0 {
                denial(&mut session)?;
                details.insert(
                    "Assessment".into(),
                    vec!["Server refused the connection; untrusted reason discarded".into()],
                );
                return Ok(row(details, false));
            }
            if ![1, 2].contains(&kind) {
                return Err(Error::InvalidResponse);
            }
            vec![kind]
        } else {
            let count = usize::from(session.exact(1)?[0]);
            if count == 0 {
                denial(&mut session)?;
                details.insert("Assessment".into(),vec!["Server advertised no security types and refused the connection; untrusted reason discarded".into()]);
                return Ok(row(details, false));
            }
            if count > 64 {
                return Err(Error::ByteLimit);
            }
            session
                .exact(count)?
                .into_iter()
                .map(u32::from)
                .collect::<Vec<_>>()
        };
        let mut seen = BTreeSet::new();
        for kind in &types {
            if *kind == 0 || !seen.insert(*kind) {
                return Err(Error::InvalidResponse);
            }
        }
        details.insert(
            "Security type advertisements".into(),
            types
                .iter()
                .map(|kind| format!("{kind}: {}", security_name(*kind)))
                .collect(),
        );
        if types.contains(&19) {
            session.send(&[19])?;
            match vencrypt(&mut session) {
                Ok(subtypes) => {
                    details.insert("VeNCrypt 0.2 subtype advertisements".into(), subtypes);
                }
                Err(error) => {
                    details.insert(
                        "VeNCrypt assessment".into(),
                        vec![format!(
                            "{}; no subtype, encryption or authentication outcome inferred",
                            error.reason()
                        )],
                    );
                }
            }
        }
        Ok(row(details, true))
    })();
    result.unwrap_or_else(|error| {
        crate::native_wire::failed(
            "native-vnc-info",
            "VNC security capability inventory",
            error,
        )
    })
}
#[cfg(test)]
#[path = "native_vnc_tests.rs"]
mod tests;

pub fn inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let deadline = crate::native_wire::deadline(timeout);
    let base = run(endpoint, timeout, &mut *active);
    let candidate = crate::native_vnc_enforcement::candidate(&base);
    let mut rows = vec![base];
    if candidate {
        rows.push(crate::native_vnc_enforcement::run(
            endpoint, deadline, active,
        ));
    }
    rows
}
