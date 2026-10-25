// SPDX-License-Identifier: AGPL-3.0-only
//! RFC 1413 on the selected ident endpoint and the connection owned by this probe.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
#[derive(Debug, PartialEq)]
enum Reply {
    Owner {
        system: String,
        charset: String,
        bytes: usize,
        identifier: Option<String>,
    },
    Error(String),
}
fn token(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 64
        && bytes.iter().all(|b| b.is_ascii_graphic() && *b != b':')
}
fn pair(bytes: &[u8]) -> Result<(u16, u16), Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    let (a, b) = text.split_once(',').ok_or(Error::InvalidResponse)?;
    let port = |s: &str| {
        let s = s.trim_matches([' ', '\t']);
        if s.is_empty() || s.len() > 5 || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        s.parse::<u16>().map_err(|_| Error::InvalidResponse)
    };
    Ok((port(a)?, port(b)?))
}
fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|b| !matches!(b, b' ' | b'\t'))
        .map_or(start, |i| i + 1);
    &bytes[start..end]
}
fn parse(bytes: &[u8], expected: (u16, u16)) -> Result<Reply, Error> {
    if bytes.len() > 650
        || !bytes.ends_with(b"\r\n")
        || bytes[..bytes.len() - 2]
            .iter()
            .any(|b| matches!(b, 0 | b'\r' | b'\n'))
    {
        return Err(Error::InvalidResponse);
    }
    let mut fields = bytes[..bytes.len() - 2].splitn(3, |b| *b == b':');
    if pair(fields.next().ok_or(Error::InvalidResponse)?)? != expected {
        return Err(Error::InvalidResponse);
    }
    let kind = trim(fields.next().ok_or(Error::InvalidResponse)?);
    let rest = fields.next().ok_or(Error::InvalidResponse)?;
    if kind.eq_ignore_ascii_case(b"ERROR") {
        let code = trim(rest);
        if !token(code)
            || !(matches!(
                code,
                b"INVALID-PORT" | b"NO-USER" | b"HIDDEN-USER" | b"UNKNOWN-ERROR"
            ) || (code.starts_with(b"X") && code.len() > 1))
        {
            return Err(Error::InvalidResponse);
        }
        return Ok(Reply::Error(
            std::str::from_utf8(code)
                .map_err(|_| Error::InvalidResponse)?
                .into(),
        ));
    }
    if !kind.eq_ignore_ascii_case(b"USERID") {
        return Err(Error::InvalidResponse);
    }
    let at = rest
        .iter()
        .position(|b| *b == b':')
        .ok_or(Error::InvalidResponse)?;
    let header = trim(&rest[..at]);
    let id = &rest[at + 1..];
    if id.is_empty() || id.len() > 512 {
        return Err(Error::InvalidResponse);
    }
    let mut encoding = header.split(|b| *b == b',');
    let system = trim(encoding.next().ok_or(Error::InvalidResponse)?);
    let charset = encoding.next().map(trim).unwrap_or(b"US-ASCII");
    if !token(system) || !token(charset) || encoding.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    // Whitespace after the last colon is part of the identifier, never trimmed.
    let identifier = (system.eq_ignore_ascii_case(b"UNIX")
        && charset.eq_ignore_ascii_case(b"US-ASCII")
        && id.len() <= 64
        && id
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(b)))
    .then(|| String::from_utf8(id.to_vec()).ok())
    .flatten();
    Ok(Reply::Owner {
        system: String::from_utf8(system.to_vec()).map_err(|_| Error::InvalidResponse)?,
        charset: String::from_utf8(charset.to_vec()).map_err(|_| Error::InvalidResponse)?,
        bytes: id.len(),
        identifier,
    })
}
fn receive(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    for _ in 0..650 {
        bytes.push(session.exact(1)?[0]);
        if bytes.ends_with(b"\r\n") {
            return Ok(bytes);
        }
    }
    Err(Error::ByteLimit)
}
fn assess(
    endpoint: Endpoint<'_>,
    deadline: std::time::Instant,
    active: &mut dyn FnMut() -> bool,
    invalid: bool,
) -> Result<Reply, Error> {
    let mut session = Session::connect(endpoint, deadline, active)?;
    let ports = if invalid {
        (0, 0)
    } else {
        (endpoint.address.port(), session.local_address()?.port())
    };
    session.send(format!("{}, {}\r\n", ports.0, ports.1).as_bytes())?;
    parse(&receive(&mut session)?, ports)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let deadline = crate::native_wire::deadline(timeout);
    let mut rows = Vec::new();
    let mut confirmed = false;
    let owner = match assess(endpoint, deadline, active, false) {
        Ok(reply) => {
            confirmed = true;
            let mut row=ResultRow{id:"native-ident-control-owner".into(),title:"Ident owned-control-connection owner advertisement".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"One query for the ident control TCP connection owned by this probe, using the exact selected server port and actual local port. The complete CRLF reply must echo both ports. No other service connection, guessed client port, username lookup, finger/mail request, credential or returned endpoint is used. Owner/system values are unauthenticated advertisements, not identity, real OS, general port ownership or vulnerability proof".into(),..Default::default()};
            match reply {
                Reply::Owner {
                    system,
                    charset,
                    bytes,
                    identifier,
                } => {
                    row.status = "observed".into();
                    row.details = BTreeMap::from([
                        ("System label advertisement".into(), vec![system]),
                        ("Character set advertisement".into(), vec![charset]),
                        ("Identifier byte count".into(), vec![bytes.to_string()]),
                    ]);
                    if let Some(id) = identifier {
                        row.details
                            .insert("ASCII UNIX identifier advertisement".into(), vec![id]);
                    }
                }
                Reply::Error(code) => {
                    row.details
                        .insert("Ident error advertisement".into(), vec![code]);
                }
            }
            row
        }
        Err(error) => crate::native_wire::failed(
            "native-ident-control-owner",
            "Ident owned-control-connection owner advertisement",
            error,
        ),
    };
    rows.push(owner);
    let mut syntax=ResultRow{id:"native-ident-invalid-pair-context".into(),title:"Ident invalid-port-pair response context".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"One separate selected-endpoint query for the syntactically invalid 0,0 port pair, only after a complete correlated control query. Identifier values from this response are discarded. INVALID-PORT or UNKNOWN-ERROR are supported error responses; a USERID advertisement indicates a synthetic/nonconformant response policy, not proven spoofing, malware, identity compromise or authentication bypass. No service scan expansion or authentication occurs".into(),..Default::default()};
    if confirmed {
        match assess(endpoint, deadline, active, true) {
            Ok(Reply::Owner { .. }) => {
                syntax.status = "risk_indicator".into();
                syntax.severity = "low".into();
                syntax.details.insert(
                    "Invalid pair response".into(),
                    vec!["USERID returned for 0,0; identifier discarded".into()],
                );
            }
            Ok(Reply::Error(code)) => {
                syntax.status = "observed".into();
                syntax
                    .details
                    .insert("Invalid pair error advertisement".into(), vec![code]);
            }
            Err(error) => {
                syntax
                    .details
                    .insert("Response assessment".into(), vec![error.reason().into()]);
            }
        }
    }
    rows.push(syntax);
    rows
}
#[cfg(test)]
#[path = "native_ident_tests.rs"]
mod tests;
