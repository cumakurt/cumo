// SPDX-License-Identifier: AGPL-3.0-only
//! Directed Query only. Never creates a session or obtains authorization/cookie material.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::time::Duration;
const QUERY: &[u8] = &[0, 1, 0, 2, 0, 1, 0];
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "XDMCP query advertisement".into(),
        name: name.into(),
        value,
    }
}
fn array<'a>(bytes: &'a [u8], at: &mut usize) -> Result<&'a [u8], Error> {
    let header = bytes.get(*at..*at + 2).ok_or(Error::InvalidResponse)?;
    let length = u16::from_be_bytes([header[0], header[1]]) as usize;
    *at += 2;
    if length > 512 {
        return Err(Error::ByteLimit);
    }
    let value = bytes.get(*at..*at + length).ok_or(Error::InvalidResponse)?;
    *at += length;
    Ok(value)
}
fn parse(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    if !(6..=2048).contains(&bytes.len())
        || bytes[..2] != [0, 1]
        || u16::from_be_bytes([bytes[4], bytes[5]]) as usize != bytes.len() - 6
    {
        return Err(Error::InvalidResponse);
    }
    let opcode = u16::from_be_bytes([bytes[2], bytes[3]]);
    let mut at = 6;
    let willing = match opcode {
        5 => {
            if !array(bytes, &mut at)?.is_empty() {
                return Err(Error::InvalidResponse);
            }
            true
        }
        6 => false,
        _ => return Err(Error::InvalidResponse),
    };
    let hostname = array(bytes, &mut at)?;
    let status = array(bytes, &mut at)?;
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    let mut records=vec![record("query_reply",if willing{"Willing advertisement; no commitment to provide a session or login"}else{"Unwilling advertisement; no inference about other displays, authentication or access policy"}.into()),record("status_bytes_discarded",status.len().to_string()),record("assessment_scope","Directed Query profile only; authentication/authorization mechanism enumeration and session assessment remain unassessed".into())];
    if !hostname.is_empty()
        && hostname.len() <= 256
        && hostname.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
    {
        records.push(record(
            "hostname_advertisement",
            std::str::from_utf8(hostname)
                .map_err(|_| Error::InvalidResponse)?
                .into(),
        ));
    } else {
        records.push(record(
            "hostname_assessment",
            format!(
                "{} hostname bytes discarded; only bounded printable ASCII names are displayed",
                hostname.len()
            ),
        ));
    }
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        if endpoint.tls || !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(QUERY)?;
        for _ in 0..8 {
            if let Ok(records) = parse(&session.receive()?) {
                return Ok(records);
            }
        }
        Err(Error::InvalidResponse)
    })();
    match result {
        Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"XDMCP".into(),records,evidence:"One pinned unicast version-1 Query with an empty authentication-name list. Complete expected Willing/Unwilling opcode, packet length and big-endian ARRAY8 boundaries are required; an unoffered nonempty selected authentication name is unsupported. The protocol query has no transaction nonce, so same-peer framing is not authenticated identity. Status bytes and unsupported hostname encodings are discarded. No Request, Accept handling, Manage, session allocation, authorization material, cookie, X display connection, broadcast, indirect query or returned-target operation is attempted. This is partial discovery coverage, not successful session authentication, authorization or vulnerability proof".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"XDMCP (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete supported directed Query response; silence or malformed/unsupported replies do not prove a closed port, an empty service inventory or secure authentication policy".into()},
    }
}
#[cfg(test)]
#[path = "native_xdmcp_tests.rs"]
mod tests;
