// SPDX-License-Identifier: AGPL-3.0-only
//! Directed Query only. Never creates a session or obtains authorization/cookie material.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::time::{Duration, Instant};
const QUERY: &[u8] = &[0, 1, 0, 2, 0, 1, 0];
const AUTHENTICATION: &[u8] = b"XDM-AUTHENTICATION-1";
fn query(offered: Option<&[u8]>) -> Vec<u8> {
    let Some(name) = offered else {
        return QUERY.to_vec();
    };
    let mut bytes = vec![0, 1, 0, 2];
    bytes.extend(((name.len() + 3) as u16).to_be_bytes());
    bytes.push(1);
    bytes.extend((name.len() as u16).to_be_bytes());
    bytes.extend(name);
    bytes
}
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
#[cfg(test)]
fn parse(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    parse_for(bytes, None)
}
fn parse_for(bytes: &[u8], offered: Option<&[u8]>) -> Result<Vec<Record>, Error> {
    if !(6..=2048).contains(&bytes.len())
        || bytes[..2] != [0, 1]
        || u16::from_be_bytes([bytes[4], bytes[5]]) as usize != bytes.len() - 6
    {
        return Err(Error::InvalidResponse);
    }
    let opcode = u16::from_be_bytes([bytes[2], bytes[3]]);
    let mut at = 6;
    let mut authentication = None;
    let willing = match opcode {
        5 => {
            let selected = array(bytes, &mut at)?;
            if !selected.is_empty() && Some(selected) != offered {
                return Err(Error::InvalidResponse);
            }
            authentication = Some(if selected.is_empty() {
                "None"
            } else {
                "XDM-AUTHENTICATION-1"
            });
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
    let mut records=vec![record("query_reply",if willing{"Willing advertisement; no commitment to provide a session or login"}else{"Unwilling advertisement; no inference about other displays, authentication or access policy"}.into()),record("status_bytes_discarded",status.len().to_string()),record("assessment_scope","Directed Query authentication-name discovery only; authorization material, session authentication and allocation are not requested".into())];
    if let Some(name) = authentication {
        records.push(record("selected_authentication_name", name.into()));
    }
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
        let deadline = crate::native_wire::deadline(timeout);
        let mut records = Vec::new();
        let mut bindings = Vec::new();
        let mut observed = false;
        for (index, offered) in [None, Some(AUTHENTICATION)].into_iter().enumerate() {
            let profile = if offered.is_some() {
                "XDM-AUTHENTICATION-1"
            } else {
                "None"
            };
            // Separate retained local bindings isolate nonce-free Query replies.
            let result = (|| {
                let until = Instant::now()
                    + deadline.saturating_duration_since(Instant::now()) / (2 - index) as u32;
                let mut session = Datagram::connect(endpoint, until.min(deadline), active)?;
                bindings.push(session.retain_local_binding()?);
                session.send(&query(offered))?;
                for _ in 0..8 {
                    if let Ok(values) = parse_for(&session.receive()?, offered) {
                        return Ok(values);
                    }
                }
                Err(Error::InvalidResponse)
            })();
            match result {
                Ok(values) => {
                    observed = true;
                    records.push(record("authentication_profile_offer", profile.into()));
                    records.extend(values);
                }
                Err(error) => records.push(record(
                    "authentication_profile_assessment",
                    format!("{profile}: inconclusive: {}", error.reason()),
                )),
            }
        }
        if observed {
            Ok(records)
        } else {
            Err(Error::InvalidResponse)
        }
    })();
    match result {
        Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"XDMCP".into(),records,evidence:"Two bounded pinned unicast version-1 Query profiles enumerate None and XDM-AUTHENTICATION-1 advertisements using distinct retained local bindings and one cancellable deadline. Complete Willing/Unwilling framing and exact offered nonempty authentication-name selection are required. Query has no nonce, so advertisements are not authenticated identity or successful access. Status bytes are discarded. No Request/Accept/Manage, authorization material, cookie acquisition, session allocation, X display connection, broadcast, indirect query or returned-target operation is sent".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"XDMCP (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete supported directed Query response; silence or malformed/unsupported replies do not prove a closed port, an empty service inventory or secure authentication policy".into()},
    }
}
#[cfg(test)]
#[path = "native_xdmcp_tests.rs"]
mod tests;
