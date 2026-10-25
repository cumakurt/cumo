// SPDX-License-Identifier: AGPL-3.0-only
//! Pinned iSNS attribute queries; never register a node or follow a returned portal.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::{IpAddr, Ipv6Addr},
    time::Duration,
};
type Details = BTreeMap<String, Vec<String>>;
const LIMIT: usize = 16384;
fn number(bytes: &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        bytes.try_into().map_err(|_| Error::InvalidResponse)?,
    ))
}
fn attribute(output: &mut Vec<u8>, tag: u32, value: &[u8]) {
    output.extend(tag.to_be_bytes());
    let padded = (value.len() + 3) & !3;
    output.extend((padded as u32).to_be_bytes());
    output.extend(value);
    output.resize(output.len() + padded - value.len(), 0);
}
fn request(transaction: u16, key: u32, source: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    attribute(&mut payload, 32, format!("{source}\0").as_bytes());
    attribute(&mut payload, key, &[]);
    attribute(&mut payload, 0, &[]);
    attribute(&mut payload, key, &[]);
    attribute(&mut payload, key + 1, &[]);
    let mut bytes = Vec::new();
    for word in [1, 2, payload.len() as u16, 0x8c00, transaction, 0] {
        bytes.extend(word.to_be_bytes());
    }
    bytes.extend(payload);
    bytes
}
// TLVs may straddle PDUs. Validate framing before reassembling the bounded message.
fn response(session: &mut Session<'_>, transaction: u16) -> Result<Vec<u8>, Error> {
    let mut payload = Vec::new();
    for sequence in 0..8u16 {
        let header = session.exact(12)?;
        let words = header
            .chunks_exact(2)
            .map(|word| u16::from_be_bytes(word.try_into().unwrap()))
            .collect::<Vec<_>>();
        let [version, function, length, flags, id, seq] = words[..] else {
            unreachable!()
        };
        let length = usize::from(length);
        // Server, optional First/Last only; authentication and unsolicited messages are unsupported.
        if version != 1
            || function != 0x8002
            || id != transaction
            || seq != sequence
            || flags & !0x4c00 != 0
            || flags & 0x4000 == 0
            || (flags & 0x0400 != 0) != (sequence == 0)
            || length == 0
            || !length.is_multiple_of(4)
        {
            return Err(Error::InvalidResponse);
        }
        if length > LIMIT - payload.len() {
            return Err(Error::ByteLimit);
        }
        payload.extend(session.exact(length)?);
        if flags & 0x0800 != 0 {
            return Ok(payload);
        }
    }
    Err(Error::ByteLimit)
}
fn attributes(bytes: &[u8]) -> Result<Vec<(u32, &[u8])>, Error> {
    let mut values = Vec::new();
    let mut rest = bytes;
    while !rest.is_empty() {
        if rest.len() < 8 {
            return Err(Error::InvalidResponse);
        }
        if values.len() >= 256 {
            return Err(Error::ByteLimit);
        }
        let tag = number(&rest[..4])?;
        let length = number(&rest[4..8])? as usize;
        if !length.is_multiple_of(4) || length > rest.len() - 8 {
            return Err(Error::InvalidResponse);
        }
        values.push((tag, &rest[8..8 + length]));
        rest = &rest[8 + length..];
    }
    Ok(values)
}
fn text(bytes: &[u8], limit: usize) -> Result<&str, Error> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::InvalidResponse)?;
    if end == 0
        || end > limit
        || bytes.len() - end > 4
        || bytes[end..].iter().any(|byte| *byte != 0)
    {
        return Err(Error::InvalidResponse);
    }
    let value = std::str::from_utf8(&bytes[..end]).map_err(|_| Error::InvalidResponse)?;
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
// Empty message keys are echoed, never interpreted as empty portal/node records.
fn records(bytes: &[u8], key: u32) -> Result<Vec<String>, Error> {
    let fields = attributes(bytes)?;
    if fields.len() < 2 || fields[0] != (key, &[][..]) || fields[1] != (0, &[][..]) {
        return Err(Error::InvalidResponse);
    }
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    for pair in fields[2..].chunks(2) {
        if pair.len() != 2 || pair[0].0 != key || pair[1].0 != key + 1 {
            return Err(Error::InvalidResponse);
        }
        if records.len() >= 64 {
            return Err(Error::ByteLimit);
        }
        let record = if key == 16 {
            let address = Ipv6Addr::from(
                <[u8; 16]>::try_from(pair[0].1).map_err(|_| Error::InvalidResponse)?,
            );
            let address = address
                .to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(address));
            let port = number(pair[1].1)?;
            // RFC 4171 numbering is MSB-first: UDP is bit 15, value 0x00010000.
            if port & 0xfffe0000 != 0 || (port != 0 && port & 65535 == 0) {
                return Err(Error::InvalidResponse);
            }
            if port == 0 {
                format!("{address}; implicit canonical port/type; no entity protocol inferred")
            } else {
                let transport = if port & 0x10000 != 0 { "udp" } else { "tcp" };
                format!("{address}; port {}/{transport}", port & 65535)
            }
        } else {
            let name = text(pair[0].1, 223)?;
            // Restrict this reader to the already validated ASCII storage-name profile.
            if !crate::native_iscsi::valid_name(name) {
                return Err(Error::InvalidResponse);
            }
            let kind = number(pair[1].1)?;
            if kind == 0 || kind & !7 != 0 {
                return Err(Error::InvalidResponse);
            }
            let roles = [(1, "target"), (2, "initiator"), (4, "control")]
                .into_iter()
                .filter_map(|(bit, label)| (kind & bit != 0).then_some(label))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{name}; advertised roles: {roles}")
        };
        // Identity duplicates (even with a conflicting role) are ambiguous, not separate nodes.
        let identity = (pair[0].1, if key == 16 { pair[1].1 } else { &[] });
        if !seen.insert(identity) {
            return Err(Error::InvalidResponse);
        }
        records.push(record);
    }
    Ok(records)
}
fn row(details: Details, observed: bool) -> ResultRow {
    ResultRow {
        id: "native-isns-info".into(), title: "iSNS portal and storage-node advertisements".into(),
        status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "At most two pinned iSNS Device Attribute Queries use one fresh reserved-domain diagnostic source name, echoed transaction IDs, strict server/sequence/fragment framing and bounded typed attributes. Portal and node lists are independent advertisements, not portal-group relationships, reachability, disk inventory, effective authorization, installed OS or vulnerability proof. Source restrictions and later failures preserve completed query results. Returned addresses are never resolved, connected to or added to scan scope. No source registration, control-node impersonation, state-change subscription, authentication fallback, configuration, normal target login, SCSI or LUN operation is sent. Up to eight PDUs/16 KiB and 64 records per query are accepted; only the first 16 records per list are displayed. Unsupported attribute/profile shapes remain unassessed. Diagnostic names and unrequested private attributes are not retained.".into(),
        recommendation: "Review discovery-domain and source-access policy; confirm storage relationships and target authorization separately".into(),
    }
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut random = [0; 10];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Crypto)?;
    let transaction = u16::from_be_bytes(random[..2].try_into().unwrap());
    let nonce = random[2..]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let source = format!("iqn.2026-10.invalid.cumo:discovery-{nonce}");
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut details = Details::new();
    let mut observed = false;
    for (offset, key, label) in [(0u16, 16, "Portal"), (1, 32, "Node")] {
        let result: Result<bool, Error> = (|| {
            let id = transaction.wrapping_add(offset);
            session.send(&request(id, key, &source))?;
            let payload = response(&mut session, id)?;
            let status = number(payload.get(..4).ok_or(Error::InvalidResponse)?)?;
            if status != 0 {
                // Error payload attributes may be private; validate framing but discard all values.
                attributes(&payload[4..])?;
                details.insert(format!("{label} query status"), vec![format!("Status {status}; not assessed; no registration or alternate source fallback")]);
                return Ok(false);
            }
            let values = records(&payload[4..], key)?;
            details.insert(
                format!("Validated {label} count"),
                vec![values.len().to_string()],
            );
            details.insert(
                format!("Displayed {label} records"),
                values.into_iter().take(16).collect(),
            );
            details.insert(format!("{label} coverage"), vec!["Complete bounded query result for this diagnostic source only; discovery-domain/ACL filtering may hide records; zero does not prove absence".into()]);
            Ok(true)
        })();
        match result {
            Ok(true) => observed = true,
            Ok(false) => break,
            Err(error) => {
                details.insert(
                    format!("{label} assessment"),
                    vec![format!(
                        "Not assessed: {}; prior completed query retained; no further request",
                        error.reason()
                    )],
                );
                break;
            }
        }
    }
    Ok(row(details, observed))
}
#[cfg(test)]
#[path = "native_isns_tests.rs"]
mod tests;
