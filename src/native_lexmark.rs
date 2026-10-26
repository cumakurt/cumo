// SPDX-License-Identifier: AGPL-3.0-only
//! Lexmark HBN3 configuration advertisement: one empty-name DNS PTR query.
//!
//! The HBN3 configuration query sends a plain DNS PTR question for
//! the empty name and reads the TXT answers (an mDNS-shaped reply on the
//! documented HBN3 port). Only printer model/product and password-set style
//! public advertisements are retained here; every network, host, serial or
//! hardware identifier is discarded.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};

const ID: &str = "native-lexmark-config";
const TITLE: &str = "Lexmark printer configuration advertisement";

/// Reference query: DNS header (12), root name (1) and question type/class (4).
const QUERY_SIZE: usize = 17;
const TYPE_PTR: u16 = 12;
const TYPE_TXT: u16 = 16;
const CLASS_IN: u16 = 1;
/// mDNS uniquely-owned records set the cache-flush bit of the class field.
const CLASS_MASK: u16 = 0x7fff;
const MAX_RESPONSE: usize = 4096;
const MAX_ANSWERS: usize = 64;
const MAX_POINTER_HOPS: usize = 16;
const MAX_TEXT: usize = 512;
const MAX_TEXTS: usize = 64;
const MAX_MODEL: usize = 128;
const MAX_KEY: usize = 32;
const RETAINED: [&str; 4] = ["1284STRID", "PRODUCT", "PASSWORDSET", "NEWPASSWORDTYPE"];

const SCOPE: &str = "One 17-byte empty-name IN-PTR DNS request to the selected connected unicast UDP endpoint, matching the reference lexmark-config query construction. One response datagram of at most 4096 bytes is accepted only with a matching or mDNS-zero transaction ID, a non-truncated DNS response without an error code, a root PTR question or an empty question section, and complete bounded record sections. Only TXT model, product, IEEE 1284 name, password-set and password-type advertisements are retained; addresses, netmasks, gateways, host and mDNS names, MAC addresses, serial, adapter and product identifiers and all raw records are discarded. Values are unverified self-advertisements that do not prove product identity, patch level, administrative access or a vulnerability. No broadcast, multicast discovery, additional query, credential, configuration write or returned-address connection was sent";

const RECOMMENDATION: &str = "Restrict printer status/management reachability and set an administrative password where the advertisement reports none; verify firmware independently";

/// Public advertisements retained from the TXT records.
#[derive(Debug, Default)]
struct Advertisements {
    product: Option<String>,
    ieee1284: Option<String>,
    password_set: Option<bool>,
    new_password_type: Option<bool>,
    hbn3_mark: bool,
    records: usize,
}

fn transaction_id() -> Result<u16, Error> {
    let mut bytes = [0u8; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Connection)?;
    let id = u16::from_be_bytes(bytes);
    // mDNS replies may legitimately carry the zero identifier, so a zero
    // request identifier would remove the correlation check.
    Ok(if id == 0 { 1 } else { id })
}

/// DNS header (identifier, RD flag, one question), root name, PTR, IN. The
/// reference `dns.query` sets RD and encodes the empty name as the root label.
fn query(id: u16) -> [u8; QUERY_SIZE] {
    let mut out = [0u8; QUERY_SIZE];
    out[..2].copy_from_slice(&id.to_be_bytes());
    out[2..4].copy_from_slice(&0x0100u16.to_be_bytes());
    out[5] = 1;
    out[12] = 0;
    out[13..15].copy_from_slice(&TYPE_PTR.to_be_bytes());
    out[15..17].copy_from_slice(&CLASS_IN.to_be_bytes());
    out
}

/// Skips one DNS name and returns the offset just after its encoded form.
/// Compression pointers must point strictly backwards and are hop-limited so a
/// cyclic response cannot consume the diagnostic budget.
fn skip_name(bytes: &[u8], start: usize) -> Result<usize, Error> {
    let mut at = start;
    let mut end = 0usize;
    let mut jumped = false;
    let mut hops = 0usize;
    loop {
        let length = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        match length & 0xc0 {
            0x00 => {
                if length == 0 {
                    let next = at + 1;
                    return Ok(if jumped { end } else { next });
                }
                at += 1 + usize::from(length);
                if at > bytes.len() {
                    return Err(Error::InvalidResponse);
                }
                if !jumped {
                    end = at;
                }
            }
            0xc0 => {
                let second = *bytes.get(at + 1).ok_or(Error::InvalidResponse)?;
                let pointer = (usize::from(length & 0x3f) << 8) | usize::from(second);
                if !jumped {
                    end = at + 2;
                    jumped = true;
                }
                hops += 1;
                if hops > MAX_POINTER_HOPS || pointer >= at || pointer >= bytes.len() {
                    return Err(Error::InvalidResponse);
                }
                at = pointer;
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
}

fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    let value = bytes.get(at..at + 2).ok_or(Error::InvalidResponse)?;
    Ok(u16::from_be_bytes([value[0], value[1]]))
}

/// Splits TXT RDATA into its one-byte-length-prefixed character strings. The
/// reference DNS library emits every such string as a separate answer value.
fn text(values: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut at = 0;
    let mut out = Vec::new();
    while at < values.len() {
        let length = usize::from(values[at]);
        at += 1;
        let end = at.checked_add(length).ok_or(Error::InvalidResponse)?;
        let value = values.get(at..end).ok_or(Error::InvalidResponse)?;
        if value.len() > MAX_TEXT {
            return Err(Error::ByteLimit);
        }
        out.push(value);
        at = end;
    }
    Ok(out)
}

fn parse(bytes: &[u8], id: u16) -> Result<Vec<Vec<u8>>, Error> {
    if bytes.len() > MAX_RESPONSE {
        return Err(Error::ByteLimit);
    }
    if bytes.len() < 12 {
        return Err(Error::InvalidResponse);
    }
    let packet_id = word(bytes, 0)?;
    if packet_id != 0 && packet_id != id {
        return Err(Error::InvalidResponse);
    }
    let flags = word(bytes, 2)?;
    // QR required; opcode must be a standard query and neither truncation nor a
    // DNS error code is an acceptable complete advertisement.
    if flags & 0x8000 == 0 || flags & 0x7800 != 0 || flags & 0x0200 != 0 || flags & 0x000f != 0 {
        return Err(Error::InvalidResponse);
    }
    let questions = usize::from(word(bytes, 4)?);
    let answers = usize::from(word(bytes, 6)?);
    let authority = usize::from(word(bytes, 8)?);
    let additional = usize::from(word(bytes, 10)?);
    if questions > 1 || answers > MAX_ANSWERS {
        return Err(Error::InvalidResponse);
    }
    if authority > MAX_ANSWERS || additional > MAX_ANSWERS {
        return Err(Error::InvalidResponse);
    }
    let mut at = 12;
    for index in 0..questions {
        let start = at;
        at = skip_name(bytes, at)?;
        let dtype = word(bytes, at)?;
        let class = word(bytes, at + 2)?;
        at += 4;
        // The reference query asks for the root name, PTR, IN. A conforming
        // mDNS implementation may omit the question section entirely.
        let root = bytes[start] == 0 && at == start + 5;
        if index == 0 && (!root || dtype != TYPE_PTR || class & CLASS_MASK != CLASS_IN) {
            return Err(Error::InvalidResponse);
        }
    }
    let mut texts = Vec::new();
    // Every declared record is walked so that the framing is validated end to
    // end; only answer-section TXT advertisements are candidates.
    for index in 0..answers + authority + additional {
        at = skip_name(bytes, at)?;
        let dtype = word(bytes, at)?;
        let class = word(bytes, at + 2)?;
        let length = usize::from(word(bytes, at + 8)?);
        at += 10;
        let end = at.checked_add(length).ok_or(Error::InvalidResponse)?;
        let values = bytes.get(at..end).ok_or(Error::InvalidResponse)?;
        at = end;
        if index < answers && dtype == TYPE_TXT && class & CLASS_MASK == CLASS_IN {
            for value in text(values)? {
                if texts.len() == MAX_TEXTS {
                    return Err(Error::ByteLimit);
                }
                texts.push(value.to_vec());
            }
        }
    }
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(texts)
}

fn printable(value: &[u8], limit: usize) -> Option<String> {
    if value.is_empty() || value.len() > limit {
        return None;
    }
    if value.iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
        return None;
    }
    std::str::from_utf8(value).ok().map(str::to_owned)
}

/// Removes one surrounding double-quoted string as emitted by the printer.
fn unquote(value: &str) -> &str {
    value
        .strip_prefix('"')
        .and_then(|inner| inner.strip_suffix('"'))
        .unwrap_or(value)
}

fn boolean(value: &str) -> Option<bool> {
    match value {
        "TRUE" => Some(true),
        "FALSE" => Some(false),
        _ => None,
    }
}

fn key(value: &str) -> Option<&str> {
    if value.is_empty()
        || value.len() > MAX_KEY
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return None;
    }
    Some(value)
}

/// Interprets one TXT advertisement as `KEY: value` or the `product=` form.
fn project(texts: &[Vec<u8>]) -> Result<Advertisements, Error> {
    let mut advertisements = Advertisements::default();
    let mut seen = BTreeSet::new();
    let mut records = 0usize;
    for raw in texts {
        if raw.is_empty() {
            continue;
        }
        let Some(value) = printable(raw, MAX_TEXT) else {
            return Err(Error::InvalidResponse);
        };
        let (name, content) = if let Some(product) = value.strip_prefix("product=") {
            ("PRODUCT", product.trim())
        } else {
            let Some((name, content)) = value.split_once(": ") else {
                continue;
            };
            (name.trim(), content.trim())
        };
        let Some(name) = key(name) else {
            continue;
        };
        records += 1;
        // A repeated retained advertisement would make the reported value
        // ambiguous; discarded records are tolerated as duplicates.
        if RETAINED.contains(&name) && !seen.insert(name.to_owned()) {
            return Err(Error::InvalidResponse);
        }
        match name {
            "1284STRID" => {
                let (_, model) = content.split_once(' ').ok_or(Error::InvalidResponse)?;
                advertisements.ieee1284 = Some(
                    printable(unquote(model.trim()).as_bytes(), MAX_MODEL)
                        .ok_or(Error::InvalidResponse)?,
                );
            }
            "PRODUCT" => {
                let inner = content
                    .strip_prefix('(')
                    .and_then(|value| value.strip_suffix(')'))
                    .unwrap_or(content);
                advertisements.product = Some(
                    printable(inner.trim().as_bytes(), MAX_MODEL).ok_or(Error::InvalidResponse)?,
                );
            }
            "PASSWORDSET" => {
                advertisements.password_set = Some(boolean(content).ok_or(Error::InvalidResponse)?)
            }
            "NEWPASSWORDTYPE" => {
                advertisements.new_password_type =
                    Some(boolean(content).ok_or(Error::InvalidResponse)?)
            }
            "PRINTERVIDPID" => advertisements.hbn3_mark = true,
            // Every other advertisement is deliberately discarded.
            _ => {}
        }
    }
    if advertisements.product.is_none()
        && advertisements.ieee1284.is_none()
        && advertisements.password_set.is_none()
        && advertisements.new_password_type.is_none()
    {
        return Err(Error::InvalidResponse);
    }
    advertisements.records = records;
    Ok(advertisements)
}

fn observed(advertisements: &Advertisements, records: usize) -> ResultRow {
    let mut details = BTreeMap::new();
    if let Some(product) = &advertisements.product {
        details.insert(
            "Advertised product".into(),
            vec![format!("{product} (unverified advertisement)")],
        );
    }
    if let Some(model) = &advertisements.ieee1284 {
        details.insert(
            "Advertised IEEE 1284 model".into(),
            vec![format!("{model} (unverified advertisement)")],
        );
    }
    if let Some(set) = advertisements.password_set {
        details.insert(
            "Administrative password set".into(),
            vec![if set { "yes" } else { "no" }.into()],
        );
    }
    if let Some(new_type) = advertisements.new_password_type {
        details.insert(
            "New password type advertised".into(),
            vec![if new_type { "yes" } else { "no" }.into()],
        );
    }
    if advertisements.hbn3_mark {
        details.insert(
            "Protocol family".into(),
            vec!["Lexmark HBN3 mark present; raw product identifier discarded".into()],
        );
    }
    details.insert(
        "Retention scope".into(),
        vec![format!(
            "{records} TXT advertisements; only model, product, IEEE 1284 and password flags retained"
        )],
    );
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn unassessed(reason: &str) -> Vec<ResultRow> {
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!("{SCOPE}. Assessment: {reason}"),
        recommendation: RECOMMENDATION.into(),
    }]
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return unassessed(
            "Non-unicast or TLS endpoint rejected before transport; no datagram was sent",
        );
    }
    let id = match transaction_id() {
        Ok(id) => id,
        Err(error) => return unassessed(error.reason()),
    };
    let outcome = (|| {
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&query(id))?;
        let bytes = session.receive()?;
        let texts = parse(&bytes, id)?;
        project(&texts)
    })();
    match outcome {
        Ok(advertisements) => {
            let records = advertisements.records;
            vec![observed(&advertisements, records)]
        }
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => unassessed(error.reason()),
    }
}

#[cfg(test)]
#[path = "native_lexmark_tests.rs"]
mod tests;
