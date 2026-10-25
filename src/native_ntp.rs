// SPDX-License-Identifier: AGPL-3.0-only
//! Selected system READVAR metadata; never reads clients/peers or changes time/config.
use crate::{
    advanced::Record,
    native_wire::{Datagram, Endpoint, Error},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};
const VARIABLES: &[u8] = b"version,processor,system,refid,stratum";
fn request(sequence: u16) -> Vec<u8> {
    let mut bytes = vec![0x26, 2];
    bytes.extend(sequence.to_be_bytes());
    bytes.extend([0; 6]);
    bytes.extend((VARIABLES.len() as u16).to_be_bytes());
    bytes.extend(VARIABLES);
    while !bytes.len().is_multiple_of(8) {
        bytes.push(0);
    }
    bytes
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "NTP system metadata".into(),
        name: name.into(),
        value,
    }
}
/// The 32-bit seconds field has no era indicator; retain exact wire values.
pub fn time_records(query: &[u8], reply: &[u8]) -> Option<Vec<Record>> {
    if query.len() < 48
        || reply.len() < 48
        || reply[0] & 7 != 4
        || !(2..=4).contains(&((reply[0] >> 3) & 7))
        || reply[1] > 16
        || reply[24..32] != query[40..48]
    {
        return None;
    }
    let mut records = vec![
        record("stratum", reply[1].to_string()),
        record("protocol_version", ((reply[0] >> 3) & 7).to_string()),
        record("leap_indicator", (reply[0] >> 6).to_string()),
    ];
    for (name, offset) in [("receive_timestamp", 32), ("transmit_timestamp", 40)] {
        let seconds = u32::from_be_bytes(reply[offset..offset + 4].try_into().ok()?);
        let fraction = u32::from_be_bytes(reply[offset + 4..offset + 8].try_into().ok()?);
        records.push(record(name,format!("NTP seconds32={seconds}, fraction32={fraction}; era unspecified and server clock unverified")));
    }
    if reply[1] == 0 {
        let identifier = &reply[12..16];
        records.push(record(
            "kiss_or_unspecified_reference",
            if identifier.iter().all(|byte| byte.is_ascii_graphic()) {
                String::from_utf8(identifier.to_vec()).ok()?
            } else {
                identifier
                    .iter()
                    .map(|byte| format!("{byte:02x}"))
                    .collect()
            },
        ));
    }
    Some(records)
}
fn variables(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    let end = bytes.iter().rposition(|b| *b != 0).map_or(0, |at| at + 1);
    let bytes = &bytes[..end];
    if bytes.len() > 16384 || !bytes.is_ascii() {
        return Err(Error::InvalidResponse);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    let mut records = Vec::new();
    let mut seen = BTreeSet::new();
    let mut start = 0;
    let mut quote = false;
    for (index, byte) in bytes
        .iter()
        .copied()
        .chain(std::iter::once(b','))
        .enumerate()
    {
        if byte == b'"' {
            quote = !quote;
        }
        if byte != b',' || quote {
            continue;
        }
        let field = text[start..index].trim();
        start = index + 1;
        if field.is_empty() {
            if index == bytes.len() {
                continue;
            }
            return Err(Error::InvalidResponse);
        }
        let (name, value) = field
            .split_once('=')
            .map_or((field, None), |(name, value)| {
                (name.trim(), Some(value.trim()))
            });
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            || !seen.insert(name)
            || seen.len() > 64
        {
            return Err(Error::InvalidResponse);
        }
        let value = value.unwrap_or("");
        let value = if value.starts_with('"') {
            value
                .strip_prefix('"')
                .and_then(|v| v.strip_suffix('"'))
                .ok_or(Error::InvalidResponse)?
        } else {
            if value.contains('"') {
                return Err(Error::InvalidResponse);
            }
            value
        };
        if value.contains('"') || value.len() > 512 || value.bytes().any(|b| b.is_ascii_control()) {
            return Err(Error::InvalidResponse);
        }
        if matches!(name, "version" | "processor" | "system" | "refid") {
            records.push(record(name, value.into()));
        }
        if name == "stratum" {
            if value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
                || value.parse::<u8>().map_err(|_| Error::InvalidResponse)? > 16
            {
                return Err(Error::InvalidResponse);
            }
            records.push(record(name, value.into()));
        }
    }
    if quote || start < bytes.len() {
        return Err(Error::InvalidResponse);
    }
    records.push(record("assessment","Complete selected READVAR response; omitted variables are not inferred and advertisements do not verify OS, product, synchronization or CVE applicability".into()));
    Ok(records)
}
#[derive(Default)]
struct Assembly {
    parts: BTreeMap<usize, (Vec<u8>, bool)>,
    status: Option<u16>,
    end: Option<usize>,
}
enum Collected {
    Metadata(Vec<Record>),
    Error(u16),
}
impl Assembly {
    fn accept(&mut self, sequence: u16, bytes: &[u8]) -> Result<Option<Collected>, Error> {
        if bytes.len() < 12 || u16::from_be_bytes([bytes[2], bytes[3]]) != sequence {
            return Ok(None);
        }
        if bytes[0] & 7 != 6
            || !(2..=4).contains(&((bytes[0] >> 3) & 7))
            || bytes[1] & 0x9f != 0x82
            || bytes[6..8] != [0, 0]
        {
            return Err(Error::InvalidResponse);
        }
        let status = u16::from_be_bytes([bytes[4], bytes[5]]);
        let offset = usize::from(u16::from_be_bytes([bytes[8], bytes[9]]));
        let count = usize::from(u16::from_be_bytes([bytes[10], bytes[11]]));
        let raw_length = 12 + count;
        if count > 512
            || offset + count > 16384
            || bytes.len() < 12 + count
            || ![
                raw_length,
                raw_length.next_multiple_of(4),
                raw_length.next_multiple_of(8),
            ]
            .contains(&bytes.len())
            || bytes[12 + count..].iter().any(|b| *b != 0)
        {
            return Err(Error::InvalidResponse);
        }
        let more = bytes[1] & 0x20 != 0;
        if bytes[1] & 0x40 != 0 {
            if more || offset != 0 || !self.parts.is_empty() {
                return Err(Error::InvalidResponse);
            }
            return Ok(Some(Collected::Error(status)));
        }
        if self.status.is_some_and(|previous| previous != status) || more && count == 0 {
            return Err(Error::InvalidResponse);
        }
        self.status = Some(status);
        let payload = &bytes[12..12 + count];
        if let Some((previous, previous_more)) = self.parts.get(&offset) {
            if previous != payload || *previous_more != more {
                return Err(Error::InvalidResponse);
            }
            return Ok(None);
        }
        if self.parts.len() >= 48
            || self
                .parts
                .iter()
                .any(|(start, (part, _))| offset < start + part.len() && *start < offset + count)
        {
            return Err(Error::InvalidResponse);
        }
        if !more {
            if self.end.is_some_and(|end| end != offset + count) {
                return Err(Error::InvalidResponse);
            }
            self.end = Some(offset + count);
        }
        if let Some(end) = self.end
            && (offset + count > end
                || more && offset + count >= end
                || self.parts.iter().any(|(start, (part, more))| {
                    start + part.len() > end || *more && start + part.len() >= end
                }))
        {
            return Err(Error::InvalidResponse);
        }
        self.parts.insert(offset, (payload.to_vec(), more));
        let mut at = 0;
        let mut complete = Vec::new();
        for (start, (part, _)) in &self.parts {
            if *start != at {
                return Ok(None);
            }
            complete.extend(part);
            at += part.len();
        }
        if self.end == Some(at) {
            Ok(Some(Collected::Metadata(variables(&complete)?)))
        } else {
            Ok(None)
        }
    }
}
pub fn inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Record> {
    let result = (|| {
        if endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let mut random = [0; 2];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Connection)?;
        let sequence = u16::from_be_bytes(random);
        session.send(&request(sequence))?;
        let mut assembly = Assembly::default();
        for _ in 0..64 {
            if let Some(collected) = assembly.accept(sequence, &session.receive()?)? {
                return Ok(match collected {
                    Collected::Metadata(records) => records,
                    Collected::Error(status) => vec![record(
                        "assessment",
                        format!(
                            "READVAR error status 0x{status:04x}; numeric error code {}; no variables inferred",
                            status >> 8
                        ),
                    )],
                });
            }
        }
        Err(Error::ByteLimit)
    })();
    result.unwrap_or_else(|error| {
        vec![record(
            "assessment",
            format!(
                "{}; selected system variables remain unassessed",
                error.reason()
            ),
        )]
    })
}
#[cfg(test)]
#[path = "native_ntp_tests.rs"]
mod tests;
