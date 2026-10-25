// SPDX-License-Identifier: AGPL-3.0-only
//! Directed BACnet/IP device metadata, using ReadProperty only.
#[cfg(test)]
#[path = "native_bacnet_tests.rs"]
mod tests;
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{io::Read, time::Duration};
const DEVICE: u32 = 8 << 22;
const WILDCARD: u32 = DEVICE | 0x3f_ffff;
const PROPERTIES: [(u8, &str); 9] = [
    (75, "object_identifier"),
    (120, "vendor_id"),
    (121, "vendor_name"),
    (44, "firmware_revision"),
    (12, "application_version"),
    (70, "model_name"),
    (77, "object_name"),
    (28, "description"),
    (58, "location"),
];
fn packet(invoke: u8, object: u32, property: u8) -> Vec<u8> {
    let mut bytes = vec![0x81, 0x0a, 0, 17, 1, 4, 0, 5, invoke, 12, 0x0c];
    bytes.extend(object.to_be_bytes());
    bytes.extend([0x19, property]);
    bytes
}
pub fn query(port: u16, nonce: [u8; 8]) -> Option<Vec<u8>> {
    (port == 47808).then(|| packet(nonce[7], WILDCARD, 75))
}
fn apdu(bytes: &[u8]) -> Option<&[u8]> {
    if !(9..=1500).contains(&bytes.len())
        || bytes[..2] != [0x81, 0x0a]
        || usize::from(u16::from_be_bytes(bytes[2..4].try_into().ok()?)) != bytes.len()
        || bytes[4] != 1
        || bytes[5] & 0xd4 != 0
    {
        return None;
    }
    let control = bytes[5];
    let mut at = 6;
    for (mask, source) in [(0x20, false), (8, true)] {
        if control & mask != 0 {
            let network = u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?);
            let length = usize::from(*bytes.get(at + 2)?);
            if network == 0
                || length > 7
                || (source && length == 0)
                || (network == 65535 && length != 0)
            {
                return None;
            }
            at += 3;
            bytes.get(at..at + length)?;
            at += length;
        }
    }
    if control & 0x20 != 0 {
        bytes.get(at)?;
        at += 1;
    }
    bytes.get(at..)
}
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn byte(&mut self) -> Option<u8> {
        let byte = *self.bytes.get(self.at)?;
        self.at += 1;
        Some(byte)
    }
    fn expected(&mut self, byte: u8) -> Option<()> {
        (self.byte()? == byte).then_some(())
    }
    fn value(&mut self, number: u8, context: bool) -> Option<&'a [u8]> {
        let header = self.byte()?;
        if header >> 4 != number || (header & 8 != 0) != context {
            return None;
        }
        let length = match header & 7 {
            n @ 0..=4 => usize::from(n),
            5 => match self.byte()? {
                254 => {
                    let a = self.byte()?;
                    usize::from(u16::from_be_bytes([a, self.byte()?]))
                }
                255 => {
                    let a = self.byte()?;
                    let b = self.byte()?;
                    let c = self.byte()?;
                    usize::try_from(u32::from_be_bytes([a, b, c, self.byte()?])).ok()?
                }
                length => usize::from(length),
            },
            _ => return None,
        };
        if length > 512 {
            return None;
        }
        let end = self.at.checked_add(length)?;
        let value = self.bytes.get(self.at..end)?;
        self.at = end;
        Some(value)
    }
    fn complete(&self) -> bool {
        self.at == self.bytes.len()
    }
}
fn uint(bytes: &[u8]) -> Option<u32> {
    if !(1..=4).contains(&bytes.len()) {
        return None;
    }
    Some(bytes.iter().fold(0, |n, b| (n << 8) | u32::from(*b)))
}
fn text(bytes: &[u8]) -> Option<String> {
    let (&encoding, value) = bytes.split_first()?;
    let text = match encoding {
        0 => std::str::from_utf8(value).ok()?.to_owned(),
        3 if value.len().is_multiple_of(4) => value
            .chunks_exact(4)
            .map(|b| char::from_u32(u32::from_be_bytes(b.try_into().ok()?)))
            .collect::<Option<String>>()?,
        4 if value.len().is_multiple_of(2) => value
            .chunks_exact(2)
            .map(|b| char::from_u32(u32::from(u16::from_be_bytes(b.try_into().ok()?))))
            .collect::<Option<String>>()?,
        5 => value.iter().map(|b| char::from(*b)).collect(),
        3 | 4 => return None,
        _ => {
            return Some(format!(
                "Not decoded: unsupported character encoding {encoding}"
            ));
        }
    };
    if text.len() > 512
        || text
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return None;
    }
    Some(text)
}
enum Reply {
    Value { object: u32, value: String },
    Failure(String),
}
fn parse(request: &[u8], reply: &[u8]) -> Option<Reply> {
    if request.len() != 17
        || request[..8] != [0x81, 0x0a, 0, 17, 1, 4, 0, 5]
        || request[9..11] != [12, 0x0c]
        || request[15] != 0x19
    {
        return None;
    }
    let bytes = apdu(reply)?;
    if bytes.get(1)? != &request[8] {
        return None;
    }
    match bytes[0] {
        0x50 if bytes.get(2)? == &12 => {
            let mut cursor = Cursor { bytes, at: 3 };
            let class = uint(cursor.value(9, false)?)?;
            let code = uint(cursor.value(9, false)?)?;
            return cursor.complete().then(|| {
                Reply::Failure(format!("ReadProperty error: class {class}, code {code}"))
            });
        }
        0x60 | 0x71 if bytes.len() == 3 => {
            return Some(Reply::Failure(format!(
                "ReadProperty {}: reason {}",
                if bytes[0] == 0x60 {
                    "rejected"
                } else {
                    "aborted"
                },
                bytes[2]
            )));
        }
        0x30 if bytes.get(2)? == &12 => {}
        _ => return None,
    }
    let mut cursor = Cursor { bytes, at: 3 };
    let object_bytes = cursor.value(0, true)?;
    if object_bytes.len() != 4 {
        return None;
    }
    let object = u32::from_be_bytes(object_bytes.try_into().ok()?);
    let requested = u32::from_be_bytes(request[11..15].try_into().ok()?);
    if object >> 22 != 8
        || object == WILDCARD
        || (requested != WILDCARD && object != requested)
        || uint(cursor.value(1, true)?)? != u32::from(request[16])
    {
        return None;
    }
    cursor.expected(0x3e)?;
    let value = match request[16] {
        75 => {
            let bytes = cursor.value(12, false)?;
            if bytes.len() != 4 || u32::from_be_bytes(bytes.try_into().ok()?) != object {
                return None;
            }
            (object & 0x3f_ffff).to_string()
        }
        120 => {
            let value = uint(cursor.value(2, false)?)?;
            if value > 65535 {
                return None;
            }
            value.to_string()
        }
        _ => text(cursor.value(7, false)?)?,
    };
    cursor.expected(0x3f)?;
    cursor.complete().then_some(Reply::Value { object, value })
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "BACnet device".into(),
        name: name.into(),
        value,
    }
}
pub fn classify(port: u16, request: &[u8], reply: &[u8]) -> Option<UdpObservation> {
    if port != 47808 {
        return None;
    }
    let records = match parse(request, reply)? {
        Reply::Value { value, .. } => vec![record("object_identifier", value)],
        Reply::Failure(reason) => vec![record("object_identifier_assessment", reason)],
    };
    Some(UdpObservation { port, status:"responded".into(), protocol:"BACnet/IP".into(), records, evidence:"Correlated unicast ReadProperty reply from the selected UDP peer. Device metadata is advertised; no broadcast, routed endpoint, control write or reconfiguration was followed".into() })
}
pub fn inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Record> {
    let mut records = Vec::new();
    let outcome = (|| -> Result<(), Error> {
        if endpoint.tls || !endpoint.address.is_ipv4() {
            return Err(Error::InvalidResponse);
        }
        let mut nonce = [0];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut nonce))
            .map_err(|_| Error::Connection)?;
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let mut object = WILDCARD;
        for (index, (property, name)) in PROPERTIES.iter().enumerate() {
            let request = packet(nonce[0].wrapping_add(index as u8), object, *property);
            session.send(&request)?;
            let mut response = None;
            for _ in 0..8 {
                let bytes = session.receive()?;
                if let Some(reply) = parse(&request, &bytes) {
                    response = Some(reply);
                    break;
                }
            }
            match response.ok_or(Error::InvalidResponse)? {
                Reply::Value {
                    object: actual,
                    value,
                } => {
                    object = actual;
                    records.push(record(name, value));
                }
                Reply::Failure(reason) => {
                    records.push(record(&format!("{name}_assessment"), reason));
                    if index == 0 {
                        break;
                    }
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = outcome {
        records.push(record(
            "inventory_assessment",
            format!(
                "Remaining properties not assessed: {}; missing properties were not inferred",
                error.reason()
            ),
        ));
    }
    records
}
