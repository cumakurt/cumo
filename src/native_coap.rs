// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded CoAP core resource discovery. No resource is followed, observed or modified.
#[cfg(test)]
#[path = "native_coap_tests.rs"]
mod tests;
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{io::Read, time::Duration};
pub const DEFAULT_RESOURCE: &str = "/.well-known/core";
type ResourceOptions = Vec<(u16, Vec<u8>)>;
fn uri_options(uri: &str) -> Result<ResourceOptions, Error> {
    if uri.len() > 512
        || !uri.starts_with('/')
        || uri.contains('#')
        || uri.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(Error::InvalidResponse);
    }
    fn decode(value: &str) -> Result<Vec<u8>, Error> {
        let mut decoded = Vec::new();
        let bytes = value.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            if bytes[at] == b'%' {
                let pair =
                    std::str::from_utf8(bytes.get(at + 1..at + 3).ok_or(Error::InvalidResponse)?)
                        .map_err(|_| Error::InvalidResponse)?;
                decoded.push(u8::from_str_radix(pair, 16).map_err(|_| Error::InvalidResponse)?);
                at += 3;
            } else {
                decoded.push(bytes[at]);
                at += 1;
            }
        }
        if decoded.len() > 255
            || std::str::from_utf8(&decoded)
                .map_err(|_| Error::InvalidResponse)?
                .chars()
                .any(char::is_control)
        {
            return Err(Error::InvalidResponse);
        }
        Ok(decoded)
    }
    let (path, query) = uri
        .split_once('?')
        .map_or((uri, None), |(path, query)| (path, Some(query)));
    let mut options = Vec::new();
    if path != "/" {
        for segment in path[1..].split('/') {
            options.push((11, decode(segment)?));
        }
    }
    if let Some(query) = query {
        for segment in query.split('&') {
            options.push((15, decode(segment)?));
        }
    }
    if options.len() > 48 {
        return Err(Error::ByteLimit);
    }
    Ok(options)
}
pub fn validate_resource(uri: &str) -> Result<(), String> {
    uri_options(uri).map(|_|()).map_err(|_|"CoAP resource must be a valid relative path of at most 512 bytes with bounded UTF-8 path/query segments".into())
}
fn option(number: u16, previous: &mut u16, value: &[u8], out: &mut Vec<u8>) -> Result<(), Error> {
    fn part(value: usize) -> Result<(u8, Vec<u8>), Error> {
        match value {
            0..=12 => Ok((value as u8, vec![])),
            13..=268 => Ok((13, vec![(value - 13) as u8])),
            269..=65804 => Ok((14, ((value - 269) as u16).to_be_bytes().to_vec())),
            _ => Err(Error::ByteLimit),
        }
    }
    let (delta, delta_bytes) = part(usize::from(
        number
            .checked_sub(*previous)
            .ok_or(Error::InvalidResponse)?,
    ))?;
    let (length, length_bytes) = part(value.len())?;
    out.push((delta << 4) | length);
    out.extend(delta_bytes);
    out.extend(length_bytes);
    out.extend(value);
    *previous = number;
    Ok(())
}
#[derive(Clone, Copy)]
struct Block {
    number: u32,
    more: bool,
    size_code: u8,
}
impl Block {
    fn size(self) -> usize {
        1_usize << (self.size_code + 4)
    }
    fn offset(self) -> usize {
        self.number as usize * self.size()
    }
}
struct Message {
    kind: u8,
    code: u8,
    id: u16,
    format: Option<u16>,
    etag: Option<Vec<u8>>,
    block: Option<Block>,
    size: Option<usize>,
    payload: Vec<u8>,
}
fn uint(bytes: &[u8], limit: usize) -> Option<u32> {
    if bytes.len() > limit {
        return None;
    }
    Some(
        bytes
            .iter()
            .fold(0_u32, |value, byte| (value << 8) | u32::from(*byte)),
    )
}
fn extended(nibble: u8, bytes: &[u8], at: &mut usize) -> Option<usize> {
    match nibble {
        0..=12 => Some(usize::from(nibble)),
        13 => {
            let value = usize::from(*bytes.get(*at)?);
            *at += 1;
            Some(13 + value)
        }
        14 => {
            let value = u16::from_be_bytes(bytes.get(*at..*at + 2)?.try_into().ok()?);
            *at += 2;
            Some(269 + usize::from(value))
        }
        _ => None,
    }
}
fn packet(token: [u8; 8], id: u16, block: Block) -> Vec<u8> {
    packet_for(token, id, block, DEFAULT_RESOURCE).expect("valid static CoAP core resource")
}
fn packet_for(token: [u8; 8], id: u16, block: Block, uri: &str) -> Result<Vec<u8>, Error> {
    let options = uri_options(uri)?;
    let mut bytes = vec![0x48, 1];
    bytes.extend(id.to_be_bytes());
    bytes.extend(token);
    let mut previous = 0;
    for (number, value) in options {
        option(number, &mut previous, &value, &mut bytes)?;
    }
    option(17, &mut previous, &[40], &mut bytes)?;
    let value = (block.number << 4) | u32::from(block.size_code);
    let encoded = value.to_be_bytes();
    let start = encoded.iter().position(|b| *b != 0).unwrap_or(4);
    option(23, &mut previous, &encoded[start..], &mut bytes)?;
    Ok(bytes)
}
pub fn query(port: u16, nonce: [u8; 8]) -> Option<Vec<u8>> {
    (port == 5683).then(|| {
        packet(
            nonce,
            u16::from_be_bytes([nonce[0], nonce[1]]),
            Block {
                number: 0,
                more: false,
                size_code: 6,
            },
        )
    })
}
fn parse(request: &[u8], reply: &[u8]) -> Option<Message> {
    if request.len() < 12 || !(4..=8192).contains(&reply.len()) || reply[0] >> 6 != 1 {
        return None;
    }
    let kind = (reply[0] >> 4) & 3;
    let token_len = usize::from(reply[0] & 15);
    let id = u16::from_be_bytes(reply[2..4].try_into().ok()?);
    let code = reply[1];
    if code == 0 {
        if ![2, 3].contains(&kind)
            || reply.len() != 4
            || token_len != 0
            || reply[2..4] != request[2..4]
        {
            return None;
        }
        return Some(Message {
            kind,
            code,
            id,
            format: None,
            etag: None,
            block: None,
            size: None,
            payload: vec![],
        });
    }
    if kind == 3
        || ![2, 4, 5].contains(&(code >> 5))
        || token_len != 8
        || reply.get(4..12)? != request.get(4..12)?
        || (kind == 2 && reply[2..4] != request[2..4])
    {
        return None;
    }
    let mut at = 12;
    let mut option = 0_usize;
    let mut count = 0;
    let mut format = None;
    let mut etag = None;
    let mut block = None;
    let mut size = None;
    let mut payload = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while at < reply.len() {
        let header = reply[at];
        at += 1;
        if header == 255 {
            if at == reply.len() {
                return None;
            }
            payload = reply[at..].to_vec();
            break;
        }
        count += 1;
        if count > 64 {
            return None;
        }
        option = option.checked_add(extended(header >> 4, reply, &mut at)?)?;
        if option > 65535 {
            return None;
        }
        let length = extended(header & 15, reply, &mut at)?;
        let value = reply.get(at..at + length)?;
        at += length;
        if [4, 12, 14, 23, 28].contains(&option) && !seen.insert(option) {
            return None;
        }
        match option {
            4 => {
                if !(1..=8).contains(&value.len()) {
                    return None;
                }
                etag = Some(value.to_vec());
            }
            12 => format = Some(u16::try_from(uint(value, 2)?).ok()?),
            14 => {
                uint(value, 4)?;
            }
            23 => {
                let value = uint(value, 3)?;
                let size_code = (value & 7) as u8;
                if size_code > 6 {
                    return None;
                }
                block = Some(Block {
                    number: value >> 4,
                    more: value & 8 != 0,
                    size_code,
                });
            }
            28 => size = Some(uint(value, 4)? as usize),
            _ if option % 2 == 1 => return None,
            _ => {}
        }
    }
    if let Some(block) = block
        && (payload.len() > block.size() || (block.more && payload.len() != block.size()))
    {
        return None;
    }
    Some(Message {
        kind,
        code,
        id,
        format,
        etag,
        block,
        size,
        payload,
    })
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "CoAP".into(),
        name: name.into(),
        value,
    }
}
fn summary(message: &Message) -> Vec<Record> {
    let mut records = vec![record(
        "response_code",
        format!("{}.{:02}", message.code >> 5, message.code & 31),
    )];
    if let Some(format) = message.format {
        records.push(record("content_format", format.to_string()));
    }
    if let Some(size) = message.size {
        records.push(record("advertised_size", size.to_string()));
    }
    records
}
pub fn classify(port: u16, request: &[u8], reply: &[u8]) -> Option<UdpObservation> {
    if port != 5683 {
        return None;
    }
    let message = parse(request, reply)?;
    let mut records = summary(&message);
    let assessment = if (message.code == 0 && message.kind == 2)
        || message.block.is_some_and(|block| block.more)
    {
        "Continuation required".into()
    } else if message.code != 69
        || message.format.is_some_and(|format| format != 40)
        || message.block.is_some_and(|block| block.number != 0)
        || message.payload.is_empty()
    {
        "Resource list not assessed; a complete initial link-format content response was not received".into()
    } else {
        match crate::native_link_format::parse(&message.payload) {
            Ok(resources) => {
                records.extend(resources);
                "Complete bounded link-format response; advertised resources were not followed"
                    .into()
            }
            Err(error) => format!("Resource list not assessed: {}", error.reason()),
        }
    };
    records.push(record("resource_assessment", assessment));
    Some(UdpObservation{port,status:"responded".into(),protocol:"CoAP".into(),records,evidence:"Correlated bounded CoAP reply on the selected endpoint. Resource links and attributes are advertisements; no returned URI was contacted, observed or modified".into()})
}
pub fn needs_continuation(observation: &UdpObservation) -> bool {
    observation.protocol == "CoAP"
        && observation
            .records
            .iter()
            .any(|r| r.name == "resource_assessment" && r.value == "Continuation required")
}
fn receive(session: &mut Datagram<'_>, request: &[u8], offset: usize) -> Result<Message, Error> {
    for _ in 0..8 {
        let bytes = session.receive()?;
        let Some(message) = parse(request, &bytes) else {
            continue;
        };
        if message.code == 0 && message.kind == 2 {
            continue;
        }
        if message.kind == 0 {
            let mut ack = vec![0x60, 0];
            ack.extend(message.id.to_be_bytes());
            session.send(&ack)?;
        }
        if message.block.is_some_and(|block| block.offset() < offset) {
            continue;
        }
        return Ok(message);
    }
    Err(Error::InvalidResponse)
}
fn collect(
    endpoint: Endpoint<'_>,
    uri: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<Record>, Error> {
    uri_options(uri)?;
    let mut token = [0; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut token))
        .map_err(|_| Error::Connection)?;
    let mut session = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let base = u16::from_be_bytes([token[0], token[1]]);
    let mut next = Block {
        number: 0,
        more: false,
        size_code: 6,
    };
    let mut payload = Vec::new();
    let mut etag: Option<Vec<u8>> = None;
    let mut advertised_size = None;
    for index in 0..64 {
        let request = packet_for(token, base.wrapping_add(index), next, uri)?;
        session.send(&request)?;
        let message = receive(&mut session, &request, payload.len())?;
        if message.code != 69 || message.format.is_some_and(|format| format != 40) {
            return Err(Error::InvalidResponse);
        }
        if index == 0 {
            etag = message.etag.clone();
        } else if etag != message.etag {
            return Err(Error::InvalidResponse);
        }
        if let Some(size) = message.size {
            if size > 32768 || advertised_size.is_some_and(|previous| previous != size) {
                return Err(Error::ByteLimit);
            }
            advertised_size = Some(size);
        }
        if payload.len() + message.payload.len() > 32768 {
            return Err(Error::ByteLimit);
        }
        let more = if let Some(block) = message.block {
            if block.offset() != payload.len() || block.size() > next.size() {
                return Err(Error::InvalidResponse);
            }
            next = Block {
                number: block.number + 1,
                more: false,
                size_code: block.size_code,
            };
            block.more
        } else {
            if index != 0 {
                return Err(Error::InvalidResponse);
            }
            false
        };
        payload.extend(&message.payload);
        if !more {
            if payload.is_empty() || advertised_size.is_some_and(|size| size != payload.len()) {
                return Err(Error::InvalidResponse);
            }
            let mut records = summary(&message);
            records.push(record(
                "transport",
                if endpoint.tls {
                    "DTLS; certificate trust was not assessed"
                } else {
                    "UDP"
                }
                .into(),
            ));
            let shown = uri.split_once('?').map_or_else(
                || uri.to_owned(),
                |(path, _)| format!("{path}?[query redacted]"),
            );
            records.push(record("requested_resource", shown));
            records.extend(crate::native_link_format::parse(&payload)?);
            records.push(record("resource_assessment",format!("Complete bounded collection in {} responses; ETag consistency {}. Returned URIs were not followed",index+1,if etag.is_some(){"checked"}else{"unverified (not advertised)"})));
            return Ok(records);
        }
    }
    Err(Error::ByteLimit)
}
#[cfg(test)]
fn resources_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Record> {
    resources_on_uri(endpoint, DEFAULT_RESOURCE, timeout, active)
}
pub fn resources_on_uri(
    endpoint: Endpoint<'_>,
    uri: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Record> {
    collect(endpoint,uri,timeout,active).unwrap_or_else(|error|vec![record("resource_assessment",format!("Resource block collection not assessed: {}; no complete or empty catalog was inferred",error.reason()))])
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    uri: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    match collect(endpoint,uri,timeout,active){
        Ok(records)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:if endpoint.tls{"CoAPs"}else{"CoAP"}.into(),records,evidence:"Completed bounded, correlated CoAP link-format collection on the selected endpoint; no returned resource was followed or modified. DTLS inventory does not establish certificate trust".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:if endpoint.tls{"CoAPs (unverified)"}else{"CoAP (unverified)"}.into(),records:vec![record("resource_assessment",format!("Not assessed: {}",error.reason()))],evidence:"No complete supported CoAP resource collection was obtained; failed transport or decoding is not evidence of a closed service, empty catalog or secure configuration".into()},
    }
}
