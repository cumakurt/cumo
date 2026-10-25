// SPDX-License-Identifier: AGPL-3.0-only
//! IAX2 out-of-call POKE/PONG only; no telephony call, registration or authentication.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{io::Read, time::Duration};
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "IAX2 peer connectivity".into(),
        name: name.into(),
        value,
    }
}
fn packet(source: u16, destination: u16, timestamp: u32, ack: bool) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12);
    bytes.extend((source | 0x8000).to_be_bytes());
    bytes.extend(destination.to_be_bytes());
    bytes.extend(timestamp.to_be_bytes());
    bytes.extend(if ack { [1, 1, 6, 4] } else { [0, 0, 6, 30] });
    bytes
}
fn pong(bytes: &[u8], source: u16, timestamp: u32) -> Result<(u16, usize), Error> {
    if !(12..=1024).contains(&bytes.len()) {
        return Err(Error::ByteLimit);
    }
    let peer = u16::from_be_bytes(bytes[..2].try_into().unwrap());
    let destination = u16::from_be_bytes(bytes[2..4].try_into().unwrap()) & 0x7fff;
    if peer & 0x8000 == 0
        || peer & 0x7fff == 0
        || destination != source
        || bytes[4..8] != timestamp.to_be_bytes()
        || bytes[8..12] != [0, 1, 6, 3]
    {
        return Err(Error::InvalidResponse);
    }
    let mut at = 12;
    let mut count = 0;
    while at < bytes.len() {
        if count == 64 {
            return Err(Error::ByteLimit);
        }
        let length = usize::from(*bytes.get(at + 1).ok_or(Error::InvalidResponse)?);
        // Do not interpret or persist optional receiver reports, identifiers or call tokens.
        at = at
            .checked_add(2 + length)
            .filter(|end| *end <= bytes.len())
            .ok_or(Error::InvalidResponse)?;
        count += 1;
    }
    Ok((peer & 0x7fff, count))
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        if !endpoint.is_unicast() || endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        if !active() {
            return Err(Error::Cancelled);
        }
        let mut nonce = [0; 6];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut nonce))
            .map_err(|_| Error::Crypto)?;
        let source = (u16::from_be_bytes(nonce[..2].try_into().unwrap()) & 0x7fff).max(2);
        let timestamp = u32::from_be_bytes(nonce[2..].try_into().unwrap());
        let mut socket =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        socket.send(&packet(source, 0, timestamp, false))?;
        let reply = socket.receive()?;
        let (peer, elements) = pong(&reply, source, timestamp)?;
        let acknowledgment = match socket.send(&packet(source, peer, timestamp, true)) {
            Ok(()) => "One same-peer PONG ACK sent; delivery remains unverified".into(),
            Err(error) => format!(
                "Not assessed: ACK transport failed: {}; validated PONG preserved",
                error.reason()
            ),
        };
        Ok(vec![
            record("protocol_advertisement", "Correlated IAX2 PONG to out-of-call POKE".into()),
            record("optional_information_element_count", elements.to_string()),
            record("acknowledgment_assessment", acknowledgment),
            record("version_policy_assessment", "Not assessed: POKE/PONG contains no product/software version or effective authentication/call policy proof".into()),
        ])
    })();
    match result {
        Ok(records) => UdpObservation { port: endpoint.address.port(), status: "responded".into(), protocol: "IAX2".into(), records,
            evidence: "One connected unicast 12-byte IAX2 full-frame POKE with destination zero, fresh source/timestamp and no information elements. A bounded complete full IAX-control PONG must echo the source/timestamp and initial stream sequences; a lone ACK, mini/media frame, unsupported response or malformed IE cannot confirm discovery. A single same-peer ACK concludes the exchange. Optional IE contents and call numbers are discarded. No NEW call, registration, dialing, user/extension guess, credential, call-token replay, media, transfer, configuration, broadcast, retry, returned target or TCP operation occurs. Protocol reachability is not product/OS/version, authorization or vulnerability proof".into() },
        Err(error) => UdpObservation { port: endpoint.address.port(), status: "unknown".into(), protocol: "IAX2 (unverified)".into(), records: vec![record("assessment", error.reason().into())],
            evidence: "No complete correlated supported IAX2 PONG was obtained; silence, ACK-only or unsupported framing does not establish a closed port or secure telephony configuration. No call, registration, credential or media request was sent".into() },
    }
}
#[cfg(test)]
#[path = "native_iax2_tests.rs"]
mod tests;
