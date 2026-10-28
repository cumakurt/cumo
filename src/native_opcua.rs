// SPDX-License-Identifier: AGPL-3.0-only
//! OPC UA Connection Protocol HEL/ACK/ERR only; no SecureChannel or session.
use crate::{
    native_metadata::{Identity, Inventory, row},
    native_wire::{Endpoint, Error, Session},
};
use std::{collections::BTreeMap, time::Duration};
fn word(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn hello(endpoint: Endpoint<'_>) -> Vec<u8> {
    let url = format!("opc.tcp://{}", endpoint.address);
    let mut body: Vec<u8> = [0u32, 8192, 8192, 8192, 1, url.len() as u32]
        .into_iter()
        .flat_map(u32::to_le_bytes)
        .collect();
    body.extend(url.as_bytes());
    let mut packet = b"HELF".to_vec();
    packet.extend(((body.len() + 8) as u32).to_le_bytes());
    packet.extend(body);
    packet
}
pub(crate) fn parse(bytes: &[u8]) -> Result<Inventory, Error> {
    if bytes.len() < 8
        || bytes.len() > 8192
        || word(bytes, 4)? as usize != bytes.len()
        || bytes[3] != b'F'
    {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::new();
    match &bytes[..3] {
        b"ACK" if bytes.len() == 28 => {
            if word(bytes, 8)? != 0
                || !(8192..=8192).contains(&word(bytes, 12)?)
                || word(bytes, 16)? != 8192
            {
                return Err(Error::InvalidResponse);
            }
            details.insert("Transport negotiation".into(), vec![format!("ProtocolVersion=0; ReceiveBufferSize={}; SendBufferSize={}; MaxMessageSize={}; MaxChunkCount={}", word(bytes,12)?,word(bytes,16)?,word(bytes,20)?,word(bytes,24)?)]);
        }
        b"ERR" if bytes.len() >= 16 => {
            let length = word(bytes, 12)?;
            let reason = if length == u32::MAX && bytes.len() == 16 {
                ""
            } else {
                let n = usize::try_from(length).map_err(|_| Error::InvalidResponse)?;
                if n > 512 || bytes.len() != 16 + n {
                    return Err(Error::InvalidResponse);
                }
                std::str::from_utf8(&bytes[16..]).map_err(|_| Error::InvalidResponse)?
            };
            if reason.chars().any(char::is_control) {
                return Err(Error::InvalidResponse);
            }
            details.insert(
                "Transport error".into(),
                vec![format!(
                    "StatusCode=0x{:08x}; reason={reason}",
                    word(bytes, 8)?
                )],
            );
        }
        _ => return Err(Error::InvalidResponse),
    }
    let mut result = row("native-opcua-transport", "OPC-UA transport negotiation");
    result.observed(
        Identity {
            source: "opcua-connection-v0".into(),
            protocol: "OPC-UA".into(),
            product: "OPC-UA transport".into(),
            ..Default::default()
        },
        details,
    )?;
    Ok(result)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Inventory, Error> {
    let mut wire = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    wire.send(&hello(endpoint))?;
    let mut bytes = wire.exact(8)?;
    let size = word(&bytes, 4)? as usize;
    if !(8..=8192).contains(&size) {
        return Err(Error::ByteLimit);
    }
    bytes.extend(wire.exact(size - 8)?);
    parse(&bytes)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn complete_ack_and_err_are_distinct_from_invalid_frames() {
        let mut ack = b"ACKF".to_vec();
        ack.extend(28u32.to_le_bytes());
        ack.extend(
            [0u32, 8192, 8192, 0, 0]
                .into_iter()
                .flat_map(u32::to_le_bytes),
        );
        assert_eq!(parse(&ack).unwrap().identity.unwrap().version, None);
        for end in 0..ack.len() {
            assert!(parse(&ack[..end]).is_err());
        }
        let mut err = b"ERRF".to_vec();
        err.extend(16u32.to_le_bytes());
        err.extend(0x80830000u32.to_le_bytes());
        err.extend(u32::MAX.to_le_bytes());
        assert_eq!(parse(&err).unwrap().row.status, "observed");
        err[3] = b'C';
        assert!(parse(&err).is_err());
    }
}
