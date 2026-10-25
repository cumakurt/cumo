// SPDX-License-Identifier: AGPL-3.0-only
//! Legacy HART-IP v1 session and universal read-only Command 0 metadata.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
fn frame(id: u8, sequence: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![1, 0, id, 0];
    out.extend(sequence.to_be_bytes());
    out.extend(((8 + body.len()) as u16).to_be_bytes());
    out.extend(body);
    out
}
fn receive(session: &mut Session<'_>, id: u8, sequence: u16) -> Result<(u8, Vec<u8>), Error> {
    let header = session.exact(8)?;
    let size = usize::from(u16::from_be_bytes([header[6], header[7]]));
    if header[0] != 1
        || header[1] != 1
        || header[2] != id
        || u16::from_be_bytes([header[4], header[5]]) != sequence
        || !(8..=272).contains(&size)
    {
        return Err(Error::InvalidResponse);
    }
    Ok((header[3], session.exact(size - 8)?))
}
fn identity(pdu: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if pdu.len() < 7
        || pdu[..3] != [6, 128, 0]
        || usize::from(pdu[3]) + 5 != pdu.len()
        || pdu.iter().fold(0u8, |sum, b| sum ^ b) != 0
        || pdu[4] != 0
    {
        return Err(Error::InvalidResponse);
    }
    let data = &pdu[6..pdu.len() - 1];
    if data.len() < 12
        || data[0] != 254
        || !(5..=7).contains(&data[4])
        || data[3] < 5
        || data.len() > 22
        || (data[4] == 7 && data.len() != 22)
    {
        return Err(Error::InvalidResponse);
    }
    let mut fields = BTreeMap::from([
        (
            "Expanded device type advertisement".into(),
            vec![u16::from_be_bytes([data[1], data[2]]).to_string()],
        ),
        (
            "HART major revision advertisement".into(),
            vec![data[4].to_string()],
        ),
        (
            "Device revision advertisement".into(),
            vec![data[5].to_string()],
        ),
        (
            "Software revision advertisement".into(),
            vec![data[6].to_string()],
        ),
    ]);
    if data.len() == 22 {
        fields.insert(
            "Manufacturer numeric advertisement".into(),
            vec![u16::from_be_bytes([data[17], data[18]]).to_string()],
        );
        fields.insert(
            "Device profile numeric advertisement".into(),
            vec![data[21].to_string()],
        );
    }
    Ok(fields)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row = crate::native_wire::failed(
        "native-hartip-info",
        "HART-IP selected session and device advertisements",
        Error::InvalidResponse,
    );
    let result = (|| {
        let mut random = [0; 2];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(|_| Error::Crypto)?;
        let sequence = u16::from_be_bytes(random);
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let mut initiate = vec![1];
        initiate.extend(2000u32.to_be_bytes());
        session.send(&frame(0, sequence, &initiate))?;
        let (status, reply) = receive(&mut session, 0, sequence)?;
        if status != 0 {
            row.details
                .insert("Session initiation status".into(), vec![status.to_string()]);
            return Err(Error::InvalidResponse);
        }
        if reply.len() != 5 || reply[0] != 1 {
            return Err(Error::InvalidResponse);
        }
        let inactivity = u32::from_be_bytes(reply[1..5].try_into().unwrap());
        if inactivity == 0 {
            return Err(Error::InvalidResponse);
        }
        row.status = "observed".into();
        row.details.insert("Session advertisement".into(),vec![format!("Correlated version 1 session accepted; selected inactivity limit {inactivity} ms; device metadata assessed separately")]);
        let mut healthy = true;
        let metadata = (|| {
            if let Err(error) =
                session.send(&frame(3, sequence.wrapping_add(1), &[2, 128, 0, 0, 130]))
            {
                healthy = false;
                return Err(error);
            }
            let response = receive(&mut session, 3, sequence.wrapping_add(1));
            let (status, pdu) = match response {
                Ok(value) => value,
                Err(error) => {
                    healthy = false;
                    return Err(error);
                }
            };
            if status != 0 {
                return Err(Error::InvalidResponse);
            }
            identity(&pdu)
        })();
        match metadata {
            Ok(fields) => row.details.extend(fields),
            Err(error) => {
                row.details.insert(
                    "Read unique identifier assessment".into(),
                    vec![format!(
                        "Not assessed: {}; no device identity or revision inferred",
                        error.reason()
                    )],
                );
            }
        }
        let cleanup = if healthy {
            (session.send(&frame(1, sequence.wrapping_add(2), &[]))).and_then(|()| {
                let (status, body) = receive(&mut session, 1, sequence.wrapping_add(2))?;
                if status != 0 || !body.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                Ok(())
            })
        } else {
            Err(Error::InvalidResponse)
        };
        row.details.insert("Cleanup assessment".into(),vec![if cleanup.is_ok(){"Selected session close acknowledged".into()}else{"Session close not acknowledged or unsafe after incomplete framing; TCP/TLS connection closed, remote cleanup depends on peer semantics".into()}]);
        Ok(())
    })();
    if let Err(error) = result {
        row.evidence = format!(
            "Selected HART-IP v1 session metadata not assessed: {}. No identity read or further command follows rejected/unmatched session initialization",
            error.reason()
        );
    } else {
        row.evidence="One pinned legacy HART-IP v1 session with random initial sequence, a requested two-second inactivity limit, one universal Command 0 and explicit close when framing remains synchronized. Complete IP headers/version/type/message IDs/sequences/lengths and short-address ACK command/byte count/checksum/status are validated. Hardware unique IDs, paths, tags and raw errors are discarded; numeric types and revisions are unverified advertisements. No tag/configuration/process-value read, write, mode change, control, keepalive loop, broadcast, memory operation, credentials or returned target occurs. Session admission and read coverage remain separate; acceptance is not installed identity, security, trust or CVE proof. Identified TLS is preserved without downgrade".into();
    }
    row
}
#[cfg(test)]
#[path = "native_hartip_tests.rs"]
mod tests;
