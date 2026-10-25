// SPDX-License-Identifier: AGPL-3.0-only
//! One unauthenticated NCP server-information query on an owned short connection slot.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
fn request(kind: u16, sequence: u8, connection: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = 0x446d6454u32.to_be_bytes().to_vec();
    out.extend(((22 + payload.len()) as u32).to_be_bytes());
    out.extend(1u32.to_be_bytes());
    out.extend(136u32.to_be_bytes());
    out.extend(kind.to_be_bytes());
    out.extend([sequence, connection as u8, 1, (connection >> 8) as u8]);
    out.extend(payload);
    out
}
struct Reply {
    connection: u16,
    completion: u8,
    status: u8,
    body: Vec<u8>,
}
fn receive(
    session: &mut Session<'_>,
    sequence: u8,
    connection: Option<u16>,
) -> Result<Reply, Error> {
    let head = session.exact(16)?;
    let length = u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize;
    let assigned = u16::from(head[11]) | (u16::from(head[13]) << 8);
    if head[..4] != 0x744e6350u32.to_be_bytes()
        || !(16..=144).contains(&length)
        || head[8..10] != [0x33, 0x33]
        || head[10] != sequence
        || head[12] != if connection.is_none() { 0 } else { 1 }
        || connection.is_some_and(|id| id != assigned)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(Reply {
        connection: assigned,
        completion: head[14],
        status: head[15],
        body: session.exact(length - 16)?,
    })
}
fn identity(body: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if !(78..=128).contains(&body.len()) || body[77] > 1 {
        return Err(Error::InvalidResponse);
    }
    let end = body[..48].iter().position(|b| *b == 0).unwrap_or(48);
    if end == 0 || body[..end].iter().any(|b| !(32..=126).contains(b)) {
        return Err(Error::InvalidResponse);
    }
    let name = std::str::from_utf8(&body[..end]).map_err(|_| Error::InvalidResponse)?;
    let word = |at| u16::from_be_bytes([body[at], body[at + 1]]);
    Ok(BTreeMap::from([
        ("Server name advertisement".into(), vec![name.into()]),
        (
            "Server protocol version advertisement".into(),
            vec![format!("{}.{} revision {}", body[48], body[49], body[56])],
        ),
        (
            "Product version advertisement".into(),
            vec![format!("{}.{} revision {}", word(70), word(72), word(74))],
        ),
        (
            "Language numeric advertisement".into(),
            vec![body[76].to_string()],
        ),
    ]))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row = crate::native_wire::failed(
        "native-ncp-server-info",
        "Selected NCP server advertisements",
        Error::InvalidResponse,
    );
    let result = (|| {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&request(0x1111, 0, u16::MAX, &[0]))?;
        let created = receive(&mut session, 0, None)?;
        if created.completion != 0
            || created.status != 0
            || !created.body.is_empty()
            || created.connection == u16::MAX
        {
            return Err(Error::InvalidResponse);
        }
        row.status = "observed".into();
        row.details.insert("Connection-slot assessment".into(),vec!["Correlated unauthenticated slot accepted; authentication and effective file/directory access unassessed".into()]);
        let connection = created.connection;
        let mut synchronized = true;
        let metadata = (|| {
            if let Err(error) = session.send(&request(0x2222, 1, connection, &[23, 0, 1, 17])) {
                synchronized = false;
                return Err(error);
            }
            let reply = match receive(&mut session, 1, Some(connection)) {
                Ok(reply) => reply,
                Err(error) => {
                    synchronized = false;
                    return Err(error);
                }
            };
            if reply.completion != 0 || reply.status != 0 {
                return Err(Error::InvalidResponse);
            }
            identity(&reply.body)
        })();
        match metadata {
            Ok(fields) => row.details.extend(fields),
            Err(error) => {
                row.details.insert(
                    "Server-information coverage".into(),
                    vec![format!(
                        "Not assessed: {}; accepted connection evidence retained",
                        error.reason()
                    )],
                );
            }
        }
        let cleanup = if synchronized {
            session
                .send(&request(0x5555, 2, connection, &[0]))
                .and_then(|()| {
                    let reply = receive(&mut session, 2, Some(connection))?;
                    if reply.completion != 0 || reply.status != 0 || !reply.body.is_empty() {
                        return Err(Error::InvalidResponse);
                    }
                    Ok(())
                })
        } else {
            Err(Error::InvalidResponse)
        };
        row.details.insert("Cleanup assessment".into(),vec![if cleanup.is_ok(){"Connection-slot destruction acknowledged".into()}else{"Slot destruction unacknowledged or suppressed after incomplete framing; transport closed, peer cleanup semantics remain unassessed".into()}]);
        Ok(())
    })();
    if let Err(error) = result {
        row.evidence = format!(
            "Selected NCP profile not assessed: {}; unaccepted or uncorrelated slot never triggers server-information or destroy requests",
            error.reason()
        );
    } else {
        row.evidence="One pinned NCP-over-TCP session allocates an unauthenticated connection slot, requests only Get File Server Information (23/17) and destroys its own slot when framing remains synchronized. Strict transport signatures/lengths, response type, sequence, task and full split 16-bit connection number are checked. Bounded server-name/numeric-version advertisements are retained; slot IDs, addresses and unknown trailing data are discarded. Tree, volume, file, user/credential, directory and effective privilege inventories remain unassessed. No login, file access, name/address following, arbitrary NDS verb, write, console command or control action occurs. Advertisements are not installed-OS, current state, trust, patch or vulnerability proof".into();
    }
    row
}
#[cfg(test)]
#[path = "native_ncp_tests.rs"]
mod tests;
