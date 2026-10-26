// SPDX-License-Identifier: AGPL-3.0-only
//! One unauthenticated NCP eDirectory User search on an owned short connection slot.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::Duration;

const MAX_ENTRIES: usize = 512;
const MAX_BODY: usize = 60000;

const OUTPUT_BIT: u32 = 1;
const ENTRY_BIT: u32 = 1 << 2;
const COUNT_BIT: u32 = 1 << 3;
const MOD_TIME_BIT: u32 = 1 << 4;
const BASE_CLASS_BIT: u32 = 1 << 11;
const REL_DN_BIT: u32 = 1 << 12;
const DN_BIT: u32 = 1 << 13;
// Selected DSI_OUTPUT_FIELDS profile: decode independently cleared fields.
// NDK eDirectory Core Services DCK_DSI_FLAGS Values defines each field bit.
const SUPPORTED_BITS: u32 =
    OUTPUT_BIT | ENTRY_BIT | COUNT_BIT | MOD_TIME_BIT | BASE_CLASS_BIT | REL_DN_BIT | DN_BIT;

const EVIDENCE: &str = "One pinned NCP-over-TCP session allocates an unauthenticated connection slot, resolves the literal root directory base and performs one class-filtered NDS Search for User objects, then destroys its own slot when framing remains synchronized. Strict transport signatures, lengths, reply type, sequence, task and split connection number are checked; response completion codes and bounded entry framing must be coherent. Only returned entry, decoded-DN, User-class and subordinate counts are retained; distinguished names, relative names, class text, object IDs, slot IDs, addresses and trailing data are discarded. Counts are not account-existence, privilege, password, filesystem or vulnerability proof. No login, credential, authenticated directory request, continuation page, tree walk, file or volume access, or write is attempted";

fn request(
    kind: u16,
    sequence: u8,
    connection: u16,
    task: u8,
    reply_buffer: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = 0x446d6454u32.to_be_bytes().to_vec();
    out.extend(((22 + payload.len()) as u32).to_be_bytes());
    out.extend(1u32.to_be_bytes());
    out.extend(reply_buffer.to_be_bytes());
    out.extend(kind.to_be_bytes());
    out.extend([sequence, connection as u8, task, (connection >> 8) as u8]);
    out.extend(payload);
    out
}

fn fragmented(sequence: u8, connection: u16, task: u8, reply_buffer: u32, data: &[u8]) -> Vec<u8> {
    let mut payload = vec![0x68, 0x02];
    payload.extend_from_slice(data);
    request(0x2222, sequence, connection, task, reply_buffer, &payload)
}

fn wide(bytes: &[u8]) -> Vec<u8> {
    bytes
        .iter()
        .flat_map(|byte| u16::from(*byte).to_le_bytes())
        .collect()
}

fn push(data: &mut Vec<u8>, value: u32) {
    data.extend(value.to_le_bytes());
}

fn nds_resolve() -> Vec<u8> {
    let mut name = b"[Root]".to_vec();
    name.resize(name.len() + (4 - name.len() % 4), 0);
    let wide_name = wide(&name);
    let mut data = Vec::with_capacity(56 + wide_name.len());
    push(&mut data, u32::MAX);
    push(&mut data, 64176);
    push(&mut data, (44 + wide_name.len()) as u32);
    data.extend(0u16.to_le_bytes());
    data.extend(0u16.to_le_bytes());
    push(&mut data, 1);
    push(&mut data, 4096);
    push(&mut data, 1);
    data.extend(0x2062u16.to_le_bytes());
    data.extend(0u16.to_le_bytes());
    push(&mut data, 0);
    push(&mut data, wide_name.len() as u32);
    data.extend(&wide_name);
    push(&mut data, 1);
    push(&mut data, 9);
    push(&mut data, 1);
    push(&mut data, 9);
    data
}

fn nds_search(base: u32) -> Vec<u8> {
    let wide_name = wide(b"*\0");
    let wide_class = wide(b"User\0");
    let mut data = Vec::with_capacity(96 + wide_name.len() + wide_class.len());
    push(&mut data, u32::MAX);
    push(&mut data, 64176);
    push(&mut data, 98);
    data.extend(0u16.to_le_bytes());
    data.extend(0u16.to_le_bytes());
    push(&mut data, 6);
    push(&mut data, 64520);
    push(&mut data, 3);
    push(&mut data, 0);
    push(&mut data, u32::MAX);
    push(&mut data, base);
    push(&mut data, 2);
    push(&mut data, 0);
    push(&mut data, 1);
    push(&mut data, 0x381d);
    push(&mut data, 0);
    push(&mut data, 0);
    push(&mut data, 2);
    push(&mut data, 2);
    push(&mut data, 0);
    push(&mut data, 0x10);
    push(&mut data, wide_name.len() as u32);
    data.extend(&wide_name);
    push(&mut data, 0);
    push(&mut data, 0x11);
    push(&mut data, wide_class.len() as u32);
    data.extend(&wide_class);
    data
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
    task: u8,
) -> Result<Reply, Error> {
    let head = session.exact(16)?;
    let length = u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize;
    let assigned = u16::from(head[11]) | (u16::from(head[13]) << 8);
    if head[..4] != 0x744e6350u32.to_be_bytes()
        || !(16..=MAX_BODY + 16).contains(&length)
        || u16::from_be_bytes([head[8], head[9]]) != 0x3333
        || head[10] != sequence
        || head[12] != task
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

fn resolved_id(body: &[u8]) -> Result<u32, Error> {
    if body.len() < 38 || u32::from_le_bytes(body[8..12].try_into().unwrap()) != 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(u32::from_le_bytes(body[16..20].try_into().unwrap()))
}

struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn u32(&mut self) -> Result<u32, Error> {
        let end = self.at.checked_add(4).ok_or(Error::InvalidResponse)?;
        let bytes = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    }
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(len).ok_or(Error::InvalidResponse)?;
        let bytes = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(bytes)
    }
    fn align4(&mut self) {
        self.at += (4 - self.at % 4) % 4;
    }
}

fn field<'a>(cursor: &mut Cursor<'a>) -> Result<&'a [u8], Error> {
    let len = cursor.u32()? as usize;
    if len == 0 || len > 2048 {
        return Err(Error::InvalidResponse);
    }
    let bytes = cursor.take(len)?;
    cursor.align4();
    Ok(bytes)
}

fn decode_name(bytes: &[u8]) -> Result<String, Error> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::InvalidResponse);
    }
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .collect();
    let text = String::from_utf16(&units).map_err(|_| Error::InvalidResponse)?;
    let text = text.trim_end_matches('\0');
    if text.is_empty() || text.len() > 1024 || text.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(text.into())
}

#[derive(Default)]
struct Summary {
    entries: usize,
    named: usize,
    users: usize,
    subordinates: u64,
    continuation: bool,
}

fn search_summary(body: &[u8]) -> Result<Summary, Error> {
    if !(32..=MAX_BODY).contains(&body.len())
        || u32::from_le_bytes(body[8..12].try_into().unwrap()) != 0
    {
        return Err(Error::InvalidResponse);
    }
    let continuation = u32::from_le_bytes(body[12..16].try_into().unwrap()) != u32::MAX;
    let count = u32::from_le_bytes(body[28..32].try_into().unwrap()) as usize;
    if count > MAX_ENTRIES {
        return Err(Error::InvalidResponse);
    }
    let mut cursor = Cursor {
        bytes: body,
        at: 32,
    };
    let mut summary = Summary {
        continuation,
        ..Default::default()
    };
    for _ in 0..count {
        let flags = cursor.u32()?;
        if flags & !SUPPORTED_BITS != 0 {
            return Err(Error::InvalidResponse);
        }
        if flags & ENTRY_BIT != 0 {
            cursor.u32()?;
        }
        if flags & COUNT_BIT != 0 {
            summary.subordinates = summary
                .subordinates
                .saturating_add(u64::from(cursor.u32()?));
        }
        if flags & MOD_TIME_BIT != 0 {
            cursor.u32()?;
        }
        if flags & BASE_CLASS_BIT != 0 {
            let class = field(&mut cursor)?;
            if decode_name(class)?.eq_ignore_ascii_case("User") {
                summary.users += 1;
            }
        }
        if flags & REL_DN_BIT != 0 {
            decode_name(field(&mut cursor)?)?;
        }
        if flags & DN_BIT != 0 {
            let name = field(&mut cursor)?;
            decode_name(name)?;
            summary.named += 1;
        }
        cursor.take(8)?;
        summary.entries += 1;
    }
    Ok(summary)
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row = crate::native_wire::failed(
        "native-ncp-enum-users",
        "Selected unauthenticated NCP eDirectory user search",
        Error::InvalidResponse,
    );
    if !endpoint.is_unicast() {
        return row;
    }
    if !active() {
        return crate::native_wire::failed(
            "native-ncp-enum-users",
            "Selected unauthenticated NCP eDirectory user search",
            Error::Cancelled,
        );
    }
    let mut synchronized = true;
    let result = (|| {
        let mut session = Session::connect(
            endpoint,
            crate::native_wire::deadline(timeout),
            &mut *active,
        )?;
        session.send(&request(0x1111, 0, u16::MAX, 1, 136, &[0]))?;
        let created = receive(&mut session, 0, None, 0)?;
        if created.completion != 0
            || created.status != 0
            || !created.body.is_empty()
            || created.connection == u16::MAX
        {
            return Err(Error::InvalidResponse);
        }
        row.details.insert(
            "Connection-slot assessment".into(),
            vec!["Correlated unauthenticated slot accepted; directory search access policy and effective privileges unassessed".into()],
        );
        let connection = created.connection;
        let search = (|| {
            if let Err(error) = session.send(&fragmented(1, connection, 1, 4108, &nds_resolve())) {
                synchronized = false;
                return Err(error);
            }
            let resolved = match receive(&mut session, 1, Some(connection), 1) {
                Ok(reply) => reply,
                Err(error) => {
                    synchronized = false;
                    return Err(error);
                }
            };
            if resolved.completion != 0 || resolved.status != 0 {
                return Err(Error::InvalidResponse);
            }
            let base = resolved_id(&resolved.body)?;
            if let Err(error) =
                session.send(&fragmented(2, connection, 5, 64520, &nds_search(base)))
            {
                synchronized = false;
                return Err(error);
            }
            let reply = match receive(&mut session, 2, Some(connection), 5) {
                Ok(reply) => reply,
                Err(error) => {
                    synchronized = false;
                    return Err(error);
                }
            };
            if reply.completion != 0 || reply.status != 0 {
                return Err(Error::InvalidResponse);
            }
            search_summary(&reply.body)
        })();
        match &search {
            Ok(summary) => {
                row.details.insert(
                    "Class-filtered eDirectory user search".into(),
                    vec![
                        format!(
                            "{} entries returned by one unauthenticated User-class search from the advertised root base",
                            summary.entries
                        ),
                        format!(
                            "{} entries carried a decoded DN-shaped name; all names and class text discarded",
                            summary.named
                        ),
                        format!(
                            "{} entries advertised a User base class; entry shape is not account-existence proof",
                            summary.users
                        ),
                        format!(
                            "{} total advertised subordinate count",
                            summary.subordinates
                        ),
                        if summary.continuation {
                            "Search page advertised continuation; it was not followed and no additional page is claimed".into()
                        } else {
                            "No search continuation was advertised in this page".into()
                        },
                    ],
                );
            }
            Err(error) => {
                row.details.insert(
                    "Class-filtered eDirectory user search".into(),
                    vec![format!(
                        "Not assessed: {}; accepted connection evidence retained",
                        error.reason()
                    )],
                );
            }
        }
        let cleanup = if synchronized {
            session
                .send(&request(0x5555, 3, connection, 1, 0, &[0]))
                .and_then(|()| {
                    let reply = receive(&mut session, 3, Some(connection), 1)?;
                    if reply.completion != 0 || reply.status != 0 || !reply.body.is_empty() {
                        return Err(Error::InvalidResponse);
                    }
                    Ok(())
                })
        } else {
            Err(Error::InvalidResponse)
        };
        row.details.insert(
            "Cleanup assessment".into(),
            vec![if cleanup.is_ok() {
                "Connection-slot destruction acknowledged".into()
            } else {
                "Slot destruction unacknowledged or suppressed after incomplete framing; transport closed, peer cleanup semantics remain unassessed".into()
            }],
        );
        search?;
        row.status = "observed".into();
        Ok(())
    })();
    if let Err(error) = result {
        row.status = "not_assessed".into();
        row.evidence = format!(
            "Selected unauthenticated NCP eDirectory User search not assessed: {}; no authenticated, file, volume, tree-walk or write operation follows an incomplete exchange",
            error.reason()
        );
    } else {
        row.evidence = EVIDENCE.into();
    }
    row
}
#[cfg(test)]
#[path = "native_ncp_users_tests.rs"]
mod tests;
