// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded anonymous endpoint-map lookup on one TCP association; towers never become targets.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    cell::Cell,
    collections::BTreeSet,
    time::{Duration, Instant},
};

const MAX_FRAGMENT: usize = 4096;
const MAX_BYTES: usize = 32768;
const MAX_PAGES: usize = 4;
const NO_MORE_ENTRIES: u32 = 0x16c9_a0d6;
const ID: &str = "native-msrpc-endpoint-map";
const TITLE: &str = "MSRPC bounded endpoint-map advertisements";

#[derive(Clone, Copy)]
struct Uuid(u32, u16, u16, [u8; 8]);
const EPM: Uuid = Uuid(
    0xe1af8308,
    0x5d1f,
    0x11c9,
    [0x91, 0xa4, 0x08, 0x00, 0x2b, 0x14, 0xa0, 0xfa],
);
const NDR: Uuid = Uuid(
    0x8a885d04,
    0x1ceb,
    0x11c9,
    [0x9f, 0xe8, 0x08, 0x00, 0x2b, 0x10, 0x48, 0x60],
);
impl Uuid {
    fn wire(self) -> Vec<u8> {
        let mut bytes = self.0.to_le_bytes().to_vec();
        bytes.extend(self.1.to_le_bytes());
        bytes.extend(self.2.to_le_bytes());
        bytes.extend(self.3);
        bytes
    }
}
fn uuid(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() != 16 {
        return Err(Error::InvalidResponse);
    }
    Ok(format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{}",
        u32::from_le_bytes(bytes[..4].try_into().map_err(|_| Error::InvalidResponse)?),
        u16::from_le_bytes(bytes[4..6].try_into().map_err(|_| Error::InvalidResponse)?),
        u16::from_le_bytes(bytes[6..8].try_into().map_err(|_| Error::InvalidResponse)?),
        bytes[8],
        bytes[9],
        bytes[10..]
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    ))
}
fn push32(bytes: &mut Vec<u8>, value: u32) {
    bytes.extend(value.to_le_bytes());
}
fn packet(kind: u8, flags: u8, call: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![5, 0, kind, flags, 0x10, 0, 0, 0];
    bytes.extend(((body.len() + 16) as u16).to_le_bytes());
    bytes.extend([0, 0]);
    bytes.extend(call.to_le_bytes());
    bytes.extend(body);
    bytes
}
fn bind(call: u32) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend((MAX_FRAGMENT as u16).to_le_bytes());
    body.extend((MAX_FRAGMENT as u16).to_le_bytes());
    push32(&mut body, 0);
    body.extend([1, 0, 0, 0]);
    body.extend(0u16.to_le_bytes());
    body.extend([1, 0]);
    body.extend(EPM.wire());
    body.extend(3u16.to_le_bytes());
    body.extend(0u16.to_le_bytes());
    body.extend(NDR.wire());
    push32(&mut body, 2);
    packet(11, 3, call, &body)
}
fn request(call: u32, operation: u16, stub: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    push32(&mut body, stub.len() as u32);
    body.extend(0u16.to_le_bytes());
    body.extend(operation.to_le_bytes());
    body.extend(stub);
    packet(0, 3, call, &body)
}
fn lookup(handle: &[u8; 20]) -> Vec<u8> {
    let mut bytes = Vec::new();
    // ALL_ELTS; null full pointers for object/Ifid; VERS_ALL is ignored for ALL_ELTS.
    for value in [0, 0, 0, 1] {
        push32(&mut bytes, value);
    }
    bytes.extend(handle);
    push32(&mut bytes, 1);
    bytes
}
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(length).ok_or(Error::InvalidResponse)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(value)
    }
    fn word(&mut self) -> Result<u16, Error> {
        Ok(u16::from_le_bytes(
            self.take(2)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ))
    }
    fn number(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ))
    }
    fn align(&mut self) -> Result<(), Error> {
        let n = (4 - self.at % 4) % 4;
        self.take(n)?;
        Ok(())
    }
    fn done(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
struct Fragment {
    kind: u8,
    flags: u8,
    body: Vec<u8>,
}
fn fragment(session: &mut Session<'_>, call: u32, budget: &mut usize) -> Result<Fragment, Error> {
    if *budget < 16 {
        return Err(Error::ByteLimit);
    }
    let header = session.exact(16)?;
    *budget -= 16;
    if header[..2] != [5, 0]
        || header[4..8] != [0x10, 0, 0, 0]
        || header[10..12] != [0, 0]
        || header[12..16] != call.to_le_bytes()
        || header[3] & !3 != 0
    {
        return Err(Error::InvalidResponse);
    }
    let length = usize::from(u16::from_le_bytes([header[8], header[9]]));
    if !(16..=MAX_FRAGMENT).contains(&length) || length - 16 > *budget {
        return Err(Error::ByteLimit);
    }
    let body = session.exact(length - 16)?;
    *budget -= length - 16;
    Ok(Fragment {
        kind: header[2],
        flags: header[3],
        body,
    })
}
fn bind_accepted(reply: &Fragment) -> Result<(), Error> {
    if reply.kind != 12 || reply.flags != 3 {
        return Err(Error::InvalidResponse);
    }
    let mut cursor = Cursor {
        bytes: &reply.body,
        at: 0,
    };
    if cursor.word()? < 24 || cursor.word()? < 72 {
        return Err(Error::InvalidResponse);
    }
    cursor.number()?; // Association group stays local and is never reused on another socket.
    let length = usize::from(cursor.word()?);
    if length > 256 {
        return Err(Error::ByteLimit);
    }
    let secondary = cursor.take(length)?;
    if !secondary.is_empty()
        && (secondary.last() != Some(&0) || secondary[..secondary.len() - 1].contains(&0))
    {
        return Err(Error::InvalidResponse);
    }
    cursor.align()?;
    if cursor.take(4)? != [1, 0, 0, 0]
        || cursor.word()? != 0
        || cursor.word()? != 0
        || cursor.take(16)? != NDR.wire()
        || cursor.number()? != 2
    {
        return Err(Error::InvalidResponse);
    }
    cursor.done()
}
enum Response {
    Stub(Vec<u8>),
    Fault(u32),
}
fn response(session: &mut Session<'_>, call: u32, budget: &mut usize) -> Result<Response, Error> {
    let mut stub = Vec::new();
    for index in 0..4 {
        let part = fragment(session, call, budget)?;
        if (part.flags & 1 != 0) != (index == 0)
            || !matches!(part.kind, 2 | 3)
            || part.body.len() < 8
        {
            return Err(Error::InvalidResponse);
        }
        let mut cursor = Cursor {
            bytes: &part.body,
            at: 0,
        };
        if cursor.number()? as usize > MAX_BYTES || cursor.word()? != 0 || cursor.take(2)? != [0, 0]
        {
            return Err(Error::InvalidResponse);
        }
        if part.kind == 3 {
            if index != 0 || part.flags != 3 {
                return Err(Error::InvalidResponse);
            }
            let status = cursor.number()?;
            if cursor.number()? != 0 {
                return Err(Error::InvalidResponse);
            }
            cursor.done()?;
            return Ok(Response::Fault(status));
        }
        stub.extend(&part.body[8..]);
        if stub.len() > 8192 {
            return Err(Error::ByteLimit);
        }
        if part.flags & 2 != 0 {
            return Ok(Response::Stub(stub));
        }
    }
    Err(Error::ByteLimit)
}
fn syntax(floor: &(&[u8], &[u8])) -> Result<String, Error> {
    if floor.0.len() != 19 || floor.0[0] != 0x0d || floor.1.len() != 2 {
        return Err(Error::InvalidResponse);
    }
    Ok(format!(
        "{} v{}.{}",
        uuid(&floor.0[1..17])?,
        u16::from_le_bytes([floor.0[17], floor.0[18]]),
        u16::from_le_bytes([floor.1[0], floor.1[1]])
    ))
}
fn terminated(bytes: &[u8]) -> bool {
    !bytes.is_empty()
        && bytes.len() <= 256
        && bytes.last() == Some(&0)
        && !bytes[..bytes.len() - 1].contains(&0)
}
fn tower(bytes: &[u8]) -> Result<String, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let count = usize::from(cursor.word()?);
    if !(3..=8).contains(&count) {
        return Err(Error::InvalidResponse);
    }
    let mut floors = Vec::new();
    for _ in 0..count {
        let left = usize::from(cursor.word()?);
        if left == 0 || left > 256 {
            return Err(Error::InvalidResponse);
        }
        let lhs = cursor.take(left)?;
        let right = usize::from(cursor.word()?);
        if right > 512 {
            return Err(Error::ByteLimit);
        }
        let rhs = cursor.take(right)?;
        floors.push((lhs, rhs));
    }
    cursor.done()?;
    let interface = syntax(&floors[0])?;
    let transfer = syntax(&floors[1])?;
    if floors[2].0.len() != 1 || floors[2].1.len() != 2 {
        return Err(Error::InvalidResponse);
    }
    let transport = match floors.as_slice() {
        [_, _, rpc, endpoint, network]
            if matches!(rpc.0, [0x0b] | [0x0a])
                && matches!(endpoint.0, [7] | [8] | [0x1f])
                && network.0 == [9] =>
        {
            if endpoint.1.len() != 2
                || network.1.len() != 4
                || (endpoint.0 == [8]) != (rpc.0 == [0x0a])
            {
                return Err(Error::InvalidResponse);
            }
            let name = match endpoint.0[0] {
                7 => "TCP",
                8 => "UDP",
                _ => "RPC over HTTP",
            };
            format!(
                "{name} port {} advertised; network address discarded",
                u16::from_be_bytes([endpoint.1[0], endpoint.1[1]])
            )
        }
        [_, _, rpc, endpoint, network]
            if rpc.0 == [0x0b] && endpoint.0 == [0x0f] && network.0 == [0x11] =>
        {
            if !terminated(endpoint.1) || !terminated(network.1) {
                return Err(Error::InvalidResponse);
            }
            "Named pipe advertised; path/server strings discarded".into()
        }
        [_, _, rpc, endpoint] if rpc.0 == [0x0c] && endpoint.0 == [0x10] => {
            if !terminated(endpoint.1) {
                return Err(Error::InvalidResponse);
            }
            "Local RPC advertised; local endpoint name discarded".into()
        }
        _ => format!(
            "Unmapped transport floor identifiers {}; raw data discarded",
            floors[2..]
                .iter()
                .map(|f| format!("0x{:02x}", f.0[0]))
                .collect::<Vec<_>>()
                .join(",")
        ),
    };
    let value = format!(
        "Interface {interface}; transfer syntax {transfer}; {transport}; advertisement only"
    );
    if value.len() > 512 {
        return Err(Error::ByteLimit);
    }
    Ok(value)
}
#[derive(Debug)]
struct Page {
    handle: [u8; 20],
    entry: Option<String>,
    status: u32,
}
fn page(bytes: &[u8]) -> Result<Page, Error> {
    let mut cursor = Cursor { bytes, at: 0 };
    let handle = cursor
        .take(20)?
        .try_into()
        .map_err(|_| Error::InvalidResponse)?;
    let count = cursor.number()?;
    // One entry per call avoids ambiguous nested-pointer array layouts across
    // implementations while retaining a strict conformant-varying NDR array.
    let maximum = cursor.number()?;
    let offset = cursor.number()?;
    let actual = cursor.number()?;
    if count > 1 || maximum > 1 || actual != count || actual > maximum || offset != 0 {
        return Err(Error::InvalidResponse);
    }
    let entry = if count == 1 {
        cursor.take(16)?; // Object UUID is not an interface ID and is discarded.
        if cursor.number()? == 0 || cursor.number()? != 0 {
            return Err(Error::InvalidResponse);
        }
        let annotation = cursor.number()? as usize;
        if !(1..=64).contains(&annotation) {
            return Err(Error::InvalidResponse);
        }
        let text = cursor.take(annotation)?;
        if text.last() != Some(&0) || text[..text.len() - 1].contains(&0) {
            return Err(Error::InvalidResponse);
        }
        cursor.align()?;
        let maximum = cursor.number()? as usize;
        let length = cursor.number()? as usize;
        if maximum != length || !(2..=2000).contains(&length) {
            return Err(Error::InvalidResponse);
        }
        let parsed = tower(cursor.take(length)?)?;
        cursor.align()?;
        Some(parsed)
    } else {
        None
    };
    let status = cursor.number()?;
    cursor.done()?;
    let invalid_count = if status == 0 { count != 1 } else { count != 0 };
    if invalid_count || (status == NO_MORE_ENTRIES && handle != [0; 20]) {
        return Err(Error::InvalidResponse);
    }
    Ok(Page {
        handle,
        entry,
        status,
    })
}
fn set(row: &mut ResultRow, key: &str, value: String) {
    row.details.insert(key.into(), vec![value]);
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row=ResultRow{id:ID.into(),title:TITLE.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"One fresh selected TCP association binds only endpoint mapper v3.0 with NDR32, then performs at most four anonymous read-only lookups requesting one entry each. Complete little-endian call/context/fragment framing, varying-array counts, bounded annotations, tower floors and pointer lengths are required. Object IDs, annotations, names and paths are discarded. Returned interface/version/transport/port fields are unverified registrations, never new targets, ownership or vulnerability proof. No authentication, remote management call, interface invocation, insert/delete, endpoint following or scan expansion occurs. The local lookup cursor is explicitly freed when possible; cancellation or an unusable association closes the socket for server-side rundown. This is a bounded partial map, not complete inventory".into(),recommendation:"Review intended endpoint-map disclosure and independently validate service identity and access on explicitly authorized endpoints".into(),..Default::default()};
    let outcome = (|| {
        if endpoint.tls || !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let deadline = crate::native_wire::deadline(timeout);
        let now = Instant::now();
        let query_deadline = now + deadline.saturating_duration_since(now).mul_f64(0.75);
        let cleanup = Cell::new(false);
        let mut lifecycle_active =
            || active() && (cleanup.get() || Instant::now() < query_deadline);
        let mut session = Session::connect(endpoint, deadline, &mut lifecycle_active)?;
        let mut call = crate::native_rpc::nonce()?;
        let mut budget = MAX_BYTES;
        session.send(&bind(call))?;
        bind_accepted(&fragment(&mut session, call, &mut budget)?)?;
        set(
            &mut row,
            "Accepted presentation context",
            "Endpoint mapper v3.0 / NDR32 v2.0; anonymous; one selected TCP association".into(),
        );
        let mut handle = [0; 20];
        let mut seen = BTreeSet::new();
        let mut entries = Vec::new();
        let mut pages = 0;
        let mut complete = false;
        let mut usable = true;
        let enumeration = (|| {
            for _ in 0..MAX_PAGES {
                if budget < 8192 || Instant::now() >= query_deadline {
                    return Err(Error::Deadline);
                }
                call = call.wrapping_add(1);
                if let Err(error) = session.send(&request(call, 2, &lookup(&handle))) {
                    usable = false;
                    return Err(error);
                }
                let received = match response(&mut session, call, &mut budget) {
                    Ok(reply) => reply,
                    Err(error) => {
                        usable = false;
                        return Err(error);
                    }
                };
                let bytes = match received {
                    Response::Stub(bytes) => bytes,
                    Response::Fault(status) => {
                        set(
                            &mut row,
                            "Lookup RPC fault",
                            format!("Numeric status {status}; raw data discarded"),
                        );
                        break;
                    }
                };
                // A fully framed response's cursor is local to this association.
                // Retain it for cleanup even if subsequent entry parsing fails.
                if let Some(raw) = bytes.get(..20) {
                    handle.copy_from_slice(raw);
                }
                let result = page(&bytes)?;
                handle = result.handle;
                pages += 1;
                if result.status != 0 && result.status != NO_MORE_ENTRIES {
                    set(
                        &mut row,
                        "Lookup method status",
                        format!(
                            "Numeric status {}; remaining enumeration suppressed",
                            result.status
                        ),
                    );
                    break;
                }
                row.status = "observed".into();
                if let Some(entry) = result.entry
                    && seen.insert(entry.clone())
                {
                    entries.push(entry);
                }
                if handle == [0; 20] {
                    complete = true;
                    break;
                }
            }
            Ok::<(), Error>(())
        })();
        if let Err(error) = enumeration {
            set(&mut row, "Remaining enumeration", error.reason().into());
        }
        row.details
            .insert("Endpoint advertisements".into(), entries);
        set(
            &mut row,
            "Enumeration scope",
            format!(
                "{pages} complete pages; one entry requested per page; maximum four pages; server cursor exhausted {complete}; not a complete or independently verified map"
            ),
        );
        if handle != [0; 20] && usable {
            cleanup.set(true);
            call = call.wrapping_add(1);
            let released = (|| {
                session.send(&request(call, 4, &handle))?;
                let Response::Stub(bytes) = response(&mut session, call, &mut budget)? else {
                    return Err(Error::InvalidResponse);
                };
                if bytes.len() != 24 || bytes[..20] != [0; 20] || bytes[20..] != [0; 4] {
                    return Err(Error::InvalidResponse);
                }
                Ok::<(), Error>(())
            })();
            set(
                &mut row,
                "Cursor cleanup",
                match released {
                    Ok(()) => "Explicit handle free completed on the same association".into(),
                    Err(error) => format!(
                        "Explicit handle free not confirmed: {}; socket closed for association rundown",
                        error.reason()
                    ),
                },
            );
        } else {
            set(
                &mut row,
                "Cursor cleanup",
                if handle == [0; 20] {
                    "No outstanding returned cursor"
                } else {
                    "Association framing unusable; socket closed for server-side cursor rundown"
                }
                .into(),
            );
        }
        Ok::<(), Error>(())
    })();
    if let Err(error) = outcome {
        set(&mut row, "Assessment", error.reason().into());
    }
    row
}
#[cfg(test)]
#[path = "native_msrpc_tests.rs"]
mod tests;
