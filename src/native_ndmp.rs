// SPDX-License-Identifier: AGPL-3.0-only
//! NDMPv4 connection, host/server and read-only filesystem capacity metadata.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
struct Xdr<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Xdr<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(size).ok_or(Error::ByteLimit)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(value)
    }
    fn int(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ))
    }
    fn string(&mut self, limit: usize) -> Result<String, Error> {
        let size = self.int()? as usize;
        if size > limit {
            return Err(Error::ByteLimit);
        }
        let bytes = self.take(size)?;
        let padding = self.take((4 - size % 4) % 4)?;
        if padding.iter().any(|b| *b != 0) {
            return Err(Error::InvalidResponse);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
        if text.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        Ok(text.into())
    }
    fn done(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
fn record(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    for _ in 0..8 {
        let header = u32::from_be_bytes(
            session
                .exact(4)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        );
        let size = (header & 0x7fffffff) as usize;
        if size == 0 || size > 16384usize.saturating_sub(bytes.len()) {
            return Err(Error::ByteLimit);
        }
        bytes.extend(session.exact(size)?);
        if header & 0x80000000 != 0 {
            if bytes.len() < 24 {
                return Err(Error::InvalidResponse);
            }
            return Ok(bytes);
        }
    }
    Err(Error::ByteLimit)
}
fn request(
    session: &mut Session<'_>,
    sequence: u32,
    message: u32,
    body: &[u8],
) -> Result<(), Error> {
    let mut payload = Vec::new();
    let timestamp = u32::try_from(crate::store::now()).map_err(|_| Error::InvalidResponse)?;
    for value in [sequence, timestamp, 0, message, 0, 0] {
        payload.extend(value.to_be_bytes());
    }
    payload.extend(body);
    let mut frame = ((payload.len() as u32) | 0x80000000).to_be_bytes().to_vec();
    frame.extend(payload);
    session.send(&frame)
}
struct Header<'a> {
    kind: u32,
    message: u32,
    reply_sequence: u32,
    error: u32,
    body: &'a [u8],
}
fn header(bytes: &[u8]) -> Result<Header<'_>, Error> {
    let mut cursor = Xdr { bytes, at: 0 };
    let _sequence = cursor.int()?;
    let _timestamp = cursor.int()?;
    let kind = cursor.int()?;
    let message = cursor.int()?;
    let reply_sequence = cursor.int()?;
    let error = cursor.int()?;
    if kind > 1 {
        return Err(Error::InvalidResponse);
    }
    Ok(Header {
        kind,
        message,
        reply_sequence,
        error,
        body: cursor.take(bytes.len() - 24)?,
    })
}
// Header errors are separate from the operation's XDR error field.
fn exchange(
    session: &mut Session<'_>,
    sequence: u32,
    message: u32,
    body: &[u8],
) -> Result<(u32, Vec<u8>), Error> {
    request(session, sequence, message, body)?;
    let bytes = record(session)?;
    let header = header(&bytes)?;
    if header.kind != 1 || header.message != message || header.reply_sequence != sequence {
        return Err(Error::InvalidResponse);
    }
    Ok((header.error, header.body.to_vec()))
}
fn notify(bytes: &[u8]) -> Result<(), Error> {
    let header = header(bytes)?;
    if header.kind != 0
        || header.message != 0x502
        || header.reply_sequence != 0
        || header.error != 0
    {
        return Err(Error::InvalidResponse);
    }
    let mut cursor = Xdr {
        bytes: header.body,
        at: 0,
    };
    if cursor.int()? != 0 || cursor.int()? != 4 {
        return Err(Error::InvalidResponse);
    }
    let _reason = cursor.string(4096)?;
    cursor.done()
}
pub(crate) fn recognizes(bytes: &[u8]) -> bool {
    let mut cursor = 0;
    let mut record = Vec::new();
    for _ in 0..8 {
        let Some(header) = bytes.get(cursor..cursor + 4) else {
            return false;
        };
        let Ok(header) = header.try_into().map(u32::from_be_bytes) else {
            return false;
        };
        cursor += 4;
        let size = (header & 0x7fffffff) as usize;
        if size == 0 || size > 16384usize.saturating_sub(record.len()) {
            return false;
        }
        let Some(body) = bytes.get(cursor..cursor + size) else {
            return false;
        };
        record.extend_from_slice(body);
        cursor += size;
        if header & 0x80000000 != 0 {
            return notify(&record).is_ok();
        }
    }
    false
}
fn metadata(message: u32, body: &[u8]) -> Result<(u32, BTreeMap<String, Vec<String>>), Error> {
    let mut cursor = Xdr { bytes: body, at: 0 };
    let error = cursor.int()?;
    if error != 0 {
        return Ok((error, BTreeMap::new()));
    } // Any denied response contents are discarded.
    let mut details = BTreeMap::new();
    if message == 0x100 {
        for name in [
            "Host name advertisement",
            "OS type advertisement",
            "OS version advertisement",
        ] {
            let value = cursor.string(380)?;
            if !value.is_empty() {
                details.insert(name.into(), vec![value]);
            }
        }
        let _host_id = cursor.string(4096)?;
    } else if message == 0x108 {
        for name in [
            "Vendor advertisement",
            "Product advertisement",
            "Revision advertisement",
        ] {
            let value = cursor.string(380)?;
            if !value.is_empty() {
                details.insert(name.into(), vec![value]);
            }
        }
        let count = cursor.int()?;
        if count > 16 {
            return Err(Error::ByteLimit);
        }
        let mut types = Vec::new();
        let mut seen = BTreeSet::new();
        for _ in 0..count {
            let kind = cursor.int()?;
            if !seen.insert(kind) {
                return Err(Error::InvalidResponse);
            }
            types.push(format!(
                "{kind}: {} (advertised only)",
                match kind {
                    0 => "None",
                    1 => "Text",
                    2 => "MD5",
                    _ => "unrecognized type",
                }
            ));
        }
        details.insert("Authentication type advertisements".into(), types);
    } else {
        return Err(Error::InvalidResponse);
    }
    cursor.done()?;
    Ok((0, details))
}
fn filesystem_metadata(body: &[u8]) -> Result<ResultRow, Error> {
    let mut cursor = Xdr { bytes: body, at: 0 };
    let error = cursor.int()?;
    let mut row = crate::native_wire::failed(
        "native-ndmp-filesystems",
        "NDMPv4 filesystem capacity advertisements",
        Error::InvalidResponse,
    );
    if error != 0 {
        row.details.insert(
            "Filesystem command error code".into(),
            vec![error.to_string()],
        );
        return Ok(row);
    }
    let count = cursor.int()? as usize;
    if count > 64 {
        return Err(Error::ByteLimit);
    }
    let mut identities = Vec::new();
    let mut capacities = Vec::new();
    let mut omitted = 0;
    let mut environment_count = 0usize;
    for index in 0..count {
        let unsupported = cursor.int()?;
        let kind = cursor.string(128)?;
        let logical = cursor.string(512)?;
        let _physical = cursor.string(4096)?;
        let mut capacity = BTreeMap::from([("index", serde_json::json!(index + 1))]);
        for (bit, name) in [
            "total-bytes",
            "used-bytes",
            "available-bytes",
            "total-inodes",
            "used-inodes",
        ]
        .iter()
        .enumerate()
        {
            let value = (u64::from(cursor.int()?) << 32) | u64::from(cursor.int()?);
            if unsupported & (1 << bit) == 0 {
                capacity.insert(name, serde_json::json!(value));
            }
        }
        let environment = cursor.int()? as usize;
        environment_count = environment_count
            .checked_add(environment)
            .ok_or(Error::ByteLimit)?;
        if environment > 64 || environment_count > 128 {
            return Err(Error::ByteLimit);
        }
        for _ in 0..environment {
            let _name = cursor.string(1024)?;
            let _value = cursor.string(4096)?;
        }
        let status = cursor.string(128)?;
        if index < 16 {
            let identity = serde_json::json!({"index":index + 1,"type":kind,"logical-device":logical,"status":status,"unsupported-mask":unsupported}).to_string();
            if identity.len() <= 512 {
                identities.push(identity);
            } else {
                omitted += 1;
            }
            capacities.push(serde_json::to_string(&capacity).map_err(|_| Error::InvalidResponse)?);
        }
    }
    cursor.done()?;
    row.status = "observed".into();
    row.details = BTreeMap::from([
        ("Filesystem identity advertisements".into(), identities),
        ("Supported capacity advertisements".into(), capacities),
        (
            "Scope and limits".into(),
            vec![format!(
                "{count} returned filesystem records; first 16 capacity records displayed; {omitted} oversized displayed identities omitted; unknown unsupported-mask bits uninterpreted; no current/complete filesystem inventory inferred"
            )],
        ),
    ]);
    row.details.retain(|_, values| !values.is_empty());
    row.evidence = "One correlated NDMPv4 CONFIG_GET_FS_INFO request follows existing host/server metadata on the same pinned connection and original deadline. Complete bounded XDR validates at most 64 records; supported 64-bit byte/inode advertisements honor each defined unsupported bit, without inventing zeroes for unsupported fields. Physical-device paths and all environment names/values are discarded. Numeric denial/failure remains separate and preserves prior completed metadata. Capacity/type/logical-name/status advertisements do not establish actual contents, current availability, effective authorization, OS or a vulnerability. No authentication, file listing/read, mount, tape, backup/recovery, data mover, write or returned-target operation occurs".into();
    row.recommendation = "Review intended backup-network metadata exposure and verify capacity and authorization using trusted administration inventory".into();
    Ok(row)
}
fn filesystems(session: &mut Session<'_>) -> Result<ResultRow, Error> {
    let (error, body) = exchange(session, 4, 0x105, &[])?;
    if error != 0 {
        let mut row = crate::native_wire::failed(
            "native-ndmp-filesystems",
            "NDMPv4 filesystem capacity advertisements",
            Error::InvalidResponse,
        );
        row.details.insert(
            "Filesystem header error code".into(),
            vec![error.to_string()],
        );
        return Ok(row);
    }
    filesystem_metadata(&body)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    extra: &mut Vec<ResultRow>,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    notify(&record(&mut session)?)?;
    let mut details = BTreeMap::from([(
        "Protocol advertisement".into(),
        vec!["NDMP version 4".into()],
    )]);
    let (error, body) = exchange(&mut session, 1, 0x900, &4u32.to_be_bytes())?;
    if error != 0 || body != 0u32.to_be_bytes() {
        return Err(Error::InvalidResponse);
    }
    let mut outcomes = Vec::new();
    let mut assessed = false;
    let mut usable = true;
    for (sequence, message, label) in [
        (2, 0x100, "Host information"),
        (3, 0x108, "Server information"),
    ] {
        let result = (|| {
            let (error, body) = exchange(&mut session, sequence, message, &[])?;
            if error != 0 {
                return Ok((error, BTreeMap::new()));
            }
            metadata(message, &body)
        })();
        match result {
            Ok((0, fields)) => {
                assessed |= !fields.is_empty();
                details.extend(fields);
                outcomes.push(format!("{label}: complete supported response"));
            }
            Ok((code, _)) => outcomes.push(format!(
                "{label}: explicit status {code}; metadata discarded"
            )),
            Err(error) => {
                usable = false;
                outcomes.push(format!(
                    "{label}: {}; remaining requests not sent",
                    error.reason()
                ));
                break;
            }
        }
    }
    details.insert("Metadata assessment".into(), outcomes);
    let filesystem = if usable {
        filesystems(&mut session)
    } else {
        Err(Error::InvalidResponse)
    };
    extra.push(filesystem.unwrap_or_else(|error| {
        crate::native_wire::failed(
            "native-ndmp-filesystems",
            "NDMPv4 filesystem capacity advertisements",
            error,
        )
    }));
    Ok(ResultRow{id:"native-ndmp-version".into(),title:"NDMPv4 host and server advertisements".into(),status:if assessed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned NDMPv4 connection with validated connection-status notification, CONNECT_OPEN and only CONFIG_GET_HOST_INFO/CONFIG_GET_SERVER_INFO. Complete bounded XDR records support at most eight fragments/16 KiB and correlate message and reply sequence; per-command denial/failure remains explicit. Host identifiers, reason/error text and unrelated fields were discarded. Version, OS and authentication types are advertisements, not verified OS, effective access or CVE proof. Filesystem capacity metadata is assessed separately. No authentication, file access, tape, backup, data mover, write or returned-address request was sent".into(),recommendation:"Review intentional NDMP metadata exposure and independently validate identity, authorization and backup-network access".into()})
}
#[cfg(test)]
#[path = "native_ndmp_tests.rs"]
mod tests;
