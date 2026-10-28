// SPDX-License-Identifier: AGPL-3.0-only
//! DB2 Administration Server identity advertisements on the selected TCP peer.
//!
//! One pinned cancellable connection sends a single publicly framed DB2DAS header
//! with a minimal typed inquiry. Only header magic, endianness marker, bounded data
//! length and allowlisted printable profile keywords are retained. Opaque multi-step
//! Control Center export blobs are not replayed. No credentials, writes or returned-
//! address follow-up.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-db2-das-info";
const TITLE: &str = "DB2 DAS info";
const DAS_HEADER_LEN: usize = 41;
const MAX_DATA: usize = 8192;
const RECOMMENDATION: &str = "Restrict unintended DB2 Administration Server exposure and independently verify identity, version and access policy";

/// Publicly documented DAS header prefix and a minimal typed inquiry body.
fn inquiry() -> Vec<u8> {
    // Header: zeros + "DB2DAS" + six spaces + fixed control words + magic 0x01 + LE length.
    let data = [0u8; 12];
    let mut packet = Vec::with_capacity(DAS_HEADER_LEN + data.len());
    packet.extend_from_slice(b"\0\0\0\0DB2DAS      ");
    packet.extend_from_slice(&[0x01, 0x04, 0x00, 0x00, 0x00, 0x10, 0x39, 0x7a]);
    packet.extend_from_slice(&[0x00, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    packet.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    packet.push(0x01);
    packet.extend_from_slice(&(data.len() as u16).to_le_bytes());
    packet.extend_from_slice(&[0x00, 0x00]);
    packet.extend_from_slice(&data);
    packet
}

fn endian_little(header: &[u8]) -> bool {
    header.get(22..24) == Some(&[0x39, 0x7a])
}

fn data_length(header: &[u8]) -> Result<usize, Error> {
    if header.len() < DAS_HEADER_LEN || &header[..10] != b"\0\0\0\0DB2DAS" {
        return Err(Error::InvalidResponse);
    }
    let raw = if endian_little(header) {
        u32::from_le_bytes(header[37..41].try_into().unwrap())
    } else {
        u32::from_be_bytes(header[37..41].try_into().unwrap())
    };
    let length = raw as usize;
    if length == 0 || length > MAX_DATA {
        return Err(Error::InvalidResponse);
    }
    Ok(length)
}

fn printable_line(line: &str) -> bool {
    !line.is_empty()
        && line.len() <= 256
        && line
            .bytes()
            .all(|b| b.is_ascii_graphic() || b == b' ' || b == b'\t')
}

/// Retain only allowlisted profile advertisements from a DAS data block.
pub fn profile_advertisements(data: &[u8]) -> Result<Vec<String>, Error> {
    if data.len() > MAX_DATA {
        return Err(Error::ByteLimit);
    }
    let text = std::str::from_utf8(data).map_err(|_| Error::InvalidResponse)?;
    if text.contains('\0') {
        return Err(Error::InvalidResponse);
    }
    let mut ads = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if !printable_line(line) {
            continue;
        }
        let key = line.split_once('=').map(|(k, _)| k).unwrap_or(line);
        if matches!(
            key,
            "Application"
                | "Platform"
                | "File_Content"
                | "File_Type"
                | "File_Format_Version"
                | "DB2System"
                | "ServerType"
                | "NodeType"
                | "DB2Comm"
                | "Authentication"
                | "PortNumber"
                | "ServiceName"
                | "DBAlias"
                | "DBName"
                | "Dir_entry_type"
        ) && ads.len() < 32
        {
            ads.push(line.to_owned());
        }
    }
    Ok(ads)
}

fn parse_response(bytes: &[u8]) -> Result<(bool, Vec<String>), Error> {
    if bytes.len() < DAS_HEADER_LEN {
        return Err(Error::InvalidResponse);
    }
    let length = data_length(&bytes[..DAS_HEADER_LEN])?;
    if bytes.len() < DAS_HEADER_LEN + length || bytes.len() > DAS_HEADER_LEN + MAX_DATA {
        return Err(Error::InvalidResponse);
    }
    let data = &bytes[DAS_HEADER_LEN..DAS_HEADER_LEN + length];
    let ads = profile_advertisements(data)?;
    Ok((endian_little(&bytes[..DAS_HEADER_LEN]), ads))
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "DB2 DAS identity was not assessed: {reason}. No credential, write, opaque Control Center export replay or returned-address follow-up was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn observed(little: bool, ads: Vec<String>) -> ResultRow {
    let mut details = BTreeMap::from([(
        "DAS header endianness".into(),
        vec![if little {
            "little-endian data length".into()
        } else {
            "big-endian data length".into()
        }],
    )]);
    if !ads.is_empty() {
        details.insert("Allowlisted profile advertisements".into(), ads);
    }
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: "One pinned cancellable TCP connection to the selected peer sent a single publicly framed DB2DAS header with a 12-byte typed inquiry. A complete response required the DB2DAS magic, documented endianness marker and a bounded data length. Only allowlisted printable profile keywords were retained; other bytes, cookies and host addresses were discarded. Advertisements are unverified self-declarations, not installed-product, patch or vulnerability proof. No credentials, writes or returned-address follow-up.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<(bool, Vec<String>), Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&inquiry())?;
    let header = session.exact(DAS_HEADER_LEN)?;
    let length = data_length(&header)?;
    let data = session.exact(length)?;
    let mut bytes = header;
    bytes.extend(data);
    parse_response(&bytes)
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed(
            "the selected endpoint requires TLS and no DAS probe was sent",
        )];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    let port = endpoint.address.port();
    if port == 0 {
        return vec![unassessed(
            "host-scoped endpoint has port 0; DB2 DAS requires a selected TCP peer (typically 523)",
        )];
    }
    if port != 523 {
        return vec![unassessed(
            "this probe is limited to the canonical DB2 DAS TCP port 523 and sent no packet",
        )];
    }
    match exchange(endpoint, timeout, active) {
        Ok((little, ads)) => vec![observed(little, ads)],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_db2_das_tests.rs"]
mod tests;
