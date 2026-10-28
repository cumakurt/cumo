// SPDX-License-Identifier: AGPL-3.0-only
//! Browser / mailslot style SMB enumeration advertisements only.
//!
//! Sends one NetBIOS datagram GetBackupListRequest to UDP/138 aimed at the
//! selected peer's browser mailslot and parses HostAnnouncement /
//! GetBackupListResponse advertisements. No SMB session, RAP pipe, WINREG,
//! SCMR, credentials or write operations.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-smb-mbenum";
const TITLE: &str = "SMB mailslot browser enum";
const RECOMMENDATION: &str = "Restrict unintended browser/mailslot disclosure and independently verify domain membership and host inventory";

/// Browser opcode GetBackupListRequest.
const OP_GET_BACKUP_LIST_REQUEST: u8 = 0x09;
/// Browser opcode GetBackupListResponse.
const OP_GET_BACKUP_LIST_RESPONSE: u8 = 0x0a;
/// Browser opcode HostAnnouncement.
const OP_HOST_ANNOUNCEMENT: u8 = 0x01;

fn encode_netbios_name(name: &str, suffix: u8) -> [u8; 34] {
    let mut padded = [b' '; 16];
    let bytes = name.as_bytes();
    let len = bytes.len().min(15);
    padded[..len].copy_from_slice(&bytes[..len]);
    padded[15] = suffix;
    let mut out = [0u8; 34];
    out[0] = 32;
    for (i, byte) in padded.iter().enumerate() {
        out[1 + i * 2] = b'A' + (byte >> 4);
        out[2 + i * 2] = b'A' + (byte & 0x0f);
    }
    out[33] = 0;
    out
}

/// Build a NetBIOS datagram carrying a browser GetBackupListRequest to \MAILSLOT\BROWSE.
pub fn build_get_backup_list_request(source_name: &str) -> Result<Vec<u8>, Error> {
    if source_name.is_empty() || source_name.len() > 15 || !source_name.is_ascii() {
        return Err(Error::InvalidResponse);
    }
    let called = encode_netbios_name("*", 0x00);
    let calling = encode_netbios_name(source_name, 0x00);
    // Browser GetBackupListRequest body: opcode, preferred count, token.
    let browser = [OP_GET_BACKUP_LIST_REQUEST, 0x01, 0x11, 0x22, 0x33, 0x44];
    let mailslot = b"\\MAILSLOT\\BROWSE\0";
    // SMB transaction-less mailslot: after NetBIOS datagram header, a minimal
    // mailslot write shape used by browser announcements (opcode stream).
    let mut payload = Vec::new();
    payload.extend_from_slice(mailslot);
    payload.extend_from_slice(&browser);

    let mut packet = Vec::with_capacity(82 + payload.len());
    // NetBIOS datagram header (direct unique datagram).
    packet.push(0x11); // type: direct unique
    packet.push(0x02); // flags: first + more=0, node type B
    packet.extend(0x0001u16.to_be_bytes()); // id
    packet.extend([0, 0, 0, 0]); // source IP filled by stack; zeros ok for fixture
    packet.extend(0u16.to_be_bytes()); // source port
    let length = (called.len() + calling.len() + payload.len()) as u16;
    packet.extend(length.to_be_bytes());
    packet.extend(0u16.to_be_bytes()); // packet offset
    packet.extend_from_slice(&called);
    packet.extend_from_slice(&calling);
    packet.extend_from_slice(&payload);
    Ok(packet)
}

fn read_c_string(bytes: &[u8]) -> Result<(&str, usize), Error> {
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or(Error::InvalidResponse)?;
    if end == 0 || end > 15 {
        return Err(Error::InvalidResponse);
    }
    let name = std::str::from_utf8(&bytes[..end]).map_err(|_| Error::InvalidResponse)?;
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    {
        return Err(Error::InvalidResponse);
    }
    Ok((name, end + 1))
}

/// Parse browser HostAnnouncement or GetBackupListResponse advertisements.
pub fn parse_browser_advertisement(bytes: &[u8]) -> Result<Vec<String>, Error> {
    if bytes.is_empty() || bytes.len() > 1024 {
        return Err(Error::InvalidResponse);
    }
    // Locate browser opcode after optional mailslot path (`\MAILSLOT\BROWSE`).
    const MAIL: &[u8] = b"\\MAILSLOT\\BROWSE";
    let body = if let Some(at) = bytes.windows(MAIL.len()).position(|w| w == MAIL) {
        let start = at + MAIL.len();
        if start < bytes.len() && bytes[start] == 0 {
            &bytes[start + 1..]
        } else {
            &bytes[start..]
        }
    } else {
        bytes
    };
    if body.is_empty() {
        return Err(Error::InvalidResponse);
    }
    match body[0] {
        OP_HOST_ANNOUNCEMENT => {
            // MS-BRWS HostAnnouncement: opcode, update, period(4), name(16),
            // version(2), server_type(4).
            if body.len() < 28 {
                return Err(Error::InvalidResponse);
            }
            let name_bytes = &body[6..22];
            let end = name_bytes
                .iter()
                .position(|&b| b == 0 || b == b' ')
                .unwrap_or(15);
            if end == 0 || end > 15 {
                return Err(Error::InvalidResponse);
            }
            let name =
                std::str::from_utf8(&name_bytes[..end]).map_err(|_| Error::InvalidResponse)?;
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
            {
                return Err(Error::InvalidResponse);
            }
            let server_type = u32::from_le_bytes(body[24..28].try_into().unwrap());
            Ok(vec![format!(
                "host_announcement name={name}; server_type=0x{server_type:08x}"
            )])
        }
        OP_GET_BACKUP_LIST_RESPONSE => {
            if body.len() < 6 {
                return Err(Error::InvalidResponse);
            }
            let count = body[1] as usize;
            if count == 0 || count > 32 {
                return Err(Error::InvalidResponse);
            }
            let mut at = 6; // opcode + count + 4-byte token
            let mut names = Vec::new();
            for _ in 0..count {
                if at >= body.len() {
                    return Err(Error::InvalidResponse);
                }
                let (name, consumed) = read_c_string(&body[at..])?;
                names.push(format!("backup_browser={name}"));
                at += consumed;
            }
            Ok(names)
        }
        _ => Err(Error::InvalidResponse),
    }
}

/// Extract browser payload from a NetBIOS datagram reply.
pub fn parse_datagram_browser(bytes: &[u8]) -> Result<Vec<String>, Error> {
    if bytes.len() < 82 || ![0x10, 0x11, 0x12].contains(&bytes[0]) {
        // Also accept bare browser payloads in fixtures.
        return parse_browser_advertisement(bytes);
    }
    // Skip 14-byte header + two 34-byte names.
    if bytes.len() < 14 + 68 {
        return Err(Error::InvalidResponse);
    }
    parse_browser_advertisement(&bytes[14 + 68..])
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "SMB browser/mailslot enumeration was not assessed: {reason}. No SMB session, RAP pipe, WINREG, SCMR, credential or write was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn observed(entries: Vec<String>) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Browser advertisements".into(), entries)]),
        evidence: "One pinned UDP NetBIOS datagram GetBackupListRequest to the selected peer targeting \\\\MAILSLOT\\\\BROWSE. Only HostAnnouncement or GetBackupListResponse advertisements with printable NetBIOS names are retained. Names and server-type bits are unverified browser advertisements, not domain membership or inventory proof. No SMB session, RAP, WINREG, SCMR, credentials or write.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<String>, Error> {
    let mut transport = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    transport.send(&build_get_backup_list_request("CUMO")?)?;
    let reply = transport.receive()?;
    if reply.len() > 1024 {
        return Err(Error::ByteLimit);
    }
    parse_datagram_browser(&reply)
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
            "TLS endpoints are outside browser/mailslot probes",
        )];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    if endpoint.address.is_ipv6() {
        return vec![unassessed(
            "browser/mailslot probing is limited to IPv4 peers",
        )];
    }
    let port = endpoint.address.port();
    if port == 0 {
        return vec![unassessed(
            "host-scoped endpoint has port 0; browser mailslot enum requires selected UDP/138",
        )];
    }
    if port != 138 {
        return vec![unassessed(
            "this probe is limited to NetBIOS datagram UDP/138 and sent no packet",
        )];
    }
    match exchange(endpoint, timeout, active) {
        Ok(entries) if !entries.is_empty() => vec![observed(entries)],
        Ok(_) => vec![unassessed(
            "peer returned no parseable HostAnnouncement or backup-browser advertisement",
        )],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_smb_mbenum_tests.rs"]
mod tests;
