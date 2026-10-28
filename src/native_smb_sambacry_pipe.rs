// SPDX-License-Identifier: AGPL-3.0-only
//! Credential-free SMB1 SambaCry slash-in-pipe name indicator (CVE-2017-7494 associated).
//!
//! After NEGOTIATE / NULL SESSION_SETUP / IPC$ TREE_CONNECT on direct TCP/445, one
//! `SMB_COM_NT_CREATE_ANDX` opens `\PIPE\/cumo_sambacry_probe`. Slash acceptance
//! (OBJECT_NAME_NOT_FOUND or unexpected success) is a qualified unpatched-class
//! indicator. No shared-library upload, write, load, shell or credential operation.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-smb-sambacry-pipe";
const TITLE: &str = "SMB1 slash-pipe SambaCry precondition";
const RECOMMENDATION: &str = "Independently verify Samba patch state for CVE-2017-7494, disable writable shares used for library upload, and consider `nt pipe support = no` where appropriate. A pipe-name status is a qualified indicator, not confirmed remote code execution.";
const PIPE_NAME: &str = "\\PIPE\\/cumo_sambacry_probe";

const SMB1_MAGIC: &[u8] = &[0xff, b'S', b'M', b'B'];
const SMB_HEADER: usize = 32;
const MAX_SMB: usize = 16384;
const NEGOTIATE: u8 = 0x72;
const SESSION_SETUP: u8 = 0x73;
const TREE_CONNECT: u8 = 0x75;
const NT_CREATE: u8 = 0xa2;
const CLOSE: u8 = 0x04;
const FLAGS2: u16 = 0x4000 | 0x0040 | 0x0001;

const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
const STATUS_OBJECT_NAME_INVALID: u32 = 0xc000_0033;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const STATUS_INVALID_PARAMETER: u32 = 0xc000_000d;

const RISK_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on the selected TCP/445 endpoint: NEGOTIATE for NT LM 0.12, a NULL SESSION_SETUP with no username, password or security blob, a TREE_CONNECT to IPC$, and one SMB_COM_NT_CREATE_ANDX for \\PIPE\\/cumo_sambacry_probe. The NT_CREATE reply carried STATUS_OBJECT_NAME_NOT_FOUND or an unexpected successful open, the documented unpatched-class signal that a slash was accepted into the named-pipe namespace. Detection only: no shared library was uploaded, written or loaded; no shell, credential, NTLM exchange or returned-target connection was attempted. A positive result is a qualified CVE-2017-7494-associated precondition indicator and still requires independent patch verification.";

const PATCHED_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on the selected TCP/445 endpoint completed NEGOTIATE, NULL SESSION_SETUP, IPC$ TREE_CONNECT and one SMB_COM_NT_CREATE_ANDX for \\PIPE\\/cumo_sambacry_probe. The NT_CREATE reply carried a patched/rejected-class status (OBJECT_NAME_INVALID, ACCESS_DENIED or INVALID_PARAMETER). This is an observation that the unpatched slash-acceptance signal was not returned; it does not prove complete CVE-2017-7494 remediation or absence of writable shares. No shared library upload, write, load, credential or shell operation was attempted.";

fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}

fn dword(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}

fn header(command: u8, tid: u16, uid: u16, mid: u16) -> Vec<u8> {
    let mut packet = vec![0; SMB_HEADER];
    packet[..4].copy_from_slice(SMB1_MAGIC);
    packet[4] = command;
    packet[9] = 0x18;
    packet[10..12].copy_from_slice(&FLAGS2.to_le_bytes());
    packet[24..26].copy_from_slice(&tid.to_le_bytes());
    packet[26..28].copy_from_slice(&1u16.to_le_bytes());
    packet[28..30].copy_from_slice(&uid.to_le_bytes());
    packet[30..32].copy_from_slice(&mid.to_le_bytes());
    packet
}

fn framed(payload: Vec<u8>) -> Result<Vec<u8>, Error> {
    if payload.len() > MAX_SMB {
        return Err(Error::ByteLimit);
    }
    let mut framed = (payload.len() as u32).to_be_bytes().to_vec();
    framed.extend(payload);
    Ok(framed)
}

fn negotiate_request() -> Vec<u8> {
    let mut packet = header(NEGOTIATE, 0, 0, 1);
    packet.push(0);
    let mut dialects = vec![0x02];
    dialects.extend_from_slice(b"NT LM 0.12");
    dialects.push(0);
    packet.extend((dialects.len() as u16).to_le_bytes());
    packet.extend(dialects);
    packet
}

fn session_setup_request() -> Vec<u8> {
    let mut packet = header(SESSION_SETUP, 0, 0, 1);
    packet.push(13);
    packet.extend([
        0xff, 0x00, 0x00, 0x00, 0xff, 0xff, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x50, 0x00, 0x00, 0x00,
    ]);
    packet.extend([0x04, 0x00]);
    packet.extend([0, 0, 0, 0]);
    packet
}

fn tree_connect_request(server: &str) -> Result<Vec<u8>, Error> {
    let separator = char::from(92);
    let path = format!("{separator}{separator}{server}{separator}IPC$");
    let mut data = path.into_bytes();
    data.push(0);
    data.extend_from_slice(b"?????");
    data.push(0);
    if data.len() > u16::MAX as usize {
        return Err(Error::ByteLimit);
    }
    let mut packet = header(TREE_CONNECT, 0, 0, 1);
    packet.push(4);
    packet.extend([0xff, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    packet.extend((data.len() as u16).to_le_bytes());
    packet.extend(data);
    Ok(packet)
}

fn nt_create_request(tid: u16, uid: u16, pipe: &str) -> Result<Vec<u8>, Error> {
    let mut name = pipe.as_bytes().to_vec();
    name.push(0);
    if name.len() > u16::MAX as usize {
        return Err(Error::ByteLimit);
    }
    let mut packet = header(NT_CREATE, tid, uid, 1);
    packet.push(24);
    packet.push(0xff);
    packet.push(0);
    packet.extend(0u16.to_le_bytes());
    packet.push(0);
    packet.extend((name.len() as u16).to_le_bytes());
    packet.extend(0u32.to_le_bytes());
    packet.extend(0u32.to_le_bytes());
    packet.extend(0x0200_0000u32.to_le_bytes());
    packet.extend(0u64.to_le_bytes());
    packet.extend(0u32.to_le_bytes());
    packet.extend(3u32.to_le_bytes());
    packet.extend(1u32.to_le_bytes());
    packet.extend(0x0000_0040u32.to_le_bytes());
    packet.extend(2u32.to_le_bytes());
    packet.push(0);
    packet.extend((name.len() as u16).to_le_bytes());
    packet.extend(name);
    Ok(packet)
}

fn close_request(tid: u16, uid: u16, fid: u16) -> Vec<u8> {
    let mut packet = header(CLOSE, tid, uid, 1);
    packet.push(3);
    packet.extend(fid.to_le_bytes());
    packet.extend(0xffff_ffffu32.to_le_bytes());
    packet.extend(0u16.to_le_bytes());
    packet
}

fn read_message(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let header = session.exact(4)?;
    if header[0] != 0 {
        return Err(Error::InvalidResponse);
    }
    let size = u32::from_be_bytes(header.try_into().map_err(|_| Error::InvalidResponse)?) as usize;
    if size < SMB_HEADER {
        return Err(Error::InvalidResponse);
    }
    if size > MAX_SMB {
        return Err(Error::ByteLimit);
    }
    session.exact(size)
}

fn status_header(packet: &[u8], command: u8) -> Result<u32, Error> {
    if packet.len() < SMB_HEADER
        || packet.get(..4) != Some(SMB1_MAGIC)
        || packet[4] != command
        || packet[9] & 0x80 == 0
    {
        return Err(Error::InvalidResponse);
    }
    dword(packet, 5)
}

fn accepted_negotiate(packet: &[u8]) -> Result<u32, Error> {
    let status = status_header(packet, NEGOTIATE)?;
    if status != 0 {
        return Ok(status);
    }
    if packet.len() < 69 || *packet.get(32).ok_or(Error::InvalidResponse)? != 17 {
        return Err(Error::InvalidResponse);
    }
    if word(packet, 33)? != 0 {
        return Err(Error::InvalidResponse);
    }
    let byte_count = usize::from(word(packet, 67)?);
    if packet.len() != 69 + byte_count {
        return Err(Error::InvalidResponse);
    }
    Ok(0)
}

fn nt_create_outcome(packet: &[u8]) -> Result<(u32, Option<u16>), Error> {
    let status = status_header(packet, NT_CREATE)?;
    if status != 0 {
        return Ok((status, None));
    }
    if packet.len() < SMB_HEADER + 8 || packet[32] < 34 {
        return Err(Error::InvalidResponse);
    }
    Ok((0, Some(word(packet, SMB_HEADER + 6)?)))
}

enum Reply {
    Risk { status: u32, opened: bool },
    Patched { status: u32 },
    Other { status: u32 },
}

enum Failure {
    Wire(Error),
    Refused(String),
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Wire(error)
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Reply, Failure> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;

    session.send(&framed(negotiate_request())?)?;
    let status = accepted_negotiate(&read_message(&mut session)?)?;
    if status != 0 {
        return Err(Failure::Refused(format!(
            "SMB1 negotiation returned status 0x{status:08x}; no session, tree or NT_CREATE probe was sent"
        )));
    }

    session.send(&framed(session_setup_request())?)?;
    let packet = read_message(&mut session)?;
    let status = status_header(&packet, SESSION_SETUP)?;
    if status != 0 {
        return Err(Failure::Refused(format!(
            "the credential-free NULL SMB1 session setup was refused with status 0x{status:08x}; no tree or NT_CREATE probe was sent"
        )));
    }
    let uid = word(&packet, 28)?;

    session.send(&framed(tree_connect_request(
        &endpoint.address.ip().to_string(),
    )?)?)?;
    let packet = read_message(&mut session)?;
    let status = status_header(&packet, TREE_CONNECT)?;
    if status != 0 {
        return Err(Failure::Refused(format!(
            "the IPC$ tree connect was refused with status 0x{status:08x}; no NT_CREATE probe was sent"
        )));
    }
    let tid = word(&packet, 24)?;
    if tid == 0 {
        return Err(Failure::Refused(
            "the IPC$ tree connect returned no tree identifier; no NT_CREATE probe was sent".into(),
        ));
    }

    session.send(&framed(nt_create_request(tid, uid, PIPE_NAME)?)?)?;
    let packet = read_message(&mut session)?;
    let (status, fid) = nt_create_outcome(&packet)?;
    if let Some(fid) = fid {
        let _ = session.send(&framed(close_request(tid, uid, fid))?);
        let _ = read_message(&mut session);
        return Ok(Reply::Risk {
            status: 0,
            opened: true,
        });
    }
    Ok(match status {
        STATUS_OBJECT_NAME_NOT_FOUND => Reply::Risk {
            status,
            opened: false,
        },
        STATUS_OBJECT_NAME_INVALID | STATUS_ACCESS_DENIED | STATUS_INVALID_PARAMETER => {
            Reply::Patched { status }
        }
        other => Reply::Other { status: other },
    })
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "SambaCry slash-pipe precondition was not assessed: {reason}. No shared library upload, write, load, shell, credential, NTLM, file or returned-target connection was attempted; this outcome does not prove the host is patched"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn risk(status: u32, opened: bool) -> ResultRow {
    let detail = if opened {
        "0x00000000 unexpected open of slash pipe path; FID closed immediately without read/write/load"
            .into()
    } else {
        format!(
            "0x{status:08x} STATUS_OBJECT_NAME_NOT_FOUND (qualified unpatched slash-acceptance signal)"
        )
    };
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([
            ("NT_CREATE status".into(), vec![detail]),
            (
                "Probe scope".into(),
                vec![
                    "One TCP/445 connection; NEGOTIATE, NULL SESSION_SETUP, IPC$ TREE_CONNECT and one slash-pipe NT_CREATE; no credentials, shared-library upload, write or load"
                        .into(),
                ],
            ),
        ]),
    }
}

fn patched(status: u32) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: PATCHED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([(
            "NT_CREATE status".into(),
            vec![format!(
                "0x{status:08x}; patched/rejected-class response without slash-acceptance OBJECT_NAME_NOT_FOUND"
            )],
        )]),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed(
            "no SMB probe was sent because the selected endpoint requires TLS",
        )];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed(
            "no SMB probe was sent because the selected endpoint is not a unicast address",
        )];
    }
    if endpoint.address.port() != 445 {
        return vec![unassessed(
            "this probe is limited to direct SMB framing on TCP/445 and sent no packet",
        )];
    }
    match exchange(endpoint, timeout, active) {
        Ok(Reply::Risk { status, opened }) => vec![risk(status, opened)],
        Ok(Reply::Patched { status }) => vec![patched(status)],
        Ok(Reply::Other { status }) => vec![unassessed(&format!(
            "NT_CREATE reply status 0x{status:08x} is neither the unpatched nor a patched-class signal"
        ))],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    }
}

#[cfg(test)]
#[path = "native_smb_sambacry_pipe_tests.rs"]
mod tests;
