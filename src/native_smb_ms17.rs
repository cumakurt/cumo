// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded, credential-free SMB1 MS17-010 PeekNamedPipe comparison; detection only.
//!
//! After NEGOTIATE / NULL SESSION_SETUP / IPC$ TREE_CONNECT on direct TCP/445, one
//! `SMB_COM_TRANSACTION` PeekNamedPipe against `\PIPE\` classifies status codes.
//! `STATUS_INSUFF_SERVER_RESOURCES` is a qualified unpatched MS17-010-associated
//! risk indicator only. No exploit, shell, file, write or credential operation.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-smb-ms17-010";
const TITLE: &str = "SMB1 PeekNamedPipe MS17-010 status comparison";
const RECOMMENDATION: &str = "Independently verify SMBv1 exposure and MS17-010 patch state; disable SMBv1 where unused and apply vendor updates. A status code is a qualified indicator, not confirmed RCE or patch inventory.";

const SMB1_MAGIC: &[u8] = &[0xff, b'S', b'M', b'B'];
const SMB_HEADER: usize = 32;
const MAX_SMB: usize = 16384;
const NEGOTIATE: u8 = 0x72;
const SESSION_SETUP: u8 = 0x73;
const TREE_CONNECT: u8 = 0x75;
const TRANSACTION: u8 = 0x25;
const PEEK_NAMED_PIPE: u16 = 0x0023;
const FLAGS2: u16 = 0x4000 | 0x0040 | 0x0001;
const STATUS_INSUFF_SERVER_RESOURCES: u32 = 0xc000_0205;
const STATUS_ACCESS_DENIED: u32 = 0xc000_0022;
const STATUS_INVALID_HANDLE: u32 = 0xc000_0008;

const RISK_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on the selected TCP/445 endpoint: NEGOTIATE for NT LM 0.12, a NULL SESSION_SETUP with no username, password or security blob, a TREE_CONNECT to IPC$, and one SMB_COM_TRANSACTION PeekNamedPipe against \\PIPE\\ with FID 0. The TRANSACTION reply carried status 0xc0000205 (STATUS_INSUFF_SERVER_RESOURCES), the documented unpatched MS17-010-associated signal. Detection only: no exploit, shell, payload, EternalBlue packet, file or write operation, credential, NTLM exchange or returned-target connection was attempted. A positive result is a qualified risk indicator and still requires independent patch verification.";

const PATCHED_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on the selected TCP/445 endpoint completed NEGOTIATE, NULL SESSION_SETUP, IPC$ TREE_CONNECT and one SMB_COM_TRANSACTION PeekNamedPipe against \\PIPE\\. The TRANSACTION reply carried a patched-class status (ACCESS_DENIED or INVALID_HANDLE). This is an observation that the unpatched STATUS_INSUFF_SERVER_RESOURCES signal was not returned; it does not prove complete MS17-010 remediation, SMBv1 disablement or absence of related implants. No exploit, shell, payload, credential or write operation was attempted.";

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

fn transaction_request(tid: u16, uid: u16) -> Vec<u8> {
    let name = b"\\PIPE\\\0";
    let mut packet = header(TRANSACTION, tid, uid, 1);
    packet.push(16); // WordCount: 14 + SetupCount(2)
    packet.extend(0u16.to_le_bytes()); // TotalParameterCount
    packet.extend(0u16.to_le_bytes()); // TotalDataCount
    packet.extend(0xffffu16.to_le_bytes()); // MaxParameterCount
    packet.extend(0xffffu16.to_le_bytes()); // MaxDataCount
    packet.push(0); // MaxSetupCount
    packet.push(0); // Reserved
    packet.extend(0u16.to_le_bytes()); // Flags
    packet.extend(0u32.to_le_bytes()); // Timeout
    packet.extend(0u16.to_le_bytes()); // Reserved
    packet.extend(0u16.to_le_bytes()); // ParameterCount
    packet.extend(74u16.to_le_bytes()); // ParameterOffset
    packet.extend(0u16.to_le_bytes()); // DataCount
    packet.extend(74u16.to_le_bytes()); // DataOffset
    packet.push(2); // SetupCount
    packet.push(0); // Reserved
    packet.extend(PEEK_NAMED_PIPE.to_le_bytes());
    packet.extend(0u16.to_le_bytes()); // FID 0
    packet.extend((name.len() as u16).to_le_bytes());
    packet.extend_from_slice(name);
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

enum Reply {
    Risk,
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
            "SMB1 negotiation returned status 0x{status:08x}; no session, tree or PeekNamedPipe probe was sent"
        )));
    }

    session.send(&framed(session_setup_request())?)?;
    let packet = read_message(&mut session)?;
    let status = status_header(&packet, SESSION_SETUP)?;
    if status != 0 {
        return Err(Failure::Refused(format!(
            "the credential-free NULL SMB1 session setup was refused with status 0x{status:08x}; no tree or PeekNamedPipe probe was sent"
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
            "the IPC$ tree connect was refused with status 0x{status:08x}; no PeekNamedPipe probe was sent"
        )));
    }
    let tid = word(&packet, 24)?;
    if tid == 0 {
        return Err(Failure::Refused(
            "the IPC$ tree connect returned no tree identifier; no PeekNamedPipe probe was sent"
                .into(),
        ));
    }

    session.send(&framed(transaction_request(tid, uid))?)?;
    let packet = read_message(&mut session)?;
    let status = status_header(&packet, TRANSACTION)?;
    Ok(match status {
        STATUS_INSUFF_SERVER_RESOURCES => Reply::Risk,
        STATUS_ACCESS_DENIED | STATUS_INVALID_HANDLE => Reply::Patched { status },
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
            "MS17-010 PeekNamedPipe comparison was not assessed: {reason}. No exploit, shell, EternalBlue payload, credential, NTLM, file, pipe write or returned-target connection was attempted; this outcome does not prove the host is patched or that SMBv1 is absent"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn risk() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([
            (
                "Transaction status".into(),
                vec!["0xc0000205 STATUS_INSUFF_SERVER_RESOURCES (qualified unpatched MS17-010-associated signal)".into()],
            ),
            (
                "Probe scope".into(),
                vec![
                    "One TCP/445 connection; NEGOTIATE, NULL SESSION_SETUP, IPC$ TREE_CONNECT and one PeekNamedPipe TRANSACTION; no credentials, file, exploit or write".into(),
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
            "Transaction status".into(),
            vec![format!(
                "0x{status:08x}; patched-class response without STATUS_INSUFF_SERVER_RESOURCES"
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
        Ok(Reply::Risk) => vec![risk()],
        Ok(Reply::Patched { status }) => vec![patched(status)],
        Ok(Reply::Other { status }) => vec![unassessed(&format!(
            "TRANSACTION reply status 0x{status:08x} is neither the unpatched nor a patched-class signal"
        ))],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    }
}

#[cfg(test)]
#[path = "native_smb_ms17_tests.rs"]
mod tests;
