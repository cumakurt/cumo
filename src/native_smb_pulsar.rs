// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded, credential-free SMB1 Double Pulsar presence probe; detection only.
//!
//! The documented detector sends a `SMB_COM_TRANSACTION2`/`SESSION_SETUP` ping
//! with MultiplexID 65 after a NULL session and an `IPC$` tree connect. Normal
//! servers answer with the request MultiplexID and `NOT_IMPLEMENTED`; a host
//! carrying the Double Pulsar implant answers with MultiplexID 81 (0x51).
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-smb-double-pulsar-backdoor";
const TITLE: &str = "Double Pulsar SMB backdoor presence";
const RECOMMENDATION: &str = "Treat a positive result as a compromise indicator: isolate the host, preserve evidence and perform independent forensic validation. A negative result does not prove the implant is absent.";

/// SMB1 protocol signature. Kept as bytes so the wire value is explicit.
const SMB1_MAGIC: &[u8] = &[0xff, b'S', b'M', b'B'];
const SMB_HEADER: usize = 32;
const MAX_SMB: usize = 16384;
const NEGOTIATE: u8 = 0x72;
const SESSION_SETUP: u8 = 0x73;
const TREE_CONNECT: u8 = 0x75;
const TRANSACTION2: u8 = 0x32;
/// The detector multiplex ID. The implant answers with `RESPONSE_MID`.
const REQUEST_MID: u16 = 65;
const RESPONSE_MID: u16 = 81;
const TRANS2_SESSION_SETUP: u16 = 0x000e;
/// Twelve NUL parameter bytes are the documented Double Pulsar ping payload.
const PING_PARAMETERS: usize = 12;
const TRANS2_PARAMETER_OFFSET: u16 = 68;
const TRANS2_TIMEOUT_MS: u32 = 10_803_622;
/// Response flags combine `SMB_FLAGS2_32BIT_STATUS`, `SMB_FLAGS2_IS_LONG_NAME`
/// and `SMB_FLAGS2_KNOWS_LONG_NAMES`; Unicode and extended security stay off so
/// the exchange remains the classic SMB1 null-session form.
const FLAGS2: u16 = 0x4000 | 0x0040 | 0x0001;

const PROBE_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on the selected endpoint: NEGOTIATE for NT LM 0.12, a NULL SESSION_SETUP with no username, password or security blob, a TREE_CONNECT to IPC$, and one TRANSACTION2 SESSION_SETUP ping carrying MultiplexID 65 and twelve NUL parameter bytes. The reply had SMB1 framing, command TRANSACTION2, the response flag and MultiplexID 81 (0x51), the documented Double Pulsar ping response. Detection only: no exploit, exec, kill, uninstall, shell, payload, file or pipe access, write, credential, NTLM exchange or returned-target connection was attempted. The SMB signature key, architecture, host and packet identifiers are discarded. A positive result is a presence indicator and still requires independent host inspection.";

const NOT_DETECTED_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on the selected endpoint sent NEGOTIATE for NT LM 0.12, a NULL SESSION_SETUP without credentials, a TREE_CONNECT to IPC$, and one TRANSACTION2 SESSION_SETUP ping with MultiplexID 65. The reply did not carry the documented Double Pulsar MultiplexID 81 (0x51). A normal peer echoes the request MultiplexID, so this is a negative presence observation only: denied null sessions, disabled SMB1, filtering, alternate transports, non-responsive peers and other implants remain unassessed, and absence of the signal does not prove the backdoor is absent. No exploit, shell, payload, credential, NTLM, file or write operation was attempted.";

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
    // Canonicalised and case-insensitive paths, as emitted by the reference client.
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
    packet.push(0); // No NEGOTIATE parameter words.
    let mut dialects = vec![0x02];
    dialects.extend_from_slice(b"NT LM 0.12");
    dialects.push(0);
    packet.extend((dialects.len() as u16).to_le_bytes());
    packet.extend(dialects);
    packet
}

/// A classic non-extended null-session request: both password lengths are zero,
/// capabilities are bounded, and the four empty strings carry no account data.
fn session_setup_request() -> Vec<u8> {
    let mut packet = header(SESSION_SETUP, 0, 0, 1);
    packet.push(13);
    packet.extend([
        0xff, 0x00, // AndXCommand: none; AndXReserved
        0x00, 0x00, // AndXOffset
        0xff, 0xff, // MaxBufferSize
        0x01, 0x00, // MaxMpxCount
        0x01, 0x00, // VCNumber
        0x00, 0x00, 0x00, 0x00, // SessionKey
        0x00, 0x00, // ANSI password length
        0x00, 0x00, // Unicode password length
        0x00, 0x00, 0x00, 0x00, // Reserved
        0x50, 0x00, 0x00, 0x00, // Capabilities
    ]);
    packet.extend([0x04, 0x00]); // ByteCount: four empty strings.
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
    packet.extend([
        0xff, 0x00, // AndXCommand: none; AndXReserved
        0x00, 0x00, // AndXOffset
        0x00, 0x00, // Flags
        0x00, 0x00, // Share password length
    ]);
    packet.extend((data.len() as u16).to_le_bytes());
    packet.extend(data);
    Ok(packet)
}

fn transaction2_request(tid: u16, uid: u16) -> Vec<u8> {
    let mut packet = header(TRANSACTION2, tid, uid, REQUEST_MID);
    packet.push(15);
    packet.extend((PING_PARAMETERS as u16).to_le_bytes());
    packet.extend(0u16.to_le_bytes()); // Total data count.
    packet.extend(0x000au16.to_le_bytes()); // Max parameter count.
    packet.extend(0x3984u16.to_le_bytes()); // Max data count.
    packet.push(0); // Max setup count.
    packet.push(0); // Reserved.
    packet.extend(0u16.to_le_bytes()); // Flags: two-way transaction.
    packet.extend(TRANS2_TIMEOUT_MS.to_le_bytes());
    packet.extend(0u16.to_le_bytes()); // Reserved.
    packet.extend((PING_PARAMETERS as u16).to_le_bytes());
    packet.extend(TRANS2_PARAMETER_OFFSET.to_le_bytes());
    packet.extend(0u16.to_le_bytes()); // Data count.
    packet.extend(0u16.to_le_bytes()); // Data offset.
    packet.push(1); // Setup count: one subcommand word.
    packet.push(0); // Reserved.
    packet.extend(TRANS2_SESSION_SETUP.to_le_bytes());
    packet.extend((3 + PING_PARAMETERS as u16).to_le_bytes());
    packet.extend([0u8; 3]); // Pad so parameters start on a four-byte boundary.
    packet.extend([0u8; PING_PARAMETERS]);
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

/// Require an SMB1 header, the correlated command and the response flag.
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

/// Accept only the single offered dialect and a complete bounded response.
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
    Detected,
    NotDetected { multiplex_id: u16, status: u32 },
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
            "SMB1 negotiation returned status 0x{status:08x}; no session, tree or backdoor probe was sent"
        )));
    }

    session.send(&framed(session_setup_request())?)?;
    let packet = read_message(&mut session)?;
    let status = status_header(&packet, SESSION_SETUP)?;
    if status != 0 {
        return Err(Failure::Refused(format!(
            "the credential-free NULL SMB1 session setup was refused with status 0x{status:08x}; no tree, file or backdoor probe was sent"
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
            "the IPC$ tree connect was refused with status 0x{status:08x}; no file, share or backdoor probe was sent"
        )));
    }
    let tid = word(&packet, 24)?;
    if tid == 0 {
        return Err(Failure::Refused(
            "the IPC$ tree connect returned no tree identifier; no backdoor probe was sent".into(),
        ));
    }

    session.send(&framed(transaction2_request(tid, uid))?)?;
    let packet = read_message(&mut session)?;
    let status = status_header(&packet, TRANSACTION2)?;
    let multiplex_id = word(&packet, 30)?;
    if multiplex_id == RESPONSE_MID {
        Ok(Reply::Detected)
    } else {
        Ok(Reply::NotDetected {
            multiplex_id,
            status,
        })
    }
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Double Pulsar presence was not assessed: {reason}. No exploit, shell, exec, kill, uninstall, payload, credential, NTLM, file, pipe or write operation and no returned-target connection was attempted; this outcome does not prove the implant is absent or that SMB is secure"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn detected() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        evidence: PROBE_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([
            (
                "Detection signal".into(),
                vec![
                    "Transaction2 reply MultiplexID 0x51 (81), the documented Double Pulsar ping response; the request used 0x41 (65)".into(),
                ],
            ),
            (
                "Probe scope".into(),
                vec![
                    "One TCP connection; NEGOTIATE, NULL SESSION_SETUP, IPC$ TREE_CONNECT and one TRANSACTION2 ping; no credentials, file, pipe, payload or write".into(),
                ],
            ),
        ]),
    }
}

fn not_detected(multiplex_id: u16, status: u32) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: NOT_DETECTED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([(
            "Observed response".into(),
            vec![format!(
                "MultiplexID 0x{multiplex_id:02x} with status 0x{status:08x} does not match the documented 0x51 Double Pulsar delta"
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
    if endpoint.address.port() == 139 {
        return vec![unassessed(
            "the selected endpoint is the NetBIOS session service on TCP/139; this probe is limited to direct SMB framing and sent no packet",
        )];
    }
    match exchange(endpoint, timeout, active) {
        Ok(Reply::Detected) => vec![detected()],
        Ok(Reply::NotDetected {
            multiplex_id,
            status,
        }) => vec![not_detected(multiplex_id, status)],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    }
}

#[cfg(test)]
#[path = "native_smb_pulsar_tests.rs"]
mod tests;
