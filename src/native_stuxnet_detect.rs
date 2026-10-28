// SPDX-License-Identifier: AGPL-3.0-only
//! Stuxnet infection indicators via SMB named-pipe RPC; never downloads the executable.
//!
//! Credential-free SMB1 NEGOTIATE / NULL SESSION_SETUP / IPC$ TREE_CONNECT, then
//! NT_CREATE of `\browser` or `\ntsvcs`, DCE bind to the Stuxnet UUID and RPC
//! opnum 0 (GET_VERSION) only. Opnum 4 (GET_EXECUTABLE) is never sent. A
//! correlated version stub is a qualified infection-presence risk indicator.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-stuxnet-detect";
const TITLE: &str = "Stuxnet SMB infection indicator";
const RECOMMENDATION: &str = "Isolate the host and independently verify Stuxnet remediation; this check never downloads the infection executable";

const SMB1_MAGIC: &[u8] = &[0xff, b'S', b'M', b'B'];
const SMB_HEADER: usize = 32;
const MAX_SMB: usize = 16384;
const NEGOTIATE: u8 = 0x72;
const SESSION_SETUP: u8 = 0x73;
const TREE_CONNECT: u8 = 0x75;
const NT_CREATE: u8 = 0xa2;
const READ_ANDX: u8 = 0x2e;
const WRITE_ANDX: u8 = 0x2f;
const CLOSE: u8 = 0x04;
const FLAGS2: u16 = 0x4000 | 0x0040 | 0x0001;

/// Stuxnet RPC UUID bytes as used by nmap stuxnet-detect.nse.
const STUXNET_UUID: [u8; 16] = [
    0xe1, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
const STUXNET_VERSION: u32 = 1;
const RPC_GET_VERSION: u16 = 0;
const PIPES: [&str; 2] = ["\\browser", "\\ntsvcs"];

const NDR32: [u8; 20] = [
    4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0,
    0,
];

const RISK_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on selected TCP/445 completed NEGOTIATE, NULL SESSION_SETUP, IPC$ TREE_CONNECT, NT_CREATE of a Stuxnet-associated named pipe, DCE bind to UUID e1040200-0000-0000-c000-00000046 and RPC opnum 0 (GET_VERSION). A correlated version stub was returned. Detection only: RPC opnum 4 (GET_EXECUTABLE) was never sent; no executable bytes, shell, write or credential operation was attempted. A positive result is a qualified infection-presence indicator and still requires independent host inspection.";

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
    let mut packet = header(NT_CREATE, tid, uid, 1);
    packet.push(24); // WordCount
    packet.push(0xff); // AndX
    packet.push(0);
    packet.extend(0u16.to_le_bytes());
    packet.push(0); // Reserved
    packet.extend((name.len() as u16).to_le_bytes());
    packet.extend(0u32.to_le_bytes()); // Flags
    packet.extend(0u32.to_le_bytes()); // RootDirectoryFid
    packet.extend(0x0200_0000u32.to_le_bytes()); // DesiredAccess MAXIMUM_ALLOWED
    packet.extend(0u64.to_le_bytes()); // AllocationSize
    packet.extend(0u32.to_le_bytes()); // ExtFileAttributes
    packet.extend(3u32.to_le_bytes()); // ShareAccess READ|WRITE
    packet.extend(1u32.to_le_bytes()); // CreateDisposition FILE_OPEN
    packet.extend(0x0000_0040u32.to_le_bytes()); // CreateOptions
    packet.extend(2u32.to_le_bytes()); // ImpersonationLevel
    packet.push(0); // SecurityFlags
    packet.extend((name.len() as u16).to_le_bytes());
    packet.extend(name);
    Ok(packet)
}

fn write_andx_request(tid: u16, uid: u16, fid: u16, data: &[u8]) -> Result<Vec<u8>, Error> {
    if data.len() > 4096 {
        return Err(Error::ByteLimit);
    }
    let mut packet = header(WRITE_ANDX, tid, uid, 1);
    packet.push(14);
    packet.push(0xff);
    packet.push(0);
    packet.extend(0u16.to_le_bytes());
    packet.extend(fid.to_le_bytes());
    packet.extend(0u32.to_le_bytes()); // Offset
    packet.extend(0xffff_ffffu32.to_le_bytes()); // Reserved
    packet.extend(0x08u16.to_le_bytes()); // WriteMode
    packet.extend(0u16.to_le_bytes()); // Remaining
    packet.extend(0u16.to_le_bytes()); // DataLengthHigh
    packet.extend((data.len() as u16).to_le_bytes());
    // DataOffset from SMB header start; words take 1+28 = 29 after header32 → offset 63 typically
    let data_offset = (SMB_HEADER + 1 + 28 + 2) as u16;
    packet.extend(data_offset.to_le_bytes());
    packet.extend(0u32.to_le_bytes()); // High offset
    packet.extend((data.len() as u16).to_le_bytes());
    packet.extend(data);
    Ok(packet)
}

fn read_andx_request(tid: u16, uid: u16, fid: u16) -> Vec<u8> {
    let mut packet = header(READ_ANDX, tid, uid, 1);
    packet.push(12);
    packet.push(0xff);
    packet.push(0);
    packet.extend(0u16.to_le_bytes());
    packet.extend(fid.to_le_bytes());
    packet.extend(0u32.to_le_bytes());
    packet.extend(1024u16.to_le_bytes());
    packet.extend(1024u16.to_le_bytes());
    packet.extend(0xffff_ffffu32.to_le_bytes());
    packet.extend(0u16.to_le_bytes());
    packet.extend(0u32.to_le_bytes());
    packet.extend(0u16.to_le_bytes());
    packet
}

fn close_request(tid: u16, uid: u16, fid: u16) -> Vec<u8> {
    let mut packet = header(CLOSE, tid, uid, 1);
    packet.push(3);
    packet.extend(fid.to_le_bytes());
    packet.extend(0xffff_ffffu32.to_le_bytes());
    packet.extend(0u16.to_le_bytes());
    packet
}

fn rpc_bind() -> Vec<u8> {
    let mut body = vec![0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0];
    body.extend(STUXNET_UUID);
    body.extend(STUXNET_VERSION.to_le_bytes());
    body.extend(NDR32);
    let mut p = vec![5, 0, 11, 3, 0x10, 0, 0, 0];
    p.extend(((16 + body.len()) as u16).to_le_bytes());
    p.extend([0, 0]);
    p.extend(1u32.to_le_bytes());
    p.extend(body);
    p
}

fn rpc_get_version() -> Vec<u8> {
    // REQUEST opnum 0, empty stub — never opnum 4.
    let mut body = 0u32.to_le_bytes().to_vec(); // alloc hint
    body.extend([0, 0]); // context
    body.extend(RPC_GET_VERSION.to_le_bytes());
    let mut p = vec![5, 0, 0, 3, 0x10, 0, 0, 0];
    p.extend(((16 + body.len()) as u16).to_le_bytes());
    p.extend([0, 0]);
    p.extend(2u32.to_le_bytes());
    p.extend(body);
    p
}

/// Validate bind_ack acceptance for the Stuxnet interface.
pub fn parse_bind_ack(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() < 26 || bytes[..3] != [5, 0, 12] {
        return Err(Error::InvalidResponse);
    }
    let size = u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize;
    if size != bytes.len() || bytes[4..8] != [0x10, 0, 0, 0] {
        return Err(Error::InvalidResponse);
    }
    let address = u16::from_le_bytes(bytes[24..26].try_into().unwrap()) as usize;
    let at = (26 + address + 3) & !3;
    let result = bytes.get(at..at + 4).ok_or(Error::InvalidResponse)?;
    if result != [0, 0, 0, 0] {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

/// Extract GET_VERSION stub bytes; reject oversized or empty executable-sized blobs.
pub fn parse_version_stub(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() < 24 || bytes.len() > 256 || bytes[..3] != [5, 0, 2] {
        return Err(Error::InvalidResponse);
    }
    let size = u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize;
    if size != bytes.len() || bytes[20..24] != [0, 0, 0, 0] {
        return Err(Error::InvalidResponse);
    }
    let stub = bytes[24..].to_vec();
    if stub.is_empty() || stub.len() > 32 {
        return Err(Error::InvalidResponse);
    }
    Ok(stub)
}

fn format_version(stub: &[u8]) -> String {
    stub.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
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

fn nt_create_fid(packet: &[u8]) -> Result<u16, Error> {
    let status = status_header(packet, NT_CREATE)?;
    if status != 0 {
        return Err(Error::InvalidResponse);
    }
    // WordCount 34 response: AndX(3) + oplock(1) then FID.
    if packet.len() < SMB_HEADER + 8 || packet[32] < 34 {
        return Err(Error::InvalidResponse);
    }
    word(packet, SMB_HEADER + 6)
}

fn read_andx_data(packet: &[u8]) -> Result<Vec<u8>, Error> {
    let status = status_header(packet, READ_ANDX)?;
    if status != 0 {
        return Err(Error::InvalidResponse);
    }
    if packet.len() < SMB_HEADER + 25 {
        return Err(Error::InvalidResponse);
    }
    let data_length = word(packet, SMB_HEADER + 11)?;
    let data_offset = word(packet, SMB_HEADER + 13)? as usize;
    let end = data_offset
        .checked_add(usize::from(data_length))
        .ok_or(Error::InvalidResponse)?;
    if end > packet.len() || data_length == 0 || data_length > 1024 {
        return Err(Error::InvalidResponse);
    }
    Ok(packet[data_offset..end].to_vec())
}

enum Reply {
    Infected { pipe: String, version: String },
    Clean,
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

fn try_pipe(
    session: &mut Session<'_>,
    tid: u16,
    uid: u16,
    pipe: &str,
) -> Result<Option<String>, Failure> {
    session.send(&framed(nt_create_request(tid, uid, pipe)?)?)?;
    let packet = read_message(session)?;
    let fid = match nt_create_fid(&packet) {
        Ok(fid) => fid,
        Err(_) => return Ok(None),
    };
    session.send(&framed(write_andx_request(tid, uid, fid, &rpc_bind())?)?)?;
    let status = status_header(&read_message(session)?, WRITE_ANDX)?;
    if status != 0 {
        let _ = session.send(&framed(close_request(tid, uid, fid))?);
        return Ok(None);
    }
    session.send(&framed(read_andx_request(tid, uid, fid))?)?;
    let bind_data = match read_andx_data(&read_message(session)?) {
        Ok(data) => data,
        Err(_) => {
            let _ = session.send(&framed(close_request(tid, uid, fid))?);
            return Ok(None);
        }
    };
    if parse_bind_ack(&bind_data).is_err() {
        let _ = session.send(&framed(close_request(tid, uid, fid))?);
        return Ok(None);
    }
    session.send(&framed(write_andx_request(
        tid,
        uid,
        fid,
        &rpc_get_version(),
    )?)?)?;
    let status = status_header(&read_message(session)?, WRITE_ANDX)?;
    if status != 0 {
        let _ = session.send(&framed(close_request(tid, uid, fid))?);
        return Ok(None);
    }
    session.send(&framed(read_andx_request(tid, uid, fid))?)?;
    let version_pdu = match read_andx_data(&read_message(session)?) {
        Ok(data) => data,
        Err(_) => {
            let _ = session.send(&framed(close_request(tid, uid, fid))?);
            return Ok(None);
        }
    };
    let _ = session.send(&framed(close_request(tid, uid, fid))?);
    // Ensure executable download opnum never appears in outbound helpers.
    debug_assert_eq!(RPC_GET_VERSION, 0);
    let stub = parse_version_stub(&version_pdu)?;
    Ok(Some(format_version(&stub)))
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
            "SMB1 negotiation returned status 0x{status:08x}; no Stuxnet pipe probe was sent"
        )));
    }
    session.send(&framed(session_setup_request())?)?;
    let packet = read_message(&mut session)?;
    let status = status_header(&packet, SESSION_SETUP)?;
    if status != 0 {
        return Err(Failure::Refused(format!(
            "NULL SMB1 session setup refused with status 0x{status:08x}; no Stuxnet pipe probe was sent"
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
            "IPC$ tree connect refused with status 0x{status:08x}; no Stuxnet pipe probe was sent"
        )));
    }
    let tid = word(&packet, 24)?;
    if tid == 0 {
        return Err(Failure::Refused(
            "IPC$ tree connect returned no tree identifier".into(),
        ));
    }
    for pipe in PIPES {
        if let Some(version) = try_pipe(&mut session, tid, uid, pipe)? {
            return Ok(Reply::Infected {
                pipe: pipe.into(),
                version,
            });
        }
    }
    Ok(Reply::Clean)
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Stuxnet infection indicators were not assessed: {reason}. No executable download, shell, credential or write operation was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn infected(pipe: &str, version: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        details: BTreeMap::from([
            (
                "Stuxnet-associated named pipe".into(),
                vec![pipe.into()],
            ),
            (
                "GET_VERSION advertisement".into(),
                vec![version.into()],
            ),
            (
                "Probe scope".into(),
                vec![
                    "SMB1 NULL session; IPC$; NT_CREATE; DCE bind; RPC opnum 0 only; opnum 4 never sent"
                        .into(),
                ],
            ),
        ]),
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn clean() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: "Credential-free SMB1 IPC$ probes of \\browser and \\ntsvcs did not yield a correlated Stuxnet UUID bind plus GET_VERSION reply. Absence of the indicator does not prove the host is clean on other transports, credentials or implant variants. No executable download was attempted.".into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([(
            "Pipes probed".into(),
            PIPES.iter().map(|p| (*p).into()).collect(),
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
        return vec![unassessed("selected endpoint requires TLS")];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("selected endpoint is not unicast")];
    }
    if endpoint.address.port() != 445 {
        return vec![unassessed(
            "this probe is limited to direct SMB framing on TCP/445",
        )];
    }
    match exchange(endpoint, timeout, active) {
        Ok(Reply::Infected { pipe, version }) => vec![infected(&pipe, &version)],
        Ok(Reply::Clean) => vec![clean()],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    }
}

#[cfg(test)]
#[path = "native_stuxnet_detect_tests.rs"]
mod tests;
