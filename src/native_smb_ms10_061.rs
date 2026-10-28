// SPDX-License-Identifier: AGPL-3.0-only
//! Print Spooler MS10-061 (CVE-2010-2729) write-byte indicator; no exploit payload.
//!
//! Credential-free SMB1 IPC$ path opens `\spoolss`, binds the SPOOLSS interface,
//! opens one printer share, starts a document named `,`, writes four benign `a`
//! bytes, then aborts. A zero written-byte count is the documented unpatched
//! signal. No SYSTEM32 drop, shell, or Stuxnet-class payload is sent.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-smb-ms10-061";
const TITLE: &str = "Print Spooler MS10-061 write-byte indicator";
const RECOMMENDATION: &str = "Apply MS10-061 / CVE-2010-2729 updates, disable unused printer sharing and independently verify Spooler exposure; a zero written-byte count is a qualified indicator, not confirmed code execution";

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
const SPOOLSS_UUID: [u8; 16] = [
    0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0xcd, 0xab, 0xef, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
];
const NDR32: [u8; 20] = [
    4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0,
    0,
];
const OP_OPEN: u16 = 69;
const OP_START: u16 = 17;
const OP_WRITE: u16 = 19;
const OP_ABORT: u16 = 21;
const BENIGN: &[u8] = b"aaaa";

const RISK_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on selected TCP/445 completed NEGOTIATE, NULL SESSION_SETUP, IPC$ TREE_CONNECT, NT_CREATE of \\spoolss, DCE bind to the SPOOLSS UUID, RpcOpenPrinterEx, RpcStartDocPrinter with document name ',', RpcWritePrinter of four benign ASCII 'a' bytes, then RpcAbortPrinter. The WritePrinter stub reported zero bytes written, the documented MS10-061/CVE-2010-2729-associated unpatched signal. Detection only: no SYSTEM32 path, executable drop, shell or Stuxnet-class exploit payload was sent.";
const PATCHED_EVIDENCE: &str = "One pinned, credential-free SMB1 sequence on selected TCP/445 completed the Spooler Open/StartDoc/Write/Abort indicator path. WritePrinter reported a non-zero written-byte count (patched-class). This observes that the zero-byte unpatched signal was not returned; it does not prove complete MS10-061 remediation. No exploit payload was sent.";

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
    let path = format!("\\\\{server}\\IPC$");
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
fn nt_create_request(tid: u16, uid: u16) -> Result<Vec<u8>, Error> {
    let mut name = b"\\spoolss".to_vec();
    name.push(0);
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
    packet.extend(0x40u32.to_le_bytes());
    packet.extend(2u32.to_le_bytes());
    packet.push(0);
    packet.extend((name.len() as u16).to_le_bytes());
    packet.extend(name);
    Ok(packet)
}
fn write_andx(tid: u16, uid: u16, fid: u16, data: &[u8]) -> Result<Vec<u8>, Error> {
    let mut packet = header(WRITE_ANDX, tid, uid, 1);
    packet.push(14);
    packet.push(0xff);
    packet.push(0);
    packet.extend(0u16.to_le_bytes());
    packet.extend(fid.to_le_bytes());
    packet.extend(0u32.to_le_bytes());
    packet.extend(0xffff_ffffu32.to_le_bytes());
    packet.extend(0x08u16.to_le_bytes());
    packet.extend(0u16.to_le_bytes());
    packet.extend(0u16.to_le_bytes());
    packet.extend((data.len() as u16).to_le_bytes());
    let data_offset = (SMB_HEADER + 1 + 28 + 2) as u16;
    packet.extend(data_offset.to_le_bytes());
    packet.extend(0u32.to_le_bytes());
    packet.extend((data.len() as u16).to_le_bytes());
    packet.extend(data);
    Ok(packet)
}
fn read_andx(tid: u16, uid: u16, fid: u16) -> Vec<u8> {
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
fn rpc_packet(kind: u8, id: u32, opnum: Option<u16>, stub: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    if kind == 0 {
        body.extend(0u32.to_le_bytes());
        body.extend([0, 0]);
        body.extend(opnum.unwrap_or(0).to_le_bytes());
    }
    body.extend(stub);
    let mut p = vec![5, 0, kind, 3, 0x10, 0, 0, 0];
    p.extend(((16 + body.len()) as u16).to_le_bytes());
    p.extend([0, 0]);
    p.extend(id.to_le_bytes());
    p.extend(body);
    p
}
fn rpc_bind() -> Vec<u8> {
    let mut stub = vec![0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0];
    stub.extend(SPOOLSS_UUID);
    stub.extend(1u32.to_le_bytes());
    stub.extend(NDR32);
    rpc_packet(11, 1, None, &stub)
}
fn unicode_ptr(value: &str) -> Vec<u8> {
    let mut units: Vec<u16> = value.encode_utf16().collect();
    units.push(0);
    let mut out = 1u32.to_le_bytes().to_vec(); // referent
    out.extend((units.len() as u32).to_le_bytes()); // max
    out.extend(0u32.to_le_bytes()); // offset
    out.extend((units.len() as u32).to_le_bytes()); // actual
    for unit in units {
        out.extend(unit.to_le_bytes());
    }
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}
fn open_printer_stub(unc: &str) -> Vec<u8> {
    let mut stub = unicode_ptr(unc);
    stub.extend(0u32.to_le_bytes());
    stub.extend(0u32.to_le_bytes());
    stub.extend(0u32.to_le_bytes());
    stub.extend(0x0202_0000u32.to_le_bytes());
    stub.extend(1u32.to_le_bytes());
    stub.extend(1u32.to_le_bytes());
    stub.extend(12_345_135u32.to_le_bytes());
    let client = unicode_ptr("");
    let user = unicode_ptr("");
    let mut tail = client[..4].to_vec();
    tail.extend(&user[..4]);
    tail.extend(7600u32.to_le_bytes());
    tail.extend(3u32.to_le_bytes());
    tail.extend(0u32.to_le_bytes());
    tail.extend(9u32.to_le_bytes());
    tail.extend(&client[4..]);
    tail.extend(&user[4..]);
    stub.extend(((tail.len() + 4) as u32).to_le_bytes());
    stub.extend(tail);
    stub
}
fn start_doc_stub(handle: &[u8]) -> Vec<u8> {
    let mut stub = handle.to_vec();
    stub.extend(1u32.to_le_bytes());
    let doc = unicode_ptr("cumo_test");
    let file = unicode_ptr(",");
    let dtype = 0u32.to_le_bytes().to_vec();
    let mut container = 1u32.to_le_bytes().to_vec();
    container.extend(12_332_131u32.to_le_bytes());
    container.extend(&doc[..4]);
    container.extend(&file[..4]);
    container.extend(&dtype[..4]);
    container.extend(&doc[4..]);
    container.extend(&file[4..]);
    container.extend(&dtype[4..]);
    stub.extend(container);
    stub
}
fn write_stub(handle: &[u8]) -> Vec<u8> {
    let mut stub = handle.to_vec();
    stub.extend((BENIGN.len() as u32).to_le_bytes());
    stub.extend(BENIGN);
    stub.extend((BENIGN.len() as u32).to_le_bytes());
    stub
}

fn read_message(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let header = session.exact(4)?;
    if header[0] != 0 {
        return Err(Error::InvalidResponse);
    }
    let size = u32::from_be_bytes(header.try_into().map_err(|_| Error::InvalidResponse)?) as usize;
    if !(SMB_HEADER..=MAX_SMB).contains(&size) {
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
    Ok(0)
}
fn nt_create_fid(packet: &[u8]) -> Result<u16, Error> {
    let status = status_header(packet, NT_CREATE)?;
    if status != 0 || packet.len() < SMB_HEADER + 8 || packet[32] < 34 {
        return Err(Error::InvalidResponse);
    }
    word(packet, SMB_HEADER + 6)
}
fn read_andx_data(packet: &[u8]) -> Result<Vec<u8>, Error> {
    let status = status_header(packet, READ_ANDX)?;
    if status != 0 || packet.len() < SMB_HEADER + 25 {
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
fn rpc_response_stub(bytes: &[u8]) -> Result<Vec<u8>, Error> {
    if bytes.len() < 24 || bytes[..3] != [5, 0, 2] {
        return Err(Error::InvalidResponse);
    }
    let size = u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize;
    if size != bytes.len() || bytes[20..24] != [0, 0, 0, 0] {
        return Err(Error::InvalidResponse);
    }
    Ok(bytes[24..].to_vec())
}
fn parse_bind_ack(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() < 26 || bytes[..3] != [5, 0, 12] {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
/// Classify WritePrinter written-byte count: 0 => unpatched risk, nonzero => patched-class.
pub fn classify_written(written: u32) -> Reply {
    if written == 0 {
        Reply::Risk
    } else {
        Reply::Patched { written }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Risk,
    Patched { written: u32 },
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

fn pipe_transact(
    session: &mut Session<'_>,
    tid: u16,
    uid: u16,
    fid: u16,
    request: &[u8],
) -> Result<Vec<u8>, Failure> {
    session.send(&framed(write_andx(tid, uid, fid, request)?)?)?;
    let _ = status_header(&read_message(session)?, WRITE_ANDX)?;
    session.send(&framed(read_andx(tid, uid, fid))?)?;
    Ok(read_andx_data(&read_message(session)?)?)
}

fn exchange(
    endpoint: Endpoint<'_>,
    printer: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Reply, Failure> {
    let printer = if printer.is_empty() {
        "SharedPrinter"
    } else {
        printer
    };
    if printer.len() > 64
        || !printer
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(&b))
    {
        return Err(Failure::Refused(
            "printer share name must be 1–64 ASCII letters, digits, space, '.', '_' or '-'".into(),
        ));
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&framed(negotiate_request())?)?;
    if accepted_negotiate(&read_message(&mut session)?)? != 0 {
        return Err(Failure::Refused("SMB1 negotiate refused".into()));
    }
    session.send(&framed(session_setup_request())?)?;
    let packet = read_message(&mut session)?;
    if status_header(&packet, SESSION_SETUP)? != 0 {
        return Err(Failure::Refused("NULL session setup refused".into()));
    }
    let uid = word(&packet, 28)?;
    session.send(&framed(tree_connect_request(
        &endpoint.address.ip().to_string(),
    )?)?)?;
    let packet = read_message(&mut session)?;
    if status_header(&packet, TREE_CONNECT)? != 0 {
        return Err(Failure::Refused("IPC$ tree connect refused".into()));
    }
    let tid = word(&packet, 24)?;
    session.send(&framed(nt_create_request(tid, uid)?)?)?;
    let fid = nt_create_fid(&read_message(&mut session)?)?;
    let bind = pipe_transact(&mut session, tid, uid, fid, &rpc_bind())?;
    parse_bind_ack(&bind)?;
    let unc = format!("\\\\{}\\{printer}", endpoint.address.ip());
    let open = pipe_transact(
        &mut session,
        tid,
        uid,
        fid,
        &rpc_packet(0, 2, Some(OP_OPEN), &open_printer_stub(&unc)),
    )?;
    let open_stub = rpc_response_stub(&open)?;
    if open_stub.len() < 24 {
        return Err(Failure::Refused(
            "OpenPrinterEx did not return a printer handle".into(),
        ));
    }
    let handle = open_stub[..20].to_vec();
    let _ = pipe_transact(
        &mut session,
        tid,
        uid,
        fid,
        &rpc_packet(0, 3, Some(OP_START), &start_doc_stub(&handle)),
    )?;
    let write = pipe_transact(
        &mut session,
        tid,
        uid,
        fid,
        &rpc_packet(0, 4, Some(OP_WRITE), &write_stub(&handle)),
    )?;
    let write_stub_bytes = rpc_response_stub(&write)?;
    if write_stub_bytes.len() < 4 {
        return Err(Failure::Refused(
            "WritePrinter response lacked a written-byte count".into(),
        ));
    }
    let written = u32::from_le_bytes(write_stub_bytes[..4].try_into().unwrap());
    let _ = pipe_transact(
        &mut session,
        tid,
        uid,
        fid,
        &rpc_packet(0, 5, Some(OP_ABORT), &handle),
    );
    let _ = session.send(&framed(close_request(tid, uid, fid))?);
    Ok(classify_written(written))
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "MS10-061 Spooler write-byte comparison was not assessed: {reason}. No exploit payload was sent"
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
        details: BTreeMap::from([(
            "WritePrinter bytes".into(),
            vec!["0 (qualified MS10-061 unpatched signal)".into()],
        )]),
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}
fn patched(written: u32) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("WritePrinter bytes".into(), vec![written.to_string()])]),
        evidence: PATCHED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    printer: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls || !endpoint.is_unicast() || endpoint.address.port() != 445 {
        return vec![unassessed("probe requires plaintext unicast TCP/445")];
    }
    match exchange(endpoint, printer, timeout, active) {
        Ok(Reply::Risk) => vec![risk()],
        Ok(Reply::Patched { written }) => vec![patched(written)],
        Err(Failure::Wire(Error::Cancelled)) => Vec::new(),
        Err(Failure::Wire(error)) => vec![unassessed(error.reason())],
        Err(Failure::Refused(reason)) => vec![unassessed(&reason)],
    }
}

#[cfg(test)]
#[path = "native_smb_ms10_061_tests.rs"]
mod tests;
