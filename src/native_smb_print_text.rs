// SPDX-License-Identifier: AGPL-3.0-only
//! Print a fixed diagnostic string via MS-RPRN/spoolss then best-effort job cleanup.
use crate::{
    auth::AuditConfig,
    native_smb_rpc::{Ndr, Rpc, words},
    native_smb_session::Smb,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const ID: &str = "native-smb-print-text";
const TITLE: &str = "SMB print-text diagnostic";
const UUID: [u8; 16] = [
    0x78, 0x56, 0x34, 0x12, 0x34, 0x12, 0xCD, 0xAB, 0xEF, 0x00, 0x01, 0x23, 0x45, 0x67, 0x89, 0xAB,
];
const PROBE: &[u8] = b"cumo-smb-print-text\n";
const EVIDENCE: &str = "One authenticated signed SMB2 session opens IPC$/spoolss and performs RpcOpenPrinter, RpcStartDocPrinter, RpcWritePrinter with only the fixed cumo-smb-print-text diagnostic bytes, RpcEndDocPrinter, best-effort RpcDeletePrinter (or Abort) cleanup, and RpcClosePrinter. No host files are read for print content. Only status and cleanup disposition are retained; job payloads beyond the fixed marker are never stored";
const RECOMMENDATION: &str = "Restrict printer RPC to authorized accounts, disable unnecessary print spooler exposure, and independently verify printed jobs";

type Handle = [u8; 20];

fn utf16(name: &str) -> Vec<u8> {
    name.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn conformant_string(name: &str) -> Vec<u8> {
    let raw = utf16(name);
    let chars = (raw.len() / 2) as u32;
    let mut out = words(&[0x20000, chars, 0, chars]);
    out.extend(raw);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

pub fn open_printer_request(printer: &str) -> Vec<u8> {
    let mut body = conformant_string(printer);
    // NULL DEVMODE container, NULL client info, access PRINTER_ACCESS_USE (0x00000008).
    body.extend(words(&[0, 0, 8]));
    body
}

pub fn start_doc_request(handle: &Handle) -> Vec<u8> {
    let mut body = handle.to_vec();
    // DOC_INFO_CONTAINER Level=1 with DOC_INFO_1: unique doc name, NULL datatype/output.
    body.extend(words(&[1, 0x20004, 0x20008]));
    body.extend(conformant_string("cumo-print-text"));
    body.extend(words(&[0, 0]));
    body
}

pub fn write_printer_request(handle: &Handle) -> Vec<u8> {
    let mut body = handle.to_vec();
    body.extend(words(&[PROBE.len() as u32]));
    body.extend(PROBE);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    body.extend(words(&[PROBE.len() as u32]));
    body
}

pub fn end_doc_request(handle: &Handle) -> Vec<u8> {
    handle.to_vec()
}

pub fn delete_job_request(handle: &Handle, job_id: u32) -> Vec<u8> {
    let mut body = handle.to_vec();
    body.extend(job_id.to_le_bytes());
    body
}

pub fn close_printer_request(handle: &Handle) -> Vec<u8> {
    handle.to_vec()
}

pub fn parse_handle(bytes: &[u8]) -> Result<Handle, Error> {
    let mut n = Ndr::new(bytes);
    let value: Handle = n.bytes(20)?.try_into().unwrap();
    if n.word()? != 0 || value == [0; 20] {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    Ok(value)
}

pub fn parse_job_id(bytes: &[u8]) -> Result<u32, Error> {
    let mut n = Ndr::new(bytes);
    let job = n.word()?;
    if n.word()? != 0 || job == 0 {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    Ok(job)
}

pub fn parse_status(bytes: &[u8]) -> Result<u32, Error> {
    let mut n = Ndr::new(bytes);
    let status = n.word()?;
    n.finish()?;
    Ok(status)
}

pub fn parse_write(bytes: &[u8]) -> Result<u32, Error> {
    let mut n = Ndr::new(bytes);
    let written = n.word()?;
    if n.word()? != 0 {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    Ok(written)
}

pub fn parse_close(bytes: &[u8]) -> Result<(), Error> {
    let mut n = Ndr::new(bytes);
    if n.bytes(20)? != [0; 20] || n.word()? != 0 {
        return Err(Error::InvalidResponse);
    }
    n.finish()
}

fn printer_path(host: &str) -> String {
    format!(r"\\{host}\")
}

fn print_once(smb: &mut Smb<'_>, host: &str) -> Result<(u32, bool), Error> {
    let mut rpc = Rpc::bind(smb, host, "spoolss", UUID, 1)?;
    let handle = parse_handle(&rpc.call(1, &open_printer_request(&printer_path(host)))?)?;
    let job = match rpc
        .call(17, &start_doc_request(&handle))
        .and_then(|b| parse_job_id(&b))
    {
        Ok(job) => job,
        Err(error) => {
            let _ = rpc
                .call(29, &close_printer_request(&handle))
                .and_then(|b| parse_close(&b));
            return Err(error);
        }
    };
    let written = rpc
        .call(19, &write_printer_request(&handle))
        .and_then(|b| parse_write(&b));
    let ended = rpc
        .call(23, &end_doc_request(&handle))
        .and_then(|b| parse_status(&b));
    let cleaned = if written.is_ok() && ended.as_ref().is_ok_and(|s| *s == 0) {
        rpc.call(18, &delete_job_request(&handle, job))
            .and_then(|b| parse_status(&b))
            .is_ok_and(|s| s == 0)
    } else {
        false
    };
    let _ = rpc
        .call(29, &close_printer_request(&handle))
        .and_then(|b| parse_close(&b));
    let written = written?;
    if written != PROBE.len() as u32 || ended? != 0 {
        return Err(Error::InvalidResponse);
    }
    Ok((job, cleaned))
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    if !active()
        || !endpoint.is_unicast()
        || !audit.enabled
        || audit.factory_defaults
        || audit.usernames.len() != 1
        || audit.passwords.len() != 1
        || audit.usernames[0].is_empty()
    {
        return vec![row];
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    if let Ok(mut smb) = Smb::connect(endpoint, audit, deadline, active) {
        match print_once(&mut smb, endpoint.host) {
            Ok((job, cleaned)) => {
                row.status = "observed".into();
                row.details = BTreeMap::from([
                    ("Printed bytes".into(), vec![PROBE.len().to_string()]),
                    (
                        "Cleanup disposition".into(),
                        vec![if cleaned {
                            format!("RpcDeletePrinter/job {job} succeeded")
                        } else {
                            format!("job {job}: cleanup not confirmed")
                        }],
                    ),
                ]);
            }
            Err(Error::Cancelled) => return Vec::new(),
            Err(_) => {}
        }
        smb.disconnect();
        smb.logout();
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_smb_print_text_tests.rs"]
mod tests;
