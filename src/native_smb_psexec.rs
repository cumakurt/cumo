// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit SCMR CreateServiceW / StartServiceW with operator command under execution_checks.
//!
//! Creates one demand-start Win32 own-process service whose BinaryPathName is the
//! operator `execution_command`, starts it, then best-effort DeleteService cleanup.
//! Status lines are truncated/redacted; no share upload or output file retrieval.
use crate::{
    auth::AuditConfig,
    native_execution_output::{project_output, require_audit_account},
    native_smb_rpc::{Ndr, Rpc, words},
    native_smb_session::Smb,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const ID: &str = "native-smb-psexec";
const TITLE: &str = "SMB service create/start execution advertisement";
const RECOMMENDATION: &str = "Restrict SeServiceLogon / SCM create rights, monitor service creation, and rotate any account used for authorized remote execution audits";
const EVIDENCE: &str = "One bounded SCMR CreateServiceW then StartServiceW through IPC$/svcctl on a signed SMB2 session under explicit execution_checks. BinaryPathName is the single operator execution_command. Best-effort DeleteService and CloseServiceHandle cleanup follows. Status words are retained as redacted lines only; no share upload, stdout file retrieval or returned-host follow-up.";
const UUID: [u8; 16] = [
    0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35, 0xad, 0x32, 0x98, 0xf0, 0x38, 0, 0x10, 3,
];
const REFERENT: u32 = 0x5041_4d4e;
const SC_MANAGER_ALL: u32 = 0x000f_003f;
const SERVICE_ALL: u32 = 0x000f_01ff;
type Handle = [u8; 20];

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "SMB service create/start execution was not assessed: {reason}. No service handle was retained"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn unicode(value: &str) -> Vec<u8> {
    let units: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
    let mut out = words(&[units.len() as u32, 0, units.len() as u32]);
    out.extend(units.iter().flat_map(|u| u.to_le_bytes()));
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

fn unique_unicode(value: Option<&str>) -> Vec<u8> {
    match value {
        None => words(&[0]),
        Some(text) => {
            let mut out = words(&[REFERENT]);
            out.extend(unicode(text));
            out
        }
    }
}

fn unique_zero() -> Vec<u8> {
    words(&[0])
}

/// OpenSCManagerW stub with optional machine name and requested access.
pub fn open_manager_stub(machine: Option<&str>, access: u32) -> Vec<u8> {
    let mut stub = unique_unicode(machine);
    stub.extend(unique_unicode(None));
    stub.extend(words(&[access]));
    stub
}

/// CreateServiceW stub: BinaryPathName is the operator command.
pub fn create_service_stub(manager: &Handle, name: &str, command: &str) -> Vec<u8> {
    let mut stub = manager.to_vec();
    stub.extend(unicode(name));
    stub.extend(unique_unicode(Some(name)));
    stub.extend(words(&[SERVICE_ALL, 0x10, 3, 0]));
    stub.extend(unicode(command));
    stub.extend(unique_unicode(None));
    stub.extend(unique_zero()); // TagId
    stub.extend(unique_zero()); // dependencies
    stub.extend(words(&[0])); // dependencies_size
    stub.extend(unique_unicode(None)); // start name
    stub.extend(unique_zero()); // password
    stub.extend(words(&[0])); // password_size
    stub
}

fn parse_handle_status(bytes: &[u8]) -> Result<(Handle, u32), Error> {
    let mut n = Ndr::new(bytes);
    let handle: Handle = n.bytes(20)?.try_into().unwrap();
    let status = n.word()?;
    n.finish()?;
    Ok((handle, status))
}

fn parse_create(bytes: &[u8]) -> Result<(Handle, u32), Error> {
    let mut n = Ndr::new(bytes);
    let tag = n.word()?;
    if tag != 0 {
        n.word()?;
    }
    let handle: Handle = n.bytes(20)?.try_into().unwrap();
    let status = n.word()?;
    n.finish()?;
    Ok((handle, status))
}

fn parse_status(bytes: &[u8]) -> Result<u32, Error> {
    let mut n = Ndr::new(bytes);
    let status = n.word()?;
    n.finish()?;
    Ok(status)
}

fn close_ok(bytes: &[u8]) -> Result<(), Error> {
    let mut n = Ndr::new(bytes);
    if n.bytes(20)? != [0; 20] || n.word()? != 0 {
        return Err(Error::InvalidResponse);
    }
    n.finish()
}

fn service_name() -> Result<String, Error> {
    let mut raw = [0u8; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut raw))
        .map_err(|_| Error::Crypto)?;
    Ok(format!(
        "Cumo{:02x}{:02x}{:02x}{:02x}",
        raw[0], raw[1], raw[2], raw[3]
    ))
}

fn execute(smb: &mut Smb<'_>, host: &str, command: &str) -> Result<Vec<String>, Error> {
    let mut rpc = Rpc::bind(smb, host, "svcctl", UUID, 2)?;
    let machine = format!("\\\\{host}");
    let (manager, open_status) =
        parse_handle_status(&rpc.call(15, &open_manager_stub(Some(&machine), SC_MANAGER_ALL))?)?;
    if open_status != 0 || manager == [0; 20] {
        return Err(Error::InvalidResponse);
    }
    let name = service_name()?;
    let (service, create_status) =
        parse_create(&rpc.call(12, &create_service_stub(&manager, &name, command))?)?;
    let mut notes = vec![
        format!("OpenSCManagerW status=0x{open_status:08x}"),
        format!("CreateServiceW status=0x{create_status:08x}"),
    ];
    if create_status == 0 && service != [0; 20] {
        let start_status = parse_status(&rpc.call(19, &{
            let mut stub = service.to_vec();
            stub.extend(words(&[0, 0])); // NumArgs=0, Arguments=NULL
            stub
        })?)?;
        notes.push(format!("StartServiceW status=0x{start_status:08x}"));
        let delete_status = parse_status(&rpc.call(2, &service)?)?;
        notes.push(format!("DeleteService status=0x{delete_status:08x}"));
        let _ = rpc.call(0, &service).and_then(|b| close_ok(&b));
    }
    let _ = rpc.call(0, &manager).and_then(|b| close_ok(&b));
    Ok(notes)
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    command: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if command.is_empty() {
        return vec![unassessed("execution_command was empty")];
    }
    if let Err(message) = require_audit_account(audit, "SMB psexec") {
        return vec![unassessed(&message)];
    }
    if !endpoint.is_unicast() || !active() {
        return vec![unassessed(
            "selected unicast endpoint unavailable or cancelled",
        )];
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    let mut row = unassessed("peer did not complete SCMR create/start within budget");
    if let Ok(mut smb) = Smb::connect(endpoint, audit, deadline, active) {
        if let Ok(notes) = execute(&mut smb, endpoint.host, command) {
            row.status = "observed".into();
            row.severity = "high".into();
            row.evidence = EVIDENCE.into();
            row.details = BTreeMap::from([
                (
                    "Execution command length".into(),
                    vec![command.len().to_string()],
                ),
                (
                    "Redacted SCMR status lines".into(),
                    project_output(&notes.join("\n"), Some(audit)),
                ),
            ]);
        }
        smb.disconnect();
        smb.logout();
    }
    let mut rows = vec![row];
    crate::protocol_checks::bound(&mut rows);
    rows
}

#[cfg(test)]
#[path = "native_smb_psexec_tests.rs"]
mod tests;
