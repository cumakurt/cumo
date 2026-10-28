// SPDX-License-Identifier: AGPL-3.0-only
//! One read-only SCMR service status page over signed SMB2 and canonical svcctl.
use crate::{
    auth::AuditConfig,
    native_smb_rpc::{Ndr, Rpc, words},
    native_smb_session::{Smb, decode_utf16},
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
const UUID: [u8; 16] = [
    0x81, 0xbb, 0x7a, 0x36, 0x44, 0x98, 0xf1, 0x35, 0xad, 0x32, 0x98, 0xf0, 0x38, 0, 0x10, 3,
];
const OFFERED: usize = 4096;
const MAX_SERVICES: usize = 64;
type Handle = [u8; 20];
struct Page {
    entries: Vec<String>,
    more: bool,
}
fn handle(bytes: &[u8]) -> Result<Handle, Error> {
    let mut n = Ndr::new(bytes);
    let value: Handle = n.bytes(20)?.try_into().unwrap();
    if n.word()? != 0 || value == [0; 20] {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    Ok(value)
}
fn close(bytes: &[u8]) -> Result<(), Error> {
    let mut n = Ndr::new(bytes);
    if n.bytes(20)? != [0; 20] || n.word()? != 0 {
        return Err(Error::InvalidResponse);
    }
    n.finish()
}
fn enum_request(handle: &Handle) -> Vec<u8> {
    let mut b = handle.to_vec();
    // SERVICE_WIN32, SERVICE_STATE_ALL, fixed offered bytes, unique resume=0.
    b.extend(words(&[0x30, 3, OFFERED as u32, 0x20000, 0]));
    b
}
fn relative_string(buffer: &[u8], offset: u32, heads: usize) -> Result<String, Error> {
    let offset = offset as usize;
    if offset < heads || !offset.is_multiple_of(2) || offset >= buffer.len() {
        return Err(Error::InvalidResponse);
    }
    let tail = &buffer[offset..];
    let length = tail
        .chunks_exact(2)
        .take(257)
        .position(|c| c == [0, 0])
        .ok_or(Error::InvalidResponse)?;
    let value = decode_utf16(&tail[..length * 2])?;
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn parse_page(bytes: &[u8]) -> Result<Page, Error> {
    let mut n = Ndr::new(bytes);
    let size = n.word()? as usize;
    if size != OFFERED {
        return Err(Error::InvalidResponse);
    }
    let buffer = n.bytes(size)?;
    let needed = n.word()?;
    let count = n.word()? as usize;
    if count > MAX_SERVICES || needed > 0x40000 {
        return Err(Error::ByteLimit);
    }
    if n.word()? == 0 {
        return Err(Error::InvalidResponse);
    }
    let resume = n.word()?;
    let status = n.word()?;
    n.finish()?;
    if ![0, 234].contains(&status) || (status == 234 && (resume == 0 || needed == 0 || count == 0))
    {
        return Err(Error::InvalidResponse);
    }
    let heads = count.checked_mul(36).ok_or(Error::ByteLimit)?;
    let mut entries = Vec::with_capacity(count);
    let mut records = Ndr::new(buffer.get(..heads).ok_or(Error::InvalidResponse)?);
    for _ in 0..count {
        let name = relative_string(buffer, records.word()?, heads)?;
        let display = relative_string(buffer, records.word()?, heads)?;
        let kind = records.word()?;
        let state = records.word()?;
        if name.is_empty()
            || !(1..=7).contains(&state)
            || ![0x10, 0x20].contains(&(kind & 0x30))
            || kind & !0x3f0 != 0
            || kind & 0x80 != 0 && kind & 0x40 == 0
        {
            return Err(Error::InvalidResponse);
        }
        // Remaining SERVICE_STATUS fields carry no pointers or array lengths.
        records.bytes(20)?;
        let state = [
            "",
            "stopped",
            "start_pending",
            "stop_pending",
            "running",
            "continue_pending",
            "pause_pending",
            "paused",
        ][state as usize];
        entries.push(format!(
            "{name}; display={display}; type=0x{kind:08x}; state={state}"
        ));
    }
    Ok(Page {
        entries,
        more: status == 234,
    })
}
fn retain_page(
    page: Result<Page, Error>,
    closed: Result<(), Error>,
) -> Result<(Page, bool), Error> {
    Ok((page?, closed.is_ok()))
}
fn enumerate(smb: &mut Smb<'_>, host: &str) -> Result<(Page, bool), Error> {
    let mut rpc = Rpc::bind(smb, host, "svcctl", UUID, 2)?;
    // NULL machine/database names select the bound peer and active database.
    // SC_MANAGER_ENUMERATE_SERVICE only: no creation or configuration rights.
    let manager = handle(&rpc.call(15, &words(&[0, 0, 4]))?)?;
    let result = rpc
        .call(14, &enum_request(&manager))
        .and_then(|b| parse_page(&b));
    let closed = rpc.call(0, &manager).and_then(|b| close(&b));
    retain_page(result, closed)
}
fn project(entries: Vec<String>, audit: &AuditConfig) -> Vec<String> {
    entries
        .into_iter()
        .map(|mut value| {
            for secret in audit.passwords.iter().filter(|s| !s.is_empty()) {
                value = value.replace(secret, "[REDACTED]");
            }
            value
        })
        .collect()
}
pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = ResultRow { id: "native-smb-enum-services".into(), title: "SMB service status advertisements".into(), status: "not_assessed".into(), severity: "info".into(), evidence: "Selected read-only SCMR operation unavailable, denied, unsupported, malformed, cancelled or outside its shared budget; no complete result retained and no vulnerability conclusion.".into(), ..Default::default() };
    if !audit.enabled
        || audit.factory_defaults
        || audit.usernames.len() != 1
        || audit.passwords.len() != 1
        || audit.usernames[0].is_empty()
    {
        return vec![row];
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    if let Ok(mut smb) = Smb::connect(endpoint, audit, deadline, active) {
        if let Ok((page, closed)) = enumerate(&mut smb, endpoint.host) {
            row.status = "observed".into();
            row.evidence = format!(
                "One bounded SCMR EnumServicesStatusW Win32 service page through IPC$/svcctl, authenticated by the single configured pair and SMB2 signatures. At most 64 services in 4096 bytes; further pages {}. Advertisements describe current account visibility, not a complete inventory or security assessment. No service creation, control, configuration, execution, file-content access or returned-host follow-up.",
                if page.more {
                    "remain unrequested"
                } else {
                    "were not indicated by the server"
                }
            );
            row.details = BTreeMap::from([(
                "Returned service status advertisements".into(),
                project(page.entries, audit),
            )]);
            row.details.insert("SCMR handle cleanup".into(), vec![if closed { "CloseServiceHandle succeeded and invalidated the manager handle." } else { "CloseServiceHandle was not confirmed; the validated service page is retained and the transport is closed." }.into()]);
        }
        smb.disconnect();
        smb.logout();
    }
    let mut rows = vec![row];
    crate::protocol_checks::bound(&mut rows);
    rows
}
#[cfg(test)]
#[path = "native_smb_services_tests.rs"]
mod tests;
