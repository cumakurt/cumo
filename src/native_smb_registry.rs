// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded read-only WINREG process and system advertisements over signed SMB2.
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
    0x01, 0xd0, 0x8c, 0x33, 0x44, 0x22, 0xf1, 0x31, 0xaa, 0xaa, 0x90, 0x00, 0x38, 0x00, 0x10, 0x03,
];
const KEY_READ: u32 = 0x20019;
const MAX_PROCESSES: usize = 64;
const MAX_VALUE: usize = 65536;
const OFFERED: u32 = 0x10000;
type Handle = [u8; 20];

fn utf16(name: &str) -> Vec<u8> {
    name.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
}
fn winreg_string(name: &str) -> Vec<u8> {
    let raw = utf16(name);
    let chars = (raw.len() / 2) as u32;
    let mut out = Vec::new();
    out.extend((raw.len() as u16).to_le_bytes());
    out.extend((raw.len() as u16).to_le_bytes());
    out.extend(words(&[0x20000, chars, 0, chars]));
    out.extend(raw);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    out
}
fn open_hive() -> Vec<u8> {
    let mut body = words(&[0x20000, 0x1337]);
    body.extend([0, 0]);
    body.extend(KEY_READ.to_le_bytes());
    body
}
fn open_key(parent: &Handle, name: &str) -> Vec<u8> {
    let mut body = parent.to_vec();
    body.extend(winreg_string(name));
    body.extend(words(&[0, KEY_READ]));
    body
}
fn query_value(handle: &Handle, name: &str) -> Vec<u8> {
    let mut body = handle.to_vec();
    body.extend(winreg_string(name));
    body.extend(words(&[0x20008, 0])); // type pointer -> REG_NONE
    // Empty conformant data buffer with offered maximum only.
    body.extend(words(&[0x2000c, OFFERED, 0, 0]));
    body.extend(words(&[0x20010, OFFERED])); // size pointer
    body.extend(words(&[0x20014, 0])); // length pointer
    body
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
fn close_ok(bytes: &[u8]) -> Result<(), Error> {
    let mut n = Ndr::new(bytes);
    if n.bytes(20)? != [0; 20] || n.word()? != 0 {
        return Err(Error::InvalidResponse);
    }
    n.finish()
}
fn ptr_u32(n: &mut Ndr<'_>) -> Result<u32, Error> {
    if n.word()? == 0 {
        return Err(Error::InvalidResponse);
    }
    n.word()
}
fn query_reply(bytes: &[u8]) -> Result<(u32, Vec<u8>), Error> {
    let mut n = Ndr::new(bytes);
    let kind = ptr_u32(&mut n)?;
    if n.word()? == 0 {
        return Err(Error::InvalidResponse);
    }
    let maximum = n.word()? as usize;
    let offset = n.word()? as usize;
    let actual = n.word()? as usize;
    if offset != 0 || actual > maximum || maximum > MAX_VALUE || actual > MAX_VALUE {
        return Err(Error::InvalidResponse);
    }
    let data = n.bytes(actual)?.to_vec();
    n.align()?;
    let size = ptr_u32(&mut n)?;
    let length = ptr_u32(&mut n)?;
    let status = n.word()?;
    n.finish()?;
    if status != 0 || length as usize != actual || size < length {
        return Err(Error::InvalidResponse);
    }
    Ok((kind, data))
}
fn reg_sz(data: &[u8]) -> Result<String, Error> {
    if data.len() < 2 || !data.len().is_multiple_of(2) || data[data.len() - 2..] != [0, 0] {
        return Err(Error::InvalidResponse);
    }
    let value = decode_utf16(&data[..data.len() - 2])?;
    if value.is_empty() || value.len() > 512 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn reg_dword(data: &[u8]) -> Result<u32, Error> {
    if data.len() != 4 {
        return Err(Error::InvalidResponse);
    }
    Ok(u32::from_le_bytes(data.try_into().unwrap()))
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

/// Parse a PERF_DATA_BLOCK containing Process object 230 into name/pid advertisements.
pub(crate) fn parse_processes(bytes: &[u8]) -> Result<Vec<String>, Error> {
    if bytes.len() < 48 || bytes.len() > MAX_VALUE {
        return Err(Error::InvalidResponse);
    }
    if decode_utf16(&bytes[..8])? != "PERF" {
        return Err(Error::InvalidResponse);
    }
    let little = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    let total = u32::from_le_bytes(bytes[20..24].try_into().unwrap()) as usize;
    let header = u32::from_le_bytes(bytes[24..28].try_into().unwrap()) as usize;
    let objects = u32::from_le_bytes(bytes[28..32].try_into().unwrap()) as usize;
    if little != 1
        || total != bytes.len()
        || header < 48
        || header > total
        || objects == 0
        || objects > 8
    {
        return Err(Error::InvalidResponse);
    }
    let mut at = header;
    let mut entries = Vec::new();
    for _ in 0..objects {
        if at + 40 > bytes.len() {
            return Err(Error::InvalidResponse);
        }
        let length = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        let definition = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) as usize;
        let title = u32::from_le_bytes(bytes[at + 8..at + 12].try_into().unwrap());
        let detail = u32::from_le_bytes(bytes[at + 24..at + 28].try_into().unwrap()) as usize;
        let counter_count =
            u32::from_le_bytes(bytes[at + 28..at + 32].try_into().unwrap()) as usize;
        let num_instances = i32::from_le_bytes(bytes[at + 32..at + 36].try_into().unwrap());
        if length == 0
            || at + length > bytes.len()
            || definition < 40
            || definition > length
            || counter_count == 0
            || counter_count > 64
            || !(0..=64).contains(&num_instances)
        {
            return Err(Error::InvalidResponse);
        }
        if title == 230 {
            let mut counters = Vec::with_capacity(counter_count);
            let mut cursor = at + 40;
            for _ in 0..counter_count {
                if cursor + 8 > at + definition {
                    return Err(Error::InvalidResponse);
                }
                let name_title = u32::from_le_bytes(bytes[cursor..cursor + 4].try_into().unwrap());
                let counter_size =
                    u32::from_le_bytes(bytes[cursor + 4..cursor + 8].try_into().unwrap()) as usize;
                if counter_size == 0 || counter_size > 32 {
                    return Err(Error::InvalidResponse);
                }
                counters.push((name_title, counter_size));
                cursor += 8;
                if !cursor.is_multiple_of(8) {
                    cursor += 8 - (cursor % 8);
                }
                if cursor > at + definition {
                    return Err(Error::InvalidResponse);
                }
            }
            let pid_index = counters
                .iter()
                .position(|(title, _)| *title == 784)
                .ok_or(Error::InvalidResponse)?;
            let mut instance = at + detail;
            for _ in 0..num_instances {
                if entries.len() >= MAX_PROCESSES {
                    break;
                }
                if instance + 32 > at + length {
                    return Err(Error::InvalidResponse);
                }
                let instance_len =
                    u32::from_le_bytes(bytes[instance..instance + 4].try_into().unwrap()) as usize;
                let name_len =
                    u32::from_le_bytes(bytes[instance + 8..instance + 12].try_into().unwrap())
                        as usize;
                let name_off =
                    u32::from_le_bytes(bytes[instance + 12..instance + 16].try_into().unwrap())
                        as usize;
                if instance_len < 32
                    || instance + instance_len > at + length
                    || !(2..=512).contains(&name_len)
                    || !name_len.is_multiple_of(2)
                    || name_off < 32
                    || name_off + name_len > instance_len
                {
                    return Err(Error::InvalidResponse);
                }
                let name =
                    decode_utf16(&bytes[instance + name_off..instance + name_off + name_len - 2])?;
                if name.is_empty() || name.chars().any(char::is_control) {
                    return Err(Error::InvalidResponse);
                }
                let mut counter_at = instance + instance_len;
                let mut pid = None;
                for (index, (_, size)) in counters.iter().enumerate() {
                    if counter_at + size > at + length {
                        return Err(Error::InvalidResponse);
                    }
                    if index == pid_index {
                        if *size < 4 {
                            return Err(Error::InvalidResponse);
                        }
                        pid = Some(u32::from_le_bytes(
                            bytes[counter_at..counter_at + 4].try_into().unwrap(),
                        ));
                    }
                    counter_at += size;
                }
                let pid = pid.ok_or(Error::InvalidResponse)?;
                if name != "_Total" {
                    entries.push(format!("{name}; pid={pid}"));
                }
                instance = counter_at;
                if !instance.is_multiple_of(8) {
                    instance += 8 - (instance % 8);
                }
            }
            return Ok(entries);
        }
        at += length;
    }
    Err(Error::InvalidResponse)
}

fn query_sz(rpc: &mut Rpc<'_, '_>, handle: &Handle, name: &str) -> Result<String, Error> {
    let (kind, data) = query_reply(&rpc.call(0x11, &query_value(handle, name))?)?;
    if kind != 1 {
        return Err(Error::InvalidResponse);
    }
    reg_sz(&data)
}
fn query_dword(rpc: &mut Rpc<'_, '_>, handle: &Handle, name: &str) -> Result<u32, Error> {
    let (kind, data) = query_reply(&rpc.call(0x11, &query_value(handle, name))?)?;
    if kind != 4 {
        return Err(Error::InvalidResponse);
    }
    reg_dword(&data)
}
fn close_handle(rpc: &mut Rpc<'_, '_>, handle: Handle) -> bool {
    rpc.call(5, &handle)
        .and_then(|bytes| close_ok(&bytes))
        .is_ok()
}

fn processes(smb: &mut Smb<'_>, host: &str) -> Result<(Vec<String>, bool), Error> {
    let mut rpc = Rpc::bind(smb, host, "winreg", UUID, 1)?;
    let hive = handle(&rpc.call(3, &open_hive())?)?;
    let titles = rpc
        .call(0x11, &query_value(&hive, "Counter 009"))
        .and_then(|bytes| query_reply(&bytes));
    let data = rpc
        .call(0x11, &query_value(&hive, "230"))
        .and_then(|bytes| query_reply(&bytes));
    let closed = close_handle(&mut rpc, hive);
    let _ = titles?;
    let (kind, payload) = data?;
    if kind != 3 && kind != 0 {
        return Err(Error::InvalidResponse);
    }
    Ok((parse_processes(&payload)?, closed))
}

fn system_info(smb: &mut Smb<'_>, host: &str) -> Result<(Vec<String>, bool), Error> {
    let mut rpc = Rpc::bind(smb, host, "winreg", UUID, 1)?;
    let hive = handle(&rpc.call(2, &open_hive())?)?;
    let mut entries = Vec::new();
    let mut closed = true;
    let paths = [
        (
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            &["ProductName", "CurrentVersion", "CurrentBuild", "BuildLab"][..],
        ),
        (
            r"SYSTEM\CurrentControlSet\Control\ProductOptions",
            &["ProductType"][..],
        ),
        (
            r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            &["PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS"][..],
        ),
    ];
    for (path, names) in paths {
        let key = match handle(&rpc.call(0x0f, &open_key(&hive, path))?) {
            Ok(key) => key,
            Err(_) => continue,
        };
        for name in names {
            if let Ok(value) = query_sz(&mut rpc, &key, name) {
                entries.push(format!("{path}\\{name}={value}"));
            } else if let Ok(value) = query_dword(&mut rpc, &key, name) {
                entries.push(format!("{path}\\{name}={value}"));
            }
        }
        closed &= close_handle(&mut rpc, key);
    }
    for index in 0..4 {
        let path = format!(r"HARDWARE\DESCRIPTION\System\CentralProcessor\{index}");
        let key = match handle(&rpc.call(0x0f, &open_key(&hive, &path))?) {
            Ok(key) => key,
            Err(_) => break,
        };
        for name in ["Identifier", "VendorIdentifier"] {
            if let Ok(value) = query_sz(&mut rpc, &key, name) {
                entries.push(format!("{path}\\{name}={value}"));
            }
        }
        closed &= close_handle(&mut rpc, key);
    }
    closed &= close_handle(&mut rpc, hive);
    if entries.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok((entries, closed))
}

fn gate(audit: &AuditConfig) -> bool {
    audit.enabled
        && !audit.factory_defaults
        && audit.usernames.len() == 1
        && audit.passwords.len() == 1
        && !audit.usernames[0].is_empty()
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut process = ResultRow {
        id: "native-smb-enum-processes".into(),
        title: "SMB process advertisements".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "Selected read-only WINREG performance process inventory unavailable, denied, unsupported, malformed, cancelled or outside its shared budget; no complete result retained.".into(),
        ..Default::default()
    };
    let mut system = ResultRow {
        id: "native-smb-system-info".into(),
        title: "SMB system registry advertisements".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: "Selected read-only WINREG system key inventory unavailable, denied, unsupported, malformed, cancelled or outside its shared budget; no complete result retained.".into(),
        ..Default::default()
    };
    if !gate(audit) {
        return vec![process, system];
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    if let Ok(mut smb) = Smb::connect(endpoint, audit, deadline, active) {
        if let Ok((entries, closed)) = processes(&mut smb, endpoint.host) {
            process.status = "observed".into();
            process.evidence = format!(
                "One bounded WINREG OpenHKPD QueryValue of Counter 009 and Process object 230 through IPC$/winreg with the single configured pair and SMB2 signatures. At most 64 process name/pid advertisements. Values describe current account visibility, not a complete inventory, privilege proof or security assessment. Handle cleanup {}. No process control, memory read, execution or returned-host follow-up.",
                if closed {
                    "confirmed"
                } else {
                    "unconfirmed; validated page retained"
                }
            );
            process.details = BTreeMap::from([(
                "Returned process advertisements".into(),
                project(entries, audit),
            )]);
        }
        if let Ok((entries, closed)) = system_info(&mut smb, endpoint.host) {
            system.status = "observed".into();
            system.evidence = format!(
                "One bounded WINREG OpenHKLM inventory of allowlisted CurrentVersion, ProductOptions, environment and up to four CentralProcessor keys through IPC$/winreg with the single configured pair and SMB2 signatures. Returned registry strings/dwords are advertisements only. Handle cleanup {}. No writes, arbitrary key crawl, secret retention or returned-host follow-up.",
                if closed {
                    "confirmed"
                } else {
                    "unconfirmed; validated values retained"
                }
            );
            system.details = BTreeMap::from([(
                "Returned system registry advertisements".into(),
                project(entries, audit),
            )]);
        }
        smb.disconnect();
        smb.logout();
    }
    let mut rows = vec![process, system];
    crate::protocol_checks::bound(&mut rows);
    rows
}

#[cfg(test)]
#[path = "native_smb_registry_tests.rs"]
mod tests;
