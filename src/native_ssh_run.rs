// SPDX-License-Identifier: AGPL-3.0-only
//! SSH exec-channel one-command run under execution_checks.
//!
//! Fresh pinned SSH2 session (optional SHA256 host-key pin), password
//! authentication with the single audit account, one session channel EXEC of
//! `execution_command`, capture ≤4 KiB then redact secret-shaped lines.
use crate::{
    auth::AuditConfig,
    native_execution_output::{MAX_CAPTURE, project_output, require_audit_account},
    native_ssh, native_ssh_hostkey,
    native_ssh_protected::Protected,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-ssh-run";
const TITLE: &str = "SSH remote command execution advertisement";
const RECOMMENDATION: &str = "Prefer key-based auth with forced-command restrictions, disable password auth where possible, and rotate any account used for authorized remote execution audits";
const EVIDENCE: &str = "One bounded SSH2 password authentication then session-channel EXEC on a selected peer under explicit execution_checks. Optional SHA256 host-key pin is enforced before userauth. Capture is truncated to 4 KiB and secret-shaped lines replaced with [redacted]. No interactive shell, agent forwarding, file transfer or returned-target follow-up.";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "SSH remote command execution was not assessed: {reason}. No command output was retained beyond redaction policy"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn encode_u32(value: u32, out: &mut Vec<u8>) {
    out.extend(value.to_be_bytes());
}

/// Build SSH_MSG_USERAUTH_REQUEST password (want_reply false for password boolean).
pub fn password_request(username: &str, password: &str) -> Vec<u8> {
    let mut bytes = vec![50];
    native_ssh::encode_string(username.as_bytes(), &mut bytes);
    native_ssh::encode_string(b"ssh-connection", &mut bytes);
    native_ssh::encode_string(b"password", &mut bytes);
    bytes.push(0);
    native_ssh::encode_string(password.as_bytes(), &mut bytes);
    bytes
}

pub fn service_request() -> Vec<u8> {
    let mut bytes = vec![5];
    native_ssh::encode_string(b"ssh-userauth", &mut bytes);
    bytes
}

pub fn channel_open(sender: u32) -> Vec<u8> {
    let mut bytes = vec![90];
    native_ssh::encode_string(b"session", &mut bytes);
    encode_u32(sender, &mut bytes);
    encode_u32(MAX_CAPTURE as u32, &mut bytes);
    encode_u32(32768, &mut bytes);
    bytes
}

pub fn channel_exec(recipient: u32, command: &str) -> Vec<u8> {
    let mut bytes = vec![98];
    encode_u32(recipient, &mut bytes);
    native_ssh::encode_string(b"exec", &mut bytes);
    bytes.push(1); // want reply
    native_ssh::encode_string(command.as_bytes(), &mut bytes);
    bytes
}

pub fn channel_close(recipient: u32) -> Vec<u8> {
    let mut bytes = vec![97];
    encode_u32(recipient, &mut bytes);
    bytes
}

pub(crate) trait Transport {
    fn send(&mut self, payload: &[u8]) -> Result<(), Error>;
    fn receive(&mut self) -> Result<Vec<u8>, Error>;
}

impl Transport for Protected<'_> {
    fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        Protected::send(self, payload)
    }
    fn receive(&mut self) -> Result<Vec<u8>, Error> {
        Protected::receive(self)
    }
}

/// In-memory transport for fixture-driven authentication/exec framing tests.
#[cfg(test)]
pub struct MemoryTransport {
    pub inbound: Vec<Vec<u8>>,
    pub outbound: Vec<Vec<u8>>,
}

#[cfg(test)]
impl Transport for MemoryTransport {
    fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        self.outbound.push(payload.to_vec());
        Ok(())
    }
    fn receive(&mut self) -> Result<Vec<u8>, Error> {
        if self.inbound.is_empty() {
            return Err(Error::InvalidResponse);
        }
        Ok(self.inbound.remove(0))
    }
}

fn next_interesting<T: Transport + ?Sized>(transport: &mut T) -> Result<Vec<u8>, Error> {
    for _ in 0..24 {
        let bytes = transport.receive()?;
        match bytes.first() {
            Some(2 | 4 | 53) => continue, // ignore / debug / banner
            Some(7) => continue,          // GLOBAL_REQUEST without reply handling
            _ => return Ok(bytes),
        }
    }
    Err(Error::ByteLimit)
}

/// Drive service/userauth/channel EXEC and return captured stdout/stderr text.
pub fn run_exec<T: Transport + ?Sized>(
    transport: &mut T,
    username: &str,
    password: &str,
    command: &str,
) -> Result<String, Error> {
    transport.send(&service_request())?;
    let accept = next_interesting(transport)?;
    if accept.first() != Some(&6) {
        return Err(Error::InvalidResponse);
    }
    transport.send(&password_request(username, password))?;
    let auth = next_interesting(transport)?;
    if auth.first() != Some(&52) {
        return Err(Error::InvalidResponse);
    }
    let local = 0u32;
    transport.send(&channel_open(local))?;
    let open = next_interesting(transport)?;
    if open.first() != Some(&91) || open.len() < 17 {
        return Err(Error::InvalidResponse);
    }
    let remote = u32::from_be_bytes(open[5..9].try_into().unwrap());
    transport.send(&channel_exec(remote, command))?;
    let mut output = Vec::new();
    let mut saw_success = false;
    for _ in 0..32 {
        let msg = next_interesting(transport)?;
        match msg.first() {
            Some(99) => saw_success = true,                  // CHANNEL_SUCCESS
            Some(100) => return Err(Error::InvalidResponse), // CHANNEL_FAILURE
            Some(94) if msg.len() >= 9 => {
                // CHANNEL_DATA
                let mut rest = &msg[5..];
                let data = native_ssh::string(&mut rest)?;
                if output.len() < MAX_CAPTURE {
                    let remain = MAX_CAPTURE - output.len();
                    output.extend_from_slice(&data[..data.len().min(remain)]);
                }
            }
            Some(95) if msg.len() >= 13 => {
                // CHANNEL_EXTENDED_DATA (stderr)
                let mut rest = &msg[9..];
                let data = native_ssh::string(&mut rest)?;
                if output.len() < MAX_CAPTURE {
                    let remain = MAX_CAPTURE - output.len();
                    output.extend_from_slice(&data[..data.len().min(remain)]);
                }
            }
            Some(96 | 97) => break, // EOF / CLOSE
            _ => {}
        }
        if output.len() >= MAX_CAPTURE {
            break;
        }
    }
    let _ = transport.send(&channel_close(remote));
    if !saw_success && output.is_empty() {
        return Err(Error::InvalidResponse);
    }
    String::from_utf8(output).map_err(|_| Error::InvalidResponse)
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    command: &str,
    hostkey_pin: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if command.is_empty() {
        return vec![unassessed("execution_command was empty")];
    }
    if let Err(message) = require_audit_account(audit, "SSH run") {
        return vec![unassessed(&message)];
    }
    if !hostkey_pin.is_empty() {
        let fingerprint = hostkey_pin.strip_prefix("SHA256:");
        let valid = fingerprint.is_some_and(|fp| {
            fp.len() == 43
                && fp
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
                && crate::digest::base64_decode(fp).is_some_and(|d| {
                    d.len() == 32 && crate::digest::base64_encode(&d).trim_end_matches('=') == fp
                })
        });
        if !valid {
            return vec![unassessed(
                "SSH host-key pin must be a canonical SHA256: fingerprint",
            )];
        }
    }
    if !endpoint.is_unicast() || !active() {
        return vec![unassessed(
            "selected unicast endpoint unavailable or cancelled",
        )];
    }
    let mut row = unassessed("peer did not complete SSH EXEC within budget");
    let outcome = (|| {
        let exchange = native_ssh_hostkey::exchange(endpoint, timeout, active)?;
        let fingerprint = exchange
            .row
            .details
            .get("SHA-256 fingerprint")
            .and_then(|v| v.first())
            .cloned()
            .ok_or(Error::InvalidResponse)?;
        if !hostkey_pin.is_empty() && fingerprint != hostkey_pin {
            return Err(Error::InvalidResponse);
        }
        let mut protected = Protected::activate(exchange)?;
        let output = run_exec(
            &mut protected,
            &audit.usernames[0],
            &audit.passwords[0],
            command,
        )?;
        Ok((fingerprint, output))
    })();
    if let Ok((fingerprint, output)) = outcome {
        row.status = "observed".into();
        row.severity = "high".into();
        row.evidence = EVIDENCE.into();
        row.details = BTreeMap::from([
            ("Fresh host-key fingerprint".into(), vec![fingerprint]),
            (
                "Host-key trust".into(),
                vec![if hostkey_pin.is_empty() {
                    "Possession proof only; no trusted pin supplied".into()
                } else {
                    "Matched explicit SHA256 pin before user authentication".into()
                }],
            ),
            (
                "Execution command length".into(),
                vec![command.len().to_string()],
            ),
            (
                "Redacted command output".into(),
                project_output(&output, Some(audit)),
            ),
        ]);
    }
    let mut rows = vec![row];
    crate::protocol_checks::bound(&mut rows);
    rows
}

#[cfg(test)]
#[path = "native_ssh_run_tests.rs"]
mod tests;
