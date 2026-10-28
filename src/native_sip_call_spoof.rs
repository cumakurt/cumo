// SPDX-License-Identifier: AGPL-3.0-only
//! SIP INVITE call-setup probe with From spoof marker then CANCEL cleanup.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Read,
    net::SocketAddr,
    time::{Duration, Instant},
};

const ID: &str = "native-sip-call-spoof";
const TITLE: &str = "SIP INVITE spoof then CANCEL cleanup";
const MAX_REPLIES: usize = 8;
const MAX_BYTES: usize = 8192;
const SPOOF_USER: &str = "cumo-spoof";
const CALLEE: &str = "cumo-probe";
const EVIDENCE: &str = "One UDP SIP INVITE to a fixed callee on the selected peer uses From: cumo-spoof@cumo.invalid as a spoof marker, Max-Forwards 0, and no SDP body. Provisional or final INVITE responses are correlated by Call-ID/branch only; then one CANCEL is sent for cleanup. No media, authentication, or lasting dialog is established. Acceptance of the INVITE transaction is a call-setup/spoof-handling observation only";
const RECOMMENDATION: &str = "Require authentication for INVITE, reject spoofed From identities, and independently verify dial-plan exposure";

fn nonce() -> Result<String, Error> {
    let mut random = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}

fn authority(endpoint: Endpoint<'_>) -> Result<String, Error> {
    let target =
        crate::targets::Target::parse(endpoint.host).map_err(|_| Error::InvalidResponse)?;
    if target.scheme.is_some()
        || target.host.is_empty()
        || target.host.len() > 253
        || target
            .host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>;?@\"%/\\".contains(c))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(crate::targets::authority(&target.host))
}

struct Dialog {
    id: String,
    branch: String,
    via: String,
    from: String,
    to: String,
    request_uri: String,
}

impl Dialog {
    fn new(endpoint: Endpoint<'_>, local: SocketAddr) -> Result<Self, Error> {
        let authority = authority(endpoint)?;
        let nonce = nonce()?;
        let branch = format!("z9hG4bK{nonce}");
        let request_uri = format!("sip:{CALLEE}@{authority}:{}", endpoint.address.port());
        Ok(Self {
            id: format!("{nonce}@cumo.invalid"),
            via: format!(
                "SIP/2.0/UDP {}:{};branch={branch};rport",
                crate::targets::authority(&local.ip().to_string()),
                local.port()
            ),
            branch,
            from: format!("<sip:{SPOOF_USER}@cumo.invalid>;tag={nonce}"),
            to: format!("<sip:{CALLEE}@{authority}:{}>", endpoint.address.port()),
            request_uri,
        })
    }

    fn invite(&self) -> Vec<u8> {
        format!(
            "INVITE {} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 0\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 INVITE\r\nContact: <sip:{SPOOF_USER}@cumo.invalid>\r\nUser-Agent: Cumo/0.1\r\nContent-Length: 0\r\n\r\n",
            self.request_uri, self.via, self.from, self.to, self.id
        )
        .into_bytes()
    }

    fn cancel(&self) -> Vec<u8> {
        format!(
            "CANCEL {} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 0\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 CANCEL\r\nUser-Agent: Cumo/0.1\r\nContent-Length: 0\r\n\r\n",
            self.request_uri, self.via, self.from, self.to, self.id
        )
        .into_bytes()
    }
}

fn response_status(bytes: &[u8], dialog: &Dialog, method: &str) -> Result<u16, Error> {
    if bytes.len() > MAX_BYTES {
        return Err(Error::ByteLimit);
    }
    let end = bytes
        .windows(4)
        .position(|b| b == b"\r\n\r\n")
        .ok_or(Error::InvalidResponse)?;
    let headers = std::str::from_utf8(&bytes[..end]).map_err(|_| Error::InvalidResponse)?;
    let mut lines = headers.split("\r\n");
    let status_line = lines.next().ok_or(Error::InvalidResponse)?;
    let mut words = status_line.splitn(3, ' ');
    if words.next() != Some("SIP/2.0") {
        return Err(Error::InvalidResponse);
    }
    let code = words.next().ok_or(Error::InvalidResponse)?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    let status = code.parse::<u16>().map_err(|_| Error::InvalidResponse)?;
    if !(100..=699).contains(&status) {
        return Err(Error::InvalidResponse);
    }
    let mut call_id = None;
    let mut cseq = None;
    let mut via_branch = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(Error::InvalidResponse)?;
        let lower = name.trim().to_ascii_lowercase();
        let value = value.trim();
        match lower.as_str() {
            "call-id" | "i" => call_id = Some(value),
            "cseq" => cseq = Some(value),
            "via" | "v" => {
                via_branch = value.split(';').find_map(|part| {
                    let part = part.trim();
                    part.strip_prefix("branch=")
                        .or_else(|| {
                            let (n, v) = part.split_once('=')?;
                            n.eq_ignore_ascii_case("branch").then_some(v)
                        })
                        .map(str::trim)
                });
            }
            _ => {}
        }
    }
    if call_id != Some(dialog.id.as_str()) || via_branch != Some(dialog.branch.as_str()) {
        return Err(Error::InvalidResponse);
    }
    let cseq = cseq.ok_or(Error::InvalidResponse)?;
    let parts: Vec<_> = cseq.split_whitespace().collect();
    if parts != ["1", method] {
        return Err(Error::InvalidResponse);
    }
    Ok(status)
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: "not_assessed".into(),
            severity: "info".into(),
            evidence: "SIP call-spoof probing requires a non-TLS UDP peer".into(),
            recommendation: RECOMMENDATION.into(),
            ..Default::default()
        }];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(3)).min(crate::native_wire::deadline(timeout));
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let mut wire = match Datagram::connect(endpoint, deadline, active) {
        Ok(wire) => wire,
        Err(Error::Cancelled) => return Vec::new(),
        Err(error) => {
            row.evidence = error.reason().into();
            return vec![row];
        }
    };
    let dialog = match Dialog::new(endpoint, wire.local_address()) {
        Ok(dialog) => dialog,
        Err(error) => {
            row.evidence = error.reason().into();
            return vec![row];
        }
    };
    if wire.send(&dialog.invite()).is_err() {
        return vec![row];
    }
    let mut invite_status = None;
    for _ in 0..MAX_REPLIES {
        let bytes = match wire.receive() {
            Ok(bytes) => bytes,
            Err(Error::Deadline) => break,
            Err(_) => break,
        };
        match response_status(&bytes, &dialog, "INVITE") {
            Ok(status) => {
                invite_status = Some(status);
                // Any correlated provisional or final response is enough; CANCEL cleanup follows.
                break;
            }
            Err(_) => continue,
        }
    }
    let Some(status) = invite_status else {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("No correlated INVITE response".into());
        return vec![row];
    };
    row.details = BTreeMap::from([(
        "Bounded exchanges".into(),
        vec![format!("INVITE: SIP {status}")],
    )]);
    if matches!(status, 100..=299 | 401 | 407 | 403 | 404 | 405 | 480 | 486) {
        row.status = "observed".into();
    }
    let _ = wire.send(&dialog.cancel());
    let mut cancel_note = "CANCEL sent; no correlated response".to_string();
    for _ in 0..MAX_REPLIES {
        let bytes = match wire.receive() {
            Ok(bytes) => bytes,
            Err(_) => break,
        };
        if let Ok(cancel_status) = response_status(&bytes, &dialog, "CANCEL") {
            cancel_note = format!("CANCEL: SIP {cancel_status}; cleanup attempted");
            break;
        }
        if let Ok(invite_final) = response_status(&bytes, &dialog, "INVITE") {
            cancel_note = format!(
                "INVITE final SIP {invite_final} after CANCEL; cleanup disposition uncertain"
            );
            break;
        }
    }
    row.details
        .entry("Cleanup disposition".into())
        .or_default()
        .push(cancel_note);
    vec![row]
}

#[cfg(test)]
#[path = "native_sip_call_spoof_tests.rs"]
mod tests;
