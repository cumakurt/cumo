// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded Wind DeBug target-info exchange; no memory, register or control action.
use crate::{
    native_rpc::{Xdr, nonce},
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    cell::Cell,
    collections::BTreeMap,
    time::{Duration, Instant},
};

const ID: &str = "native-wdb-version";
const TITLE: &str = "Wind DeBug agent target advertisement";
/// Wind River Debugger program number from the reference RPC program database.
const PROGRAM: u32 = 0x5555_5555;
const VERSION: u32 = 1;
const PROCEDURE_CONNECT: u32 = 1;
const PROCEDURE_DISCONNECT: u32 = 2;
/// Connect mode advertised by the reference probe: RDB_TYPE, zero, zero.
const CONNECT_ARGUMENTS: [u32; 3] = [2, 0, 0];
/// The RPC header is six words followed by a null credential and null verifier.
const RPC_HEADER: usize = 40;
const MAX_REPLY: usize = 8192;
const MAX_AGENT_VERSION: usize = 64;
const MAX_SYSTEM_VERSION: usize = 64;
const MAX_BSP_NAME: usize = 128;
const MAX_BOOT_LINE: usize = 256;
const MAX_REGIONS: usize = 64;

const SCOPE: &str = "One connected-peer UDP WDB_TARGET_CONNECT request with a fresh random RPC transaction identifier, the documented VxWorks checksum/sequence wrapper and null RPC credentials, followed by best-effort WDB_TARGET_DISCONNECT cleanup on the same socket. A reply is accepted only when it carries the same transaction identifier, an accepted RPC reply, the required WDB framing words, a clear error mask, complete XDR value framing and only printable advertised text. Lookup is limited to the first 75% of the original deadline, reserving the remainder for disconnect; cancellation is respected and cleanup success is not confirmed. No memory or register read/write, execution control, task or symbol action, credential, alternate target, retry, broadcast or returned-peer connection occurs. Boot arguments and memory/host-pool contents are discarded. Advertised agent, VxWorks and BSP strings are unverified self-declarations and do not prove installed software, patch state or exploitability";

const RECOMMENDATION: &str =
    "Restrict Wind DeBug reachability to authorized engineering networks or disable it";

/// Build an RPC call with a null credential and null verifier.
fn rpc_call(xid: u32, procedure: u32) -> Vec<u8> {
    let mut packet = Vec::with_capacity(RPC_HEADER);
    for word in [xid, 0, 2, PROGRAM, VERSION, procedure] {
        packet.extend_from_slice(&word.to_be_bytes());
    }
    // AUTH_NULL credential flavor/length and verifier flavor/length.
    packet.extend_from_slice(&[0; 16]);
    packet
}

/// The reference checksum sums big-endian 16-bit words after the transaction
/// identifier, folds the carry once and stores the one's complement. The
/// checksum field itself participates as zero.
fn checksum(bytes: &[u8]) -> Result<u16, Error> {
    if bytes.len() < 4 || !(bytes.len() - 4).is_multiple_of(2) {
        return Err(Error::InvalidResponse);
    }
    let mut sum = 0u32;
    for word in bytes[4..].chunks_exact(2) {
        sum += u32::from(u16::from_be_bytes([word[0], word[1]]));
    }
    sum = (sum & 0xffff) + (sum >> 16);
    Ok(!(sum as u16))
}

fn request(xid: u32, procedure: u32, sequence: u32) -> Result<Vec<u8>, Error> {
    let rpc = rpc_call(xid, procedure);
    let mut data = Vec::with_capacity(CONNECT_ARGUMENTS.len() * 4);
    for word in CONNECT_ARGUMENTS {
        data.extend_from_slice(&word.to_be_bytes());
    }
    let declared = u32::try_from(rpc.len() + data.len() + 8).map_err(|_| Error::ByteLimit)?;
    let mut wrapper = Vec::with_capacity(8);
    wrapper.extend_from_slice(&declared.to_be_bytes());
    wrapper.extend_from_slice(&sequence.to_be_bytes());
    // The reference computes the checksum over the zeroed checksum field, the
    // wrapper and the arguments, and excludes the transaction identifier.
    let mut covered = rpc.clone();
    covered.extend_from_slice(&[0; 4]);
    covered.extend_from_slice(&wrapper);
    covered.extend_from_slice(&data);
    let sum = checksum(&covered)?;
    let mut wire = rpc;
    wire.extend_from_slice(&[0xff, 0xff]);
    wire.extend_from_slice(&sum.to_be_bytes());
    wire.extend_from_slice(&wrapper);
    wire.extend_from_slice(&data);
    Ok(wire)
}

fn optional_text(xdr: &mut Xdr<'_>, maximum: usize) -> Result<Option<String>, Error> {
    let raw = xdr.opaque(maximum)?;
    let end = raw
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |index| index + 1);
    let value = &raw[..end];
    if value.is_empty() {
        return Ok(None);
    }
    if value.iter().any(|byte| !(0x20..=0x7e).contains(byte)) {
        return Err(Error::InvalidResponse);
    }
    String::from_utf8(value.to_vec())
        .map(Some)
        .map_err(|_| Error::InvalidResponse)
}

fn required_text(xdr: &mut Xdr<'_>, maximum: usize) -> Result<String, Error> {
    optional_text(xdr, maximum)?.ok_or(Error::InvalidResponse)
}

struct Info {
    agent_version: String,
    agent_mtu: u32,
    system_version: Option<String>,
    bsp_name: Option<String>,
    region_count: Option<u32>,
}

enum Reply {
    Info(Info),
    Denied(u32),
    Rejected(String),
}

fn parse(xid: u32, bytes: &[u8]) -> Result<Reply, Error> {
    if bytes.len() > MAX_REPLY {
        return Err(Error::ByteLimit);
    }
    let mut xdr = Xdr { bytes, at: 0 };
    if xdr.number()? != xid {
        return Err(Error::InvalidResponse);
    }
    if xdr.number()? != 1 {
        return Err(Error::InvalidResponse);
    }
    match xdr.number()? {
        0 => {}
        1 => {
            let _rejected = xdr.number()?;
            return Ok(Reply::Rejected(
                "The agent rejected the RPC call; no WDB target data was returned".into(),
            ));
        }
        _ => return Err(Error::InvalidResponse),
    }
    let _verifier_flavor = xdr.number()?;
    let _verifier = xdr.opaque(400)?;
    let accept = xdr.number()?;
    if accept != 0 {
        return Ok(Reply::Rejected(format!(
            "The agent returned RPC accept status {accept}; no WDB target data was returned"
        )));
    }
    // Two required WDB reply framing words. The reference parser skips them and
    // their semantics are not established, so they are bounded but not interpreted.
    let _reply_length = xdr.number()?;
    let _reply_sequence = xdr.number()?;
    let error = xdr.number()? & 0xc000_0000;
    if error != 0 {
        return Ok(Reply::Denied(error));
    }
    let agent_version = required_text(&mut xdr, MAX_AGENT_VERSION)?;
    let agent_mtu = xdr.number()?;
    let _agent_mode = xdr.number()?;
    let _target_type = xdr.number()?;
    if xdr.finished().is_ok() {
        return Ok(Reply::Info(Info {
            agent_version,
            agent_mtu,
            system_version: None,
            bsp_name: None,
            region_count: None,
        }));
    }
    let system_version = optional_text(&mut xdr, MAX_SYSTEM_VERSION)?;
    let _cpu_type = xdr.number()?;
    let _has_fpu = xdr.number()?;
    let _has_write_protect = xdr.number()?;
    let _page_size = xdr.number()?;
    let _endian = xdr.number()?;
    let bsp_name = optional_text(&mut xdr, MAX_BSP_NAME)?;
    // Boot arguments can carry credentials, addresses and filesystem paths.
    // Validate only their XDR framing and discard the bytes.
    let _boot_line = xdr.opaque(MAX_BOOT_LINE)?;
    let mut region_count = None;
    // The reference tolerates older agents that stop after the target type or
    // boot line, and optionally append a bounded memory description.
    if xdr.finished().is_err() {
        let _memory_base = xdr.number()?;
        if xdr.finished().is_err() {
            let _memory_size = xdr.number()?;
            if xdr.finished().is_err() {
                let count = xdr.number()?;
                if xdr.finished().is_err() {
                    let count = usize::try_from(count).map_err(|_| Error::ByteLimit)?;
                    if count > MAX_REGIONS {
                        return Err(Error::ByteLimit);
                    }
                    for _ in 0..count {
                        let _region = xdr.number()?;
                    }
                    region_count = Some(count as u32);
                }
                if xdr.finished().is_err() {
                    let _host_pool_base = xdr.opaque(MAX_BOOT_LINE)?;
                    if xdr.finished().is_err() {
                        let _host_pool_size = xdr.opaque(MAX_BOOT_LINE)?;
                    }
                }
            }
        }
    }
    xdr.finished()?;
    Ok(Reply::Info(Info {
        agent_version,
        agent_mtu,
        system_version,
        bsp_name,
        region_count,
    }))
}

struct Outcome {
    reply: Result<Reply, Error>,
    cleanup_sent: bool,
}

fn receive_correlated(session: &mut Datagram<'_>, xid: u32) -> Result<Vec<u8>, Error> {
    for _ in 0..8 {
        let bytes = session.receive()?;
        if bytes.get(..4) == Some(xid.to_be_bytes().as_slice()) {
            return Ok(bytes);
        }
    }
    Err(Error::InvalidResponse)
}

fn exchange(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Outcome, Error> {
    let started = Instant::now();
    let deadline = started + timeout.min(Duration::from_secs(3));
    // Datagram I/O polls in slices of at most 50 ms. End the lookup callback
    // one poll early so a silent receive cannot consume the cleanup reserve.
    let lookup_budget = deadline
        .saturating_duration_since(started)
        .mul_f64(0.75)
        .saturating_sub(Duration::from_millis(50));
    if lookup_budget.is_zero() {
        return Err(Error::Deadline);
    }
    let lookup_deadline = started + lookup_budget;
    let cleanup_phase = Cell::new(false);
    let lookup_expired = Cell::new(false);
    let mut bounded_active = || {
        if !active() {
            return false;
        }
        if !cleanup_phase.get() && Instant::now() >= lookup_deadline {
            lookup_expired.set(true);
            return false;
        }
        true
    };
    let mut session = Datagram::connect(endpoint, deadline, &mut bounded_active)?;
    let xid = nonce()?;
    session.send(&request(xid, PROCEDURE_CONNECT, 1)?)?;
    let reply = receive_correlated(&mut session, xid).and_then(|bytes| parse(xid, &bytes));
    let reply = match reply {
        Err(Error::Cancelled) if lookup_expired.get() => Err(Error::Deadline),
        other => other,
    };
    cleanup_phase.set(true);
    // Cleanup is attempted even when the advertisement did not parse, so the
    // debug session does not linger. Its reply is intentionally not read.
    let cleanup_sent = nonce()
        .and_then(|cleanup_xid| request(cleanup_xid, PROCEDURE_DISCONNECT, 2))
        .is_ok_and(|wire| session.send(&wire).is_ok());
    Ok(Outcome {
        reply,
        cleanup_sent,
    })
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!(
            "Wind DeBug target advertisement not assessed: {reason}. No memory, register, task, symbol or execution action and no returned-peer connection was attempted; the absence of a valid advertisement does not establish that the service is absent, patched or secure"
        ),
        recommendation: RECOMMENDATION.into(),
    }
}

fn observed(info: &Info, cleanup_sent: bool) -> ResultRow {
    let mut details = BTreeMap::from([
        (
            "Advertised agent version".into(),
            vec![info.agent_version.clone()],
        ),
        (
            "Advertised agent MTU".into(),
            vec![info.agent_mtu.to_string()],
        ),
    ]);
    if let Some(value) = &info.system_version {
        details.insert("Advertised VxWorks version".into(), vec![value.clone()]);
    }
    if let Some(value) = &info.bsp_name {
        details.insert(
            "Advertised board support package".into(),
            vec![value.clone()],
        );
    }
    if let Some(count) = info.region_count {
        details.insert(
            "Advertised memory region count".into(),
            vec![count.to_string()],
        );
    }
    details.insert(
        "Session cleanup".into(),
        vec![cleanup_description(cleanup_sent).into()],
    );
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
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
    if endpoint.tls || !endpoint.is_unicast() {
        return vec![unassessed(
            "No datagram was sent because the selected endpoint is not a unicast address or requires TLS",
        )];
    }
    match exchange(endpoint, timeout, active) {
        Ok(outcome) => {
            let mut row = match outcome.reply {
                Ok(Reply::Info(info)) => observed(&info, outcome.cleanup_sent),
                Ok(Reply::Denied(error)) => unassessed(&format!(
                    "The agent returned a Wind DeBug error with masked status 0x{error:08x}"
                )),
                Ok(Reply::Rejected(reason)) => unassessed(&reason),
                Err(error) => unassessed(error.reason()),
            };
            row.details.insert(
                "Session cleanup".into(),
                vec![cleanup_description(outcome.cleanup_sent).into()],
            );
            vec![row]
        }
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

fn cleanup_description(sent: bool) -> &'static str {
    if sent {
        "One WDB_TARGET_DISCONNECT request was sent; its reply was not read or retained"
    } else {
        "Disconnect not confirmed: cancellation, deadline or transport failure prevented cleanup; the agent may retain a debug session"
    }
}

/// Directed-UDP adapter: the observed advertisement becomes the observation records.
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> crate::advanced::UdpObservation {
    let port = endpoint.address.port();
    let Some(row) = run(endpoint, timeout, active).into_iter().next() else {
        return crate::advanced::UdpObservation {
            port,
            status: "unknown".into(),
            protocol: "Wind DeBug probe".into(),
            evidence: "UDP inventory cancelled before sending a probe".into(),
            records: Vec::new(),
        };
    };
    // Keep cleanup uncertainty even when the version exchange failed.
    let records = row
        .details
        .into_iter()
        .map(|(name, values)| crate::advanced::Record {
            kind: ID.into(),
            name,
            value: values.join("; "),
        })
        .collect();
    if row.status == "observed" {
        crate::advanced::UdpObservation {
            port,
            status: "responded".into(),
            protocol: "Wind DeBug target advertisement".into(),
            evidence: row.evidence,
            records,
        }
    } else {
        crate::advanced::UdpObservation {
            port,
            status: "unknown".into(),
            protocol: "Wind DeBug probe".into(),
            evidence: row.evidence,
            records,
        }
    }
}

#[cfg(test)]
#[path = "native_wdb_tests.rs"]
mod tests;
