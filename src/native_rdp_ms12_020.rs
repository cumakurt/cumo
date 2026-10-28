// SPDX-License-Identifier: AGPL-3.0-only
//! MS12-020 RDP free-channel join indicator; no channel DoS storm.
//!
//! One classic (pre-NLA) RDP connection sequence attaches two MCS users and
//! attempts one cross-user channel join. Risk only on the documented free-channel
//! success class (`0x3e00`). At most two TCP connections; cleanup join only after
//! a positive free-channel reply. Detection only — no crash storm.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-rdp-ms12-020";
const TITLE: &str = "RDP MS12-020 free-channel join indicator";
const RECOMMENDATION: &str = "Apply MS12-020 / related Terminal Services updates, restrict RDP exposure, and require Network Level Authentication where policy allows. A free-channel join reply is a qualified CVE-2012-0152/CVE-2012-0002-associated indicator, not confirmed RCE or DoS.";
const MAX_CONNECTIONS: usize = 2;

const CONNECTION_REQUEST: &[u8] = &[
    0x03, 0x00, 0x00, 0x0b, 0x06, 0xe0, 0x00, 0x00, 0x00, 0x00, 0x00,
];
const CLASSIC_CONFIRM: &[u8] = &[
    0x03, 0x00, 0x00, 0x0b, 0x06, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
];
const CONNECT_INITIAL: &[u8] = &[
    0x03, 0x00, 0x00, 0x65, 0x02, 0xf0, 0x80, 0x7f, 0x65, 0x5b, 0x04, 0x01, 0x01, 0x04, 0x01, 0x01,
    0x01, 0x01, 0xff, 0x30, 0x19, 0x02, 0x01, 0x22, 0x02, 0x01, 0x20, 0x02, 0x01, 0x00, 0x02, 0x01,
    0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0xff, 0xff, 0x02, 0x01, 0x02, 0x30, 0x18,
    0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02,
    0x01, 0x01, 0x02, 0x01, 0xff, 0x02, 0x01, 0x02, 0x30, 0x19, 0x02, 0x01, 0xff, 0x02, 0x01, 0xff,
    0x02, 0x01, 0xff, 0x02, 0x01, 0x01, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01, 0x02, 0x02, 0xff, 0xff,
    0x02, 0x01, 0x02, 0x04, 0x00,
];
const USER_REQUEST: &[u8] = &[0x03, 0x00, 0x00, 0x08, 0x02, 0xf0, 0x80, 0x28];
const CHANNEL_JOIN_PREFIX: &[u8] = &[0x03, 0x00, 0x00, 0x0c, 0x02, 0xf0, 0x80, 0x38];
const FREE_CHANNEL_OK: &[u8] = &[0x3e, 0x00];

const RISK_EVIDENCE: &str = "One pinned classic RDP connection on the selected endpoint completed X.224 confirm, MCS Connect-Initial, two Attach-User requests, and one cross-user Channel Join Request. The peer replied with the documented free-channel success class (0x3e00). A single cleanup join for the second user channel was then sent. Detection only: at most two TCP connections, no channel join storm, no desktop session, credential or NLA Type-3. A positive result is a qualified MS12-020 / CVE-2012-0152-associated indicator and still requires independent patch verification.";

const OBSERVED_EVIDENCE: &str = "One pinned classic RDP connection on the selected endpoint completed X.224 confirm, MCS Connect-Initial, two Attach-User requests, and one cross-user Channel Join Request. The peer did not return the documented free-channel success class. This observation does not prove complete MS12-020 remediation. No channel join storm, desktop session or credential exchange was attempted.";

fn tpkt(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = session.exact(4)?;
    if bytes[..2] != [3, 0] {
        return Err(Error::InvalidResponse);
    }
    let size = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    if !(7..=256).contains(&size) {
        return Err(Error::ByteLimit);
    }
    bytes.extend(session.exact(size - 4)?);
    Ok(bytes)
}

fn attach_user(session: &mut Session<'_>) -> Result<u16, Error> {
    session.send(USER_REQUEST)?;
    let reply = tpkt(session)?;
    if reply.len() < 12 || reply[4..7] != [0x02, 0xf0, 0x80] {
        return Err(Error::InvalidResponse);
    }
    Ok(u16::from_be_bytes([reply[9], reply[10]]))
}

fn channel_join(user: u16, channel: u16) -> Vec<u8> {
    let mut packet = CHANNEL_JOIN_PREFIX.to_vec();
    packet.extend(user.to_be_bytes());
    packet.extend(channel.to_be_bytes());
    packet
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "MS12-020 free-channel indicator was not assessed: {reason}. No channel join storm, desktop session, credential or NLA Type-3 was attempted; at most {MAX_CONNECTIONS} TCP connections are used"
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
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([
            (
                "Channel join class".into(),
                vec!["0x3e00 free-channel success (documented unpatched-class reply)".into()],
            ),
            (
                "Probe scope".into(),
                vec![
                    "One classic RDP TCP connection (≤2 allowed); two Attach-User; one cross-user join; one cleanup join after risk only; no DoS storm"
                        .into(),
                ],
            ),
        ]),
    }
}

fn observed(detail: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: OBSERVED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: BTreeMap::from([("Channel join class".into(), vec![detail.into()])]),
    }
}

fn assess(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !active() {
        return Err(Error::Cancelled);
    }
    if !endpoint.is_unicast() {
        return Ok(unassessed("the selected endpoint is not a unicast address"));
    }
    if endpoint.tls {
        return Ok(unassessed(
            "classic MS12-020 channel join requires cleartext RDP; TLS/CredSSP endpoints stay unassessed",
        ));
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(CONNECTION_REQUEST)?;
    let confirm = tpkt(&mut session)?;
    if confirm != CLASSIC_CONFIRM {
        return Ok(unassessed(
            "peer did not return a classic X.224 connection confirm; NLA/CredSSP or non-RDP peers stay unassessed",
        ));
    }
    session.send(CONNECT_INITIAL)?;
    let user1 = attach_user(&mut session)?;
    let user2_raw = attach_user(&mut session)?;
    let user2_channel = user2_raw.saturating_add(1001);
    session.send(&channel_join(user1, user2_channel))?;
    let join = tpkt(&mut session)?;
    if join.len() >= 9 && join[7..9] == *FREE_CHANNEL_OK {
        // Cleanup join for the second user channel only after free-channel risk.
        let _ = session.send(&channel_join(user2_raw, user2_channel));
        let _ = tpkt(&mut session);
        return Ok(risk());
    }
    Ok(observed(&format!(
        "cross-user join reply was not free-channel success class (len={})",
        join.len()
    )))
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    match assess(endpoint, timeout, active) {
        Ok(row) => vec![row],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![crate::native_wire::failed(ID, TITLE, error)],
    }
}

#[cfg(test)]
#[path = "native_rdp_ms12_020_tests.rs"]
mod tests;
