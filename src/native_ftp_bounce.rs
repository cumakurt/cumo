// SPDX-License-Identifier: AGPL-3.0-only
//! Anonymous FTP PORT bounce acceptance comparison; control channel only.
//!
//! After a credential-free anonymous login on the selected endpoint, two PORT
//! commands use the peer's own IPv4 octets: high-port (80,80 → 20560) then
//! low-port (0,80 → 80). Risk requires both 2xx replies. No data connection,
//! LIST/RETR/STOR, PASV/EPSV or third-party bounce target.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, net::IpAddr, time::Duration};

const ID: &str = "native-ftp-bounce";
const TITLE: &str = "FTP PORT bounce acceptance comparison";
const PASS: &[u8] = b"PASS cumo@cumo.invalid\r\n";
const RECOMMENDATION: &str = "Disable or tightly restrict the PORT command; prefer PASV-only policy and independently verify effective bounce protection. Accepted PORT replies are not proof that an active bounce scan succeeded.";

fn reply(session: &mut Session<'_>) -> Result<(u16, Vec<String>), Error> {
    let (code, lines) = crate::native_inventory::codes(session, false)?;
    if !(200..=599).contains(&code) || lines.iter().any(|line| line.len() > 512) {
        return Err(Error::InvalidResponse);
    }
    Ok((code, lines))
}

fn command(session: &mut Session<'_>, command: &[u8]) -> Result<(u16, Vec<String>), Error> {
    session.send(command)?;
    reply(session)
}

fn port_command(ip: [u8; 4], high: u8, low: u8) -> Vec<u8> {
    format!(
        "PORT {},{},{},{},{},{}\r\n",
        ip[0], ip[1], ip[2], ip[3], high, low
    )
    .into_bytes()
}

fn ipv4_octets(endpoint: Endpoint<'_>) -> Option<[u8; 4]> {
    match endpoint.address.ip() {
        IpAddr::V4(addr) => Some(addr.octets()),
        IpAddr::V6(_) => None,
    }
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "FTP PORT bounce comparison was not assessed: {reason}. No data connection, LIST, RETR, STOR, PASV/EPSV, third-party host or credential persistence was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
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
    let Some(octets) = ipv4_octets(endpoint) else {
        return Ok(unassessed(
            "PORT bounce comparison is limited to IPv4 peers; no IPv6 EPRT probe was sent",
        ));
    };
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    if reply(&mut session)?.0 != 220 {
        return Ok(unassessed(
            "the control banner was not a complete 220 greeting",
        ));
    }
    if !endpoint.tls {
        let (code, _) = command(&mut session, b"AUTH TLS\r\n")?;
        match code {
            234 => {
                session.start_tls(endpoint.host)?;
            }
            500 | 502 | 504 => {}
            _ => {
                return Ok(unassessed(
                    "TLS policy or unsupported negotiation prevented the anonymous PORT comparison",
                ));
            }
        }
    }
    let (code, _) = command(&mut session, b"USER anonymous\r\n")?;
    let code = if code == 331 {
        command(&mut session, PASS)?.0
    } else {
        code
    };
    if code != 230 {
        return Ok(unassessed(
            "anonymous control login was not accepted; no PORT probe was sent",
        ));
    }
    let high = command(&mut session, &port_command(octets, 80, 80))?;
    let mut details = BTreeMap::from([(
        "High-port PORT".into(),
        vec![format!(
            "PORT to peer IPv4 port 20560 replied {}; no data connection opened",
            high.0
        )],
    )]);
    if !(200..=299).contains(&high.0) {
        let _ = command(&mut session, b"QUIT\r\n");
        return Ok(ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: "observed".into(),
            severity: "info".into(),
            evidence: "Anonymous control login succeeded; the high-port PORT command using the peer's own IPv4 octets was rejected. Bounce acceptance was not indicated; no data connection or third-party target was attempted.".into(),
            recommendation: RECOMMENDATION.into(),
            details,
        });
    }
    let low = command(&mut session, &port_command(octets, 0, 80))?;
    details.insert(
        "Low-port PORT".into(),
        vec![format!(
            "PORT to peer IPv4 port 80 replied {}; no data connection opened",
            low.0
        )],
    );
    let _ = command(&mut session, b"QUIT\r\n");
    if (200..=299).contains(&low.0) {
        Ok(ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: "risk_indicator".into(),
            severity: "medium".into(),
            evidence: "Anonymous control login succeeded; both high-port (20560) and low-port (80) PORT commands using the selected peer's own IPv4 octets received 2xx replies. This is a qualified FTP bounce acceptance risk indicator only; no data connection was opened and no third-party bounce target or port scan was performed.".into(),
            recommendation: RECOMMENDATION.into(),
            details,
        })
    } else {
        Ok(ResultRow {
            id: ID.into(),
            title: TITLE.into(),
            status: "observed".into(),
            severity: "info".into(),
            evidence: "Anonymous control login succeeded; high-port PORT was accepted but the low-port PORT using the peer's own IPv4 octets was rejected. Full bounce-to-privileged-ports acceptance was not indicated; no data connection or third-party target was attempted.".into(),
            recommendation: RECOMMENDATION.into(),
            details,
        })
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
    match assess(endpoint, timeout, active) {
        Ok(row) => vec![row],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_ftp_bounce_tests.rs"]
mod tests;
