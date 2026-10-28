// SPDX-License-Identifier: AGPL-3.0-only
//! Ticketbleed (CVE-2016-9244) assessment via a completed TLS 1.2 handshake that
//! yields a server-issued RFC 5077 session ticket, then one second ClientHello
//! that replays that ticket with a fresh 16-byte Session ID. A vulnerable F5
//! stack echoes a 32-byte Session ID whose first 16 bytes match the probe.
//! Leaked trailing Session ID bytes are never retained. No application data.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
    tls::TlsStream,
};
use std::{
    collections::BTreeMap,
    io::Read,
    net::TcpStream,
    time::{Duration, Instant},
};

const ID: &str = "native-tls-ticketbleed";
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const TLS10_VERSION: u16 = 0x0301;
const TLS12_VERSION: u16 = 0x0303;
const EXTENSION_SESSION_TICKET: u16 = 35;
const PROBE_SESSION_ID_LENGTH: usize = 16;
const MAX_RECORD: usize = 16384;
const MAX_TICKET: usize = 8192;
const CIPHER_SUITES: [u16; 8] = [
    0x002F, 0x0035, 0x009C, 0xC013, 0xC014, 0xC02F, 0xC030, 0xCCA8,
];

const RISK_EVIDENCE: &str = "Completed one TLS 1.2 inventory handshake that obtained a server-issued RFC 5077 session ticket, then one second ClientHello replaying that ticket with a fresh 16-byte Session ID. The ServerHello echoed a 32-byte Session ID whose first 16 bytes matched the probe. That padding signature is the CVE-2016-9244 Ticketbleed-class indicator. Trailing Session ID bytes are discarded and never retained. Not proof of memory contents, exploitability elsewhere or patch status. No application data.";

const OBSERVED_EVIDENCE: &str = "Completed one TLS 1.2 inventory handshake that obtained a server-issued RFC 5077 session ticket, then one second ClientHello replaying that ticket with a fresh 16-byte Session ID. The ServerHello echoed a 16-byte Session ID matching the probe, so Ticketbleed-class 32-byte padding was not observed on this handshake. Absence here is not proof of absence on other ports, virtual hosts, protocol versions or policy profiles. No application data.";

const NO_TICKET_EVIDENCE: &str = "Completed one TLS 1.2 inventory handshake on the selected endpoint, but the peer did not issue an RFC 5077 session ticket usable for a verified Ticketbleed resumption trigger. Without a genuine server-issued ticket a second ClientHello cannot exercise the Ticketbleed Session ID padding path. No Ticketbleed conclusion. No application data.";

const NO_HELLO_EVIDENCE: &str = "Completed one TLS 1.2 inventory handshake that obtained a server-issued RFC 5077 session ticket, then one second ClientHello replaying that ticket with a fresh 16-byte Session ID. No complete ServerHello with a qualifying Session ID was observed before closure or the deadline. No Ticketbleed conclusion. Ticket and Session ID bytes are discarded. No application data.";

const RECOMMENDATION: &str = "If Ticketbleed-class padding is observed, upgrade or reconfigure the TLS terminator per vendor guidance; re-test after change. A single handshake is not a complete estate assessment.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TicketbleedClass {
    Risk,
    Observed,
    NotAssessed,
}

/// Classify a ServerHello Session ID against the 16-byte probe SID.
/// Risk requires length 32 with a matching 16-byte prefix. Observed requires
/// an exact 16-byte echo. Trailing bytes are never returned to callers.
pub(crate) fn classify_session_id(probe: &[u8; 16], echoed: &[u8]) -> TicketbleedClass {
    if echoed.len() == 32 && echoed[..16] == *probe {
        TicketbleedClass::Risk
    } else if echoed.len() == 16 && echoed == probe {
        TicketbleedClass::Observed
    } else {
        TicketbleedClass::NotAssessed
    }
}

fn random_bytes(bytes: &mut [u8]) -> Result<(), Error> {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(bytes))
        .map_err(|_| Error::Crypto)
}

fn sni_name(host: &str) -> Result<Option<&str>, Error> {
    let host = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
        .unwrap_or(host);
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Ok(None);
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty()
        || host.len() > 253
        || !host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
    {
        return Err(Error::InvalidResponse);
    }
    Ok(Some(host))
}

fn resume_hello(
    server_name: Option<&str>,
    ticket: &[u8],
    session_id: &[u8; 16],
) -> Result<Vec<u8>, Error> {
    if ticket.is_empty() || ticket.len() > MAX_TICKET {
        return Err(Error::InvalidResponse);
    }
    let mut random = [0; 32];
    random_bytes(&mut random)?;
    let mut body = Vec::with_capacity(64 + ticket.len());
    body.extend(TLS12_VERSION.to_be_bytes());
    body.extend(random);
    body.push(PROBE_SESSION_ID_LENGTH as u8);
    body.extend(session_id);
    body.extend(((CIPHER_SUITES.len() * 2) as u16).to_be_bytes());
    for cipher in CIPHER_SUITES {
        body.extend(cipher.to_be_bytes());
    }
    body.push(1);
    body.push(0);
    let mut extensions = Vec::new();
    if let Some(host) = server_name {
        extensions.extend(0u16.to_be_bytes());
        extensions.extend(((host.len() + 5) as u16).to_be_bytes());
        extensions.extend(((host.len() + 3) as u16).to_be_bytes());
        extensions.push(0);
        extensions.extend((host.len() as u16).to_be_bytes());
        extensions.extend(host.as_bytes());
    }
    extensions.extend(EXTENSION_SESSION_TICKET.to_be_bytes());
    extensions.extend((ticket.len() as u16).to_be_bytes());
    extensions.extend(ticket);
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut message = vec![HANDSHAKE_CLIENT_HELLO];
    message.extend((body.len() as u32).to_be_bytes()[1..].to_vec());
    message.extend(body);
    let mut record = vec![RECORD_HANDSHAKE];
    record.extend(TLS10_VERSION.to_be_bytes());
    record.extend((message.len() as u16).to_be_bytes());
    record.extend(message);
    Ok(record)
}

fn read_record(session: &mut Session<'_>) -> Result<Option<(u8, Vec<u8>)>, Error> {
    let first = match session.exact(1) {
        Ok(bytes) => bytes[0],
        Err(Error::InvalidResponse) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut header = [0; 5];
    header[0] = first;
    header[1..].copy_from_slice(&session.exact(4)?);
    let version = u16::from_be_bytes([header[1], header[2]]);
    if !(TLS10_VERSION..=TLS12_VERSION).contains(&version) {
        return Err(Error::InvalidResponse);
    }
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    if length > MAX_RECORD {
        return Err(Error::ByteLimit);
    }
    if length == 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(Some((header[0], session.exact(length)?)))
}

fn parse_server_hello_session_id(message: &[u8]) -> Result<Vec<u8>, Error> {
    if message.len() < 4 || message[0] != HANDSHAKE_SERVER_HELLO {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if length < 38 || length + 4 > message.len() {
        return Err(Error::InvalidResponse);
    }
    let body = &message[4..4 + length];
    let version = u16::from_be_bytes([body[0], body[1]]);
    if !(TLS10_VERSION..=TLS12_VERSION).contains(&version) {
        return Err(Error::InvalidResponse);
    }
    let session_id_length = body[34] as usize;
    if session_id_length > 32 || body.len() < 35 + session_id_length + 3 {
        return Err(Error::InvalidResponse);
    }
    Ok(body[35..35 + session_id_length].to_vec())
}

fn obtain_ticket(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Option<Vec<u8>>, Error> {
    if !active() {
        return Err(Error::Cancelled);
    }
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Error::Deadline);
    }
    let stream =
        TcpStream::connect_timeout(&endpoint.address, remaining.min(Duration::from_secs(2)))
            .map_err(|_| Error::Connection)?;
    stream
        .set_read_timeout(Some(Duration::from_millis(200)))
        .map_err(|_| Error::Connection)?;
    stream
        .set_write_timeout(Some(Duration::from_millis(200)))
        .map_err(|_| Error::Connection)?;
    // Ticketbleed targets the RFC 5077 SessionTicket path; restrict to TLS 1.2.
    let tls = TlsStream::wrap_socket_profile_cancellable(
        stream,
        endpoint.host,
        TLS12_VERSION,
        "DEFAULT:@SECLEVEL=0",
        deadline,
        &mut *active,
    )
    .map_err(|_| Error::Connection)?;
    Ok(tls.session_ticket())
}

/// Second-connection resumption trigger used by production and fixtures.
/// The raw TLS record path uses `tls: false` so OpenSSL does not wrap the
/// ClientHello; the caller still requires the original TLS endpoint scope.
pub(crate) fn probe_with_ticket(
    endpoint: Endpoint<'_>,
    ticket: &[u8],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<(TicketbleedClass, [u8; 16]), Error> {
    if ticket.is_empty() || ticket.len() > MAX_TICKET || !endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session_id = [0u8; 16];
    random_bytes(&mut session_id)?;
    let mut session = Session::connect(
        Endpoint {
            tls: false,
            ..endpoint
        },
        crate::native_wire::deadline(timeout),
        active,
    )?;
    session.send(&resume_hello(
        sni_name(endpoint.host)?,
        ticket,
        &session_id,
    )?)?;
    for _ in 0..8 {
        let reply = match read_record(&mut session) {
            Ok(reply) => reply,
            Err(Error::Deadline | Error::InvalidResponse) => None,
            Err(error) => return Err(error),
        };
        match reply {
            Some((RECORD_HANDSHAKE, body)) => {
                let echoed = parse_server_hello_session_id(&body)?;
                return Ok((classify_session_id(&session_id, &echoed), session_id));
            }
            Some((RECORD_ALERT, _)) => {
                return Ok((TicketbleedClass::NotAssessed, session_id));
            }
            Some(_) => continue,
            None => return Ok((TicketbleedClass::NotAssessed, session_id)),
        }
    }
    Ok((TicketbleedClass::NotAssessed, session_id))
}

fn row(
    class: TicketbleedClass,
    evidence: &str,
    details: BTreeMap<String, Vec<String>>,
) -> ResultRow {
    let (status, severity, title) = match class {
        TicketbleedClass::Risk => (
            "risk_indicator",
            "high",
            "Ticketbleed-class Session ID padding (CVE-2016-9244)",
        ),
        TicketbleedClass::Observed => (
            "observed",
            "info",
            "TLS session-ticket resumption without Ticketbleed padding",
        ),
        TicketbleedClass::NotAssessed => (
            "not_assessed",
            "info",
            "Ticketbleed (CVE-2016-9244) not assessed",
        ),
    };
    ResultRow {
        id: ID.into(),
        title: title.into(),
        status: status.into(),
        severity: severity.into(),
        evidence: evidence.into(),
        recommendation: RECOMMENDATION.into(),
        details,
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    if !active() {
        return Err(Error::Cancelled);
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    let ticket = match obtain_ticket(endpoint, deadline, active)? {
        Some(ticket) => ticket,
        None => {
            return Ok(row(
                TicketbleedClass::NotAssessed,
                NO_TICKET_EVIDENCE,
                BTreeMap::from([(
                    "Session ticket".into(),
                    vec!["not issued on TLS 1.2 inventory handshake".into()],
                )]),
            ));
        }
    };
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(Error::Deadline);
    }
    if !active() {
        return Err(Error::Cancelled);
    }
    let (class, probe_sid) = probe_with_ticket(endpoint, &ticket, remaining, active)?;
    // Drop ticket material before building evidence.
    drop(ticket);
    let details = BTreeMap::from([
        (
            "Session ticket".into(),
            vec!["obtained from completed TLS 1.2 handshake; discarded after probe".into()],
        ),
        (
            "Probe Session ID length".into(),
            vec![format!("{PROBE_SESSION_ID_LENGTH}")],
        ),
        (
            "Assessment".into(),
            vec![match class {
                TicketbleedClass::Risk => {
                    "ServerHello Session ID length 32 with matching 16-byte prefix".into()
                }
                TicketbleedClass::Observed => {
                    "ServerHello Session ID length 16 matching the probe".into()
                }
                TicketbleedClass::NotAssessed => {
                    "No qualifying ServerHello Session ID for Ticketbleed classification".into()
                }
            }],
        ),
    ]);
    // Probe SID is random and discarded from serialization via not embedding it.
    let _ = probe_sid;
    Ok(row(
        class,
        match class {
            TicketbleedClass::Risk => RISK_EVIDENCE,
            TicketbleedClass::Observed => OBSERVED_EVIDENCE,
            TicketbleedClass::NotAssessed => NO_HELLO_EVIDENCE,
        },
        details,
    ))
}

#[cfg(test)]
#[path = "native_ticketbleed_tests.rs"]
mod tests;
