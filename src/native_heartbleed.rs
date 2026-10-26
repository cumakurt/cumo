// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded RFC 6520 heartbeat echo observation only; no keys or application data.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};

const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const RECORD_HEARTBEAT: u8 = 24;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const HANDSHAKE_SERVER_HELLO_DONE: u8 = 14;
const TLS10_VERSION: u16 = 0x0301;
const TLS12_VERSION: u16 = 0x0303;
const CLIENT_RANDOM_LENGTH: usize = 32;
const EXTENSION_HEARTBEAT: u16 = 15;
const HEARTBEAT_MODE_ALLOWED: u8 = 1;
const HEARTBEAT_MODE_NOT_ALLOWED: u8 = 2;
const HEARTBEAT_REQUEST: u8 = 1;
const HEARTBEAT_RESPONSE: u8 = 2;
const HEARTBEAT_PAYLOAD: [u8; 4] = *b"CUMO";
const HEARTBEAT_PADDING_LENGTH: usize = 16;
/// One byte beyond the payload and padding actually sent. RFC 6520 requires a
/// peer to discard a heartbeat whose declared payload_length exceeds the record
/// body; the CVE-2014-0160-class defect copies the declared amount from the
/// record buffer instead. One byte is the smallest mismatch that can reveal the
/// copy without sending or eliciting an amplified payload.
const HEARTBEAT_DECLARED_LENGTH: usize = HEARTBEAT_PAYLOAD.len() + HEARTBEAT_PADDING_LENGTH + 1;
const MAX_RECORD: usize = 16384;
const MAX_HANDSHAKE_RECORDS: usize = 8;
const MAX_PROBE_RECORD: usize = 64;
const HANDSHAKE_BUFFER_LIMIT: usize = 65536;
const ALERT_LEVEL_WARNING: u8 = 1;
const ALERT_LEVEL_FATAL: u8 = 2;

const CIPHER_SUITES: [u16; 6] = [0x002F, 0x0035, 0x009C, 0xC013, 0xC02F, 0xC030];

const OBSERVED_EVIDENCE: &str = "One pinned TLS connection negotiated protocol 0x0301-0x0303 with the RFC 6520 heartbeat extension advertised as peer_allowed_to_send. After ServerHelloDone the client sent exactly one heartbeat_request whose declared payload_length (21 bytes) exceeded the 20 payload and padding bytes it actually sent, and the server replied with a heartbeat_response declaring 21 payload bytes. That oversized echo is the CVE-2014-0160-class copy signature. The single byte past the request body is never parsed, decoded, logged or stored, and no server memory content is retained. This is not proof of key compromise, memory-disclosure extent, exploitability elsewhere or any other CVE. No handshake completion, keys, application data, retry or repeat probe occurred.";

const ABSENT_EVIDENCE: &str = "One pinned TLS connection sent a TLS 1.2 ClientHello that offered the RFC 6520 heartbeat extension with peer_allowed_to_send. The ServerHello did not advertise a heartbeat extension (type 15), so no heartbeat message was sent and no reply was awaited. Absence on this single handshake is not proof that the peer is unaffected: other ports, virtual hosts, protocol versions or policy profiles may differ.";

const NOT_ALLOWED_EVIDENCE: &str = "One pinned TLS connection sent a TLS 1.2 ClientHello that offered the RFC 6520 heartbeat extension with peer_allowed_to_send. The ServerHello advertised heartbeat mode peer_not_allowed_to_send (2), and RFC 6520 forbids sending a HeartbeatRequest to such a peer, so no heartbeat message was sent. This is a protocol-capability observation, not proof of patch status, absence on other endpoints or secure configuration.";

const INCOMPLETE_EVIDENCE: &str = "One pinned TLS connection negotiated a heartbeat-capable ServerHello, but the bounded record window ended before ServerHelloDone. RFC 6520 says a request arriving during a handshake should be discarded, so no heartbeat message was sent. No absence conclusion is drawn: closure, silence or a slow peer before ServerHelloDone does not prove that heartbeat over-read is absent on other ports, virtual hosts or policy profiles.";

const HANDSHAKE_ALERT_EVIDENCE: &str = "One pinned TLS connection sent a TLS 1.2 ClientHello offering six cipher suites and the RFC 6520 heartbeat extension. The server answered with a TLS alert before ServerHelloDone, so no heartbeat message was sent. Policy rejection is normal and does not prove absence of heartbeat over-read on other ports, virtual hosts, protocol versions or client profiles.";

const PROBE_ALERT_EVIDENCE: &str = "One pinned TLS connection negotiated a heartbeat-capable ServerHello and sent exactly one heartbeat_request whose declared payload_length exceeded the bytes actually sent. The server answered with a TLS alert instead of a heartbeat response. Rejection is the expected hardened behaviour and does not prove absence on other ports, virtual hosts, protocol versions or policy profiles. No retry, repeat probe or handshake completion occurred.";

const NO_RESPONSE_EVIDENCE: &str = "One pinned TLS connection negotiated a heartbeat-capable ServerHello and sent exactly one heartbeat_request with a declared payload_length one byte beyond the bytes actually sent. No heartbeat response arrived before the connection closed or the deadline expired. RFC 6520 requires silently discarding a heartbeat whose payload_length exceeds the received body, so silence is consistent with a conforming or patched peer, but it is not proof of absence on other ports, virtual hosts or policy profiles. No retry or repeat probe occurred.";

const SHORT_RESPONSE_EVIDENCE: &str = "One pinned TLS connection negotiated a heartbeat-capable ServerHello and sent exactly one heartbeat_request with a declared payload_length one byte beyond the bytes actually sent. The server returned a heartbeat_response whose declared payload_length did not exceed the payload bytes sent, so no oversized echo was observed. This peer did not exhibit the copy signature on this handshake; other ports, virtual hosts, protocol versions and policy profiles remain unassessed. No retry or repeat probe occurred.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HeartbeatOffer {
    Absent,
    Allowed,
    NotAllowed,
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

fn hello(server_name: Option<&str>) -> Result<Vec<u8>, Error> {
    let mut random = [0; CLIENT_RANDOM_LENGTH];
    random_bytes(&mut random)?;
    let mut body = Vec::with_capacity(59);
    body.extend(TLS12_VERSION.to_be_bytes());
    body.extend(random);
    body.push(0); // Empty session ID: no resumption attempt.
    body.extend(((CIPHER_SUITES.len() * 2) as u16).to_be_bytes());
    for cipher in CIPHER_SUITES {
        body.extend(cipher.to_be_bytes());
    }
    body.push(1); // A single compression method follows.
    body.push(0); // Null compression only.
    let mut extensions = Vec::new();
    if let Some(host) = server_name {
        // RFC 6066 DNS name only, no literal IP, trailing dot or lookup.
        extensions.extend(0u16.to_be_bytes());
        extensions.extend(((host.len() + 5) as u16).to_be_bytes());
        extensions.extend(((host.len() + 3) as u16).to_be_bytes());
        extensions.push(0);
        extensions.extend((host.len() as u16).to_be_bytes());
        extensions.extend(host.as_bytes());
    }
    extensions.extend(EXTENSION_HEARTBEAT.to_be_bytes());
    extensions.extend(1u16.to_be_bytes());
    extensions.push(HEARTBEAT_MODE_ALLOWED);
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut message = vec![HANDSHAKE_CLIENT_HELLO];
    message.extend((body.len() as u32).to_be_bytes()[1..].to_vec());
    message.extend(body);
    let mut record = vec![RECORD_HANDSHAKE];
    // The record layer version of an initial ClientHello is TLS 1.0 by
    // convention while ClientHello.client_version is TLS 1.2.
    record.extend(TLS10_VERSION.to_be_bytes());
    record.extend((message.len() as u16).to_be_bytes());
    record.extend(message);
    Ok(record)
}

fn heartbeat(version: u16) -> Result<Vec<u8>, Error> {
    let mut padding = [0; HEARTBEAT_PADDING_LENGTH];
    random_bytes(&mut padding)?;
    let mut body = Vec::with_capacity(3 + HEARTBEAT_PAYLOAD.len() + HEARTBEAT_PADDING_LENGTH);
    body.push(HEARTBEAT_REQUEST);
    body.extend((HEARTBEAT_DECLARED_LENGTH as u16).to_be_bytes());
    body.extend(HEARTBEAT_PAYLOAD);
    body.extend(padding);
    let mut record = vec![RECORD_HEARTBEAT];
    record.extend(version.to_be_bytes());
    record.extend((body.len() as u16).to_be_bytes());
    record.extend(body);
    Ok(record)
}

/// A clean close at a record boundary returns `None`; a partial header is
/// malformed and is reported as such.
fn read_record(session: &mut Session<'_>) -> Result<Option<(u8, u16, Vec<u8>)>, Error> {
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
    Ok(Some((header[0], version, session.exact(length)?)))
}

/// The probe reply is expected to be a heartbeat response of at most
/// `3 + declared + 16` bytes, so a stricter cap than a handshake record bounds
/// whatever an unexpected peer sends.
fn read_probe_record(
    session: &mut Session<'_>,
    version: u16,
) -> Result<Option<(u8, Vec<u8>)>, Error> {
    let first = match session.exact(1) {
        Ok(bytes) => bytes[0],
        Err(Error::InvalidResponse) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut header = [0; 5];
    header[0] = first;
    header[1..].copy_from_slice(&session.exact(4)?);
    if u16::from_be_bytes([header[1], header[2]]) != version {
        return Err(Error::InvalidResponse);
    }
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    if length > MAX_PROBE_RECORD {
        return Err(Error::ByteLimit);
    }
    if length == 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(Some((header[0], session.exact(length)?)))
}

/// Handshake messages may be fragmented across records, so complete messages
/// are drained from the accumulating buffer in order.
fn take_message(buffer: &mut Vec<u8>) -> Result<Option<(u8, Vec<u8>)>, Error> {
    if buffer.len() < 4 {
        return Ok(None);
    }
    let length = u32::from_be_bytes([0, buffer[1], buffer[2], buffer[3]]) as usize;
    if length > HANDSHAKE_BUFFER_LIMIT - 4 {
        return Err(Error::ByteLimit);
    }
    if buffer.len() < 4 + length {
        return Ok(None);
    }
    let kind = buffer[0];
    let body = buffer[4..4 + length].to_vec();
    buffer.drain(..4 + length);
    Ok(Some((kind, body)))
}

fn server_hello(body: &[u8], sent_sni: bool) -> Result<(u16, HeartbeatOffer), Error> {
    if body.len() < 38 {
        return Err(Error::InvalidResponse);
    }
    let version = u16::from_be_bytes([body[0], body[1]]);
    if !(TLS10_VERSION..=TLS12_VERSION).contains(&version) {
        return Err(Error::InvalidResponse);
    }
    let session_id = body[34] as usize;
    if session_id > 32 || body.len() < 38 + session_id {
        return Err(Error::InvalidResponse);
    }
    let compression = 37 + session_id;
    let cipher = u16::from_be_bytes([body[compression - 2], body[compression - 1]]);
    if !CIPHER_SUITES.contains(&cipher)
        || (version < TLS12_VERSION && matches!(cipher, 0x009C | 0xC02F | 0xC030))
    {
        return Err(Error::InvalidResponse);
    }
    if body[compression] != 0 {
        return Err(Error::InvalidResponse);
    }
    let extension_offset = compression + 1;
    if extension_offset == body.len() {
        return Ok((version, HeartbeatOffer::Absent));
    }
    if body.len() < extension_offset + 2 {
        return Err(Error::InvalidResponse);
    }
    let extension_length =
        u16::from_be_bytes([body[extension_offset], body[extension_offset + 1]]) as usize;
    let mut cursor = extension_offset + 2;
    if cursor + extension_length != body.len() {
        return Err(Error::InvalidResponse);
    }
    let mut offer = HeartbeatOffer::Absent;
    let mut seen = BTreeSet::new();
    while cursor < body.len() {
        if body.len() < cursor + 4 {
            return Err(Error::InvalidResponse);
        }
        let kind = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
        let length = u16::from_be_bytes([body[cursor + 2], body[cursor + 3]]) as usize;
        // Reject unsolicited/repeated extensions (RFC 5246 7.4.1.4); a server
        // name acknowledgement has an empty extension body (RFC 6066 3).
        if !seen.insert(kind)
            || !(kind == EXTENSION_HEARTBEAT || (sent_sni && kind == 0 && length == 0))
        {
            return Err(Error::InvalidResponse);
        }
        cursor += 4;
        if body.len() < cursor + length {
            return Err(Error::InvalidResponse);
        }
        if kind == EXTENSION_HEARTBEAT {
            if length != 1 {
                return Err(Error::InvalidResponse);
            }
            offer = match body[cursor] {
                HEARTBEAT_MODE_ALLOWED => HeartbeatOffer::Allowed,
                HEARTBEAT_MODE_NOT_ALLOWED => HeartbeatOffer::NotAllowed,
                _ => return Err(Error::InvalidResponse),
            };
        }
        cursor += length;
    }
    Ok((version, offer))
}

fn alert_body(body: &[u8]) -> Result<(u8, u8), Error> {
    if body.len() != 2 {
        return Err(Error::InvalidResponse);
    }
    match body[0] {
        ALERT_LEVEL_WARNING | ALERT_LEVEL_FATAL => Ok((body[0], body[1])),
        _ => Err(Error::InvalidResponse),
    }
}

fn row(
    title: &str,
    status: &str,
    severity: &str,
    evidence: &str,
    recommendation: &str,
    details: BTreeMap<String, Vec<String>>,
) -> ResultRow {
    ResultRow {
        id: "native-ssl-heartbleed".into(),
        title: title.into(),
        status: status.into(),
        severity: severity.into(),
        evidence: evidence.into(),
        recommendation: recommendation.into(),
        details,
    }
}

fn observed(version: u16, declared: usize) -> ResultRow {
    let mut details = BTreeMap::new();
    details.insert(
        "Heartbeat request".into(),
        vec![format!(
            "One heartbeat_request; record body {} bytes, declared payload_length {HEARTBEAT_DECLARED_LENGTH} bytes for {} payload and {HEARTBEAT_PADDING_LENGTH} padding bytes",
            3 + HEARTBEAT_PAYLOAD.len() + HEARTBEAT_PADDING_LENGTH,
            HEARTBEAT_PAYLOAD.len()
        )],
    );
    details.insert(
        "Heartbeat response".into(),
        vec![format!(
            "Declared payload_length {declared} bytes exceeded the {} payload bytes sent: oversized echo observed",
            HEARTBEAT_PAYLOAD.len()
        )],
    );
    details.insert(
        "Negotiated protocol".into(),
        vec![format!("0x{version:04X}")],
    );
    details.insert(
        "Observation scope".into(),
        vec![
            "One request and one conclusive reply; the byte past the request body is never parsed or retained".into(),
        ],
    );
    row(
        "Oversized TLS heartbeat echo (Heartbleed-class)",
        "risk_indicator",
        "high",
        OBSERVED_EVIDENCE,
        "Patch or upgrade the TLS library and reissue credentials exposed to vulnerable builds; confirm affected builds with vendor guidance and an independent test.",
        details,
    )
}

fn not_assessed(
    title: &str,
    evidence: &str,
    recommendation: &str,
    key: &str,
    value: String,
) -> ResultRow {
    let mut details = BTreeMap::new();
    details.insert(key.into(), vec![value]);
    row(
        title,
        "not_assessed",
        "info",
        evidence,
        recommendation,
        details,
    )
}

fn not_probed(version: u16, reason: &str, evidence: &str, key: &str) -> ResultRow {
    not_assessed(
        "TLS heartbeat over-read assessment",
        evidence,
        "Verify heartbeat support and TLS library patch level independently across ports, virtual hosts and policy profiles.",
        key,
        format!("{reason} (negotiated protocol 0x{version:04X})"),
    )
}

fn heartbeat_reply(version: u16, body: &[u8], sent: &[u8]) -> Result<ResultRow, Error> {
    if body.len() < 3 || body[0] != HEARTBEAT_RESPONSE {
        return Err(Error::InvalidResponse);
    }
    let declared = u16::from_be_bytes([body[1], body[2]]) as usize;
    if sent.len() != HEARTBEAT_DECLARED_LENGTH - 1
        || body.len() < 3 + declared + HEARTBEAT_PADDING_LENGTH
    {
        return Err(Error::InvalidResponse);
    }
    if declared > HEARTBEAT_PAYLOAD.len() {
        // Compare only bytes we sent, including fresh random padding. The one
        // byte beyond that known prefix is never examined or retained.
        if declared != HEARTBEAT_DECLARED_LENGTH || &body[3..3 + sent.len()] != sent {
            return Err(Error::InvalidResponse);
        }
        return Ok(observed(version, declared));
    }
    if body[3..3 + declared] != sent[..declared] {
        return Err(Error::InvalidResponse);
    }
    Ok(not_assessed(
        "TLS heartbeat over-read assessment",
        SHORT_RESPONSE_EVIDENCE,
        "Verify heartbeat support and TLS library patch level independently across ports, virtual hosts and policy profiles.",
        "Heartbeat response",
        format!(
            "Declared payload_length {declared} bytes did not exceed the {} payload bytes sent",
            HEARTBEAT_PAYLOAD.len()
        ),
    ))
}

fn probe(session: &mut Session<'_>, version: u16) -> Result<ResultRow, Error> {
    let request = heartbeat(version)?;
    session.send(&request)?;
    // Exactly one reply is evaluated: the first record after the single probe.
    let reply = match read_probe_record(session, version) {
        Ok(reply) => reply,
        Err(Error::Deadline | Error::InvalidResponse) => None,
        Err(error) => return Err(error),
    };
    let Some((content_type, body)) = reply else {
        return Ok(not_assessed(
            "TLS heartbeat over-read assessment",
            NO_RESPONSE_EVIDENCE,
            "Verify heartbeat support and TLS library patch level independently across ports, virtual hosts and policy profiles; silence alone is not proof of absence.",
            "Heartbeat probe",
            "No heartbeat response arrived within the bounded window".into(),
        ));
    };
    match content_type {
        RECORD_HEARTBEAT => heartbeat_reply(version, &body, &request[8..]),
        RECORD_ALERT => {
            let (level, description) = alert_body(&body)?;
            Ok(not_assessed(
                "TLS heartbeat over-read assessment",
                PROBE_ALERT_EVIDENCE,
                "Verify heartbeat support and TLS library patch level independently across ports, virtual hosts and policy profiles; an alert alone is not proof of absence.",
                "Heartbeat probe alert",
                format!(
                    "TLS alert level {level} ({}), description {description}, answered the bounded heartbeat_request",
                    if level == ALERT_LEVEL_WARNING {
                        "warning"
                    } else {
                        "fatal"
                    }
                ),
            ))
        }
        _ => Err(Error::InvalidResponse),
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
    let server_name = sni_name(endpoint.host)?;
    let client_hello = hello(server_name)?;
    let mut session = Session::connect(
        Endpoint {
            tls: false,
            ..endpoint
        },
        crate::native_wire::deadline(timeout),
        active,
    )?;
    session.send(&client_hello)?;

    let mut buffer = Vec::new();
    let mut negotiated = None;
    let mut done = false;
    for _ in 0..MAX_HANDSHAKE_RECORDS {
        let reply = match read_record(&mut session) {
            Ok(reply) => reply,
            Err(Error::Deadline) => None,
            Err(error) => return Err(error),
        };
        let Some((content_type, _version, body)) = reply else {
            return Ok(match negotiated {
                Some((version, _)) => not_probed(
                    version,
                    "The connection closed or the deadline expired before ServerHelloDone",
                    INCOMPLETE_EVIDENCE,
                    "Handshake assessment",
                ),
                None => return Err(Error::InvalidResponse),
            });
        };
        match content_type {
            RECORD_ALERT => {
                let (level, description) = alert_body(&body)?;
                return Ok(not_assessed(
                    "TLS heartbeat over-read assessment",
                    HANDSHAKE_ALERT_EVIDENCE,
                    "Verify heartbeat support and TLS library patch level independently across ports, virtual hosts and policy profiles; an alert alone is not proof of absence.",
                    "Handshake alert",
                    format!(
                        "TLS alert level {level} ({}), description {description}, replaced ServerHello",
                        if level == ALERT_LEVEL_WARNING {
                            "warning"
                        } else {
                            "fatal"
                        }
                    ),
                ));
            }
            RECORD_HANDSHAKE => {
                buffer.extend(body);
                if buffer.len() > HANDSHAKE_BUFFER_LIMIT {
                    return Err(Error::ByteLimit);
                }
                while let Some((kind, message)) = take_message(&mut buffer)? {
                    match kind {
                        HANDSHAKE_SERVER_HELLO => {
                            if negotiated.is_some() {
                                return Err(Error::InvalidResponse);
                            }
                            let (version, offer) = server_hello(&message, server_name.is_some())?;
                            negotiated = Some((version, offer));
                            match offer {
                                HeartbeatOffer::Allowed => {}
                                HeartbeatOffer::Absent => {
                                    return Ok(not_probed(
                                        version,
                                        "ServerHello did not advertise the heartbeat extension",
                                        ABSENT_EVIDENCE,
                                        "Heartbeat extension",
                                    ));
                                }
                                HeartbeatOffer::NotAllowed => {
                                    return Ok(not_probed(
                                        version,
                                        "ServerHello advertised peer_not_allowed_to_send",
                                        NOT_ALLOWED_EVIDENCE,
                                        "Heartbeat extension",
                                    ));
                                }
                            }
                        }
                        HANDSHAKE_SERVER_HELLO_DONE => {
                            if negotiated.is_none() || !message.is_empty() || !buffer.is_empty() {
                                return Err(Error::InvalidResponse);
                            }
                            done = true;
                        }
                        // Certificate, ServerKeyExchange and CertificateRequest
                        // are framed only; no identity or trust claim is made.
                        11..=13 if negotiated.is_some() && !done => {}
                        _ => return Err(Error::InvalidResponse),
                    }
                }
            }
            _ => return Err(Error::InvalidResponse),
        }
        if done {
            break;
        }
    }
    match negotiated {
        Some((version, HeartbeatOffer::Allowed)) if done => probe(&mut session, version),
        Some((version, _)) => Ok(not_probed(
            version,
            "ServerHelloDone was not reached within the bounded record window",
            INCOMPLETE_EVIDENCE,
            "Handshake assessment",
        )),
        None => Err(Error::InvalidResponse),
    }
}

#[cfg(test)]
#[path = "native_heartbleed_tests.rs"]
mod tests;
