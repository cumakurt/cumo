// SPDX-License-Identifier: AGPL-3.0-only
//! Early ChangeCipherSpec acceptance observation only; no keys or application data.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};

const RECORD_CCS: u8 = 20;
const RECORD_ALERT: u8 = 21;
const RECORD_HANDSHAKE: u8 = 22;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const TLS10_VERSION: u16 = 0x0301;
const TLS12_VERSION: u16 = 0x0303;
const CLIENT_RANDOM_LENGTH: usize = 32;
const MAX_RECORD: usize = 16384;
const MAX_RECORDS: usize = 4;
const ALERT_LEVEL_WARNING: u8 = 1;
const ALERT_LEVEL_FATAL: u8 = 2;
const CCS_CHANGE_CIPHER_SPEC: u8 = 1;

const CIPHER_SUITES: [(u16, &str); 8] = [
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
    (0x003C, "TLS_RSA_WITH_AES_128_CBC_SHA256"),
    (0x003D, "TLS_RSA_WITH_AES_256_CBC_SHA256"),
    (0x009C, "TLS_RSA_WITH_AES_128_GCM_SHA256"),
    (0x009D, "TLS_RSA_WITH_AES_256_GCM_SHA384"),
    (0xC013, "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"),
    (0xC02F, "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
];

const RECOMMENDATION: &str = "Review TLS library and server versions for CVE-2014-0224-class early ChangeCipherSpec handling; treat acceptance as a protocol precondition and confirm with a maintained scanner and vendor guidance.";

const OBSERVED_EVIDENCE: &str = "One pinned TLS connection sent a TLS 1.0 ClientHello offering eight bounded cipher suites and an early ChangeCipherSpec record before consuming any ServerHello. The server returned a ServerHello (protocol 0x0301-0x0303) and then its own ChangeCipherSpec without the client sending ClientKeyExchange or Finished. This is early-CCS acceptance evidence, a CVE-2014-0224-class precondition. It is not exploitability, key recovery, traffic decryption or proof that a patched peer is vulnerable elsewhere. No handshake completion, ClientKeyExchange, Finished, keys, application data, renegotiation, resumption, heartbeat or retry was performed; only the pinned connection was closed.";

const ALERT_EVIDENCE: &str = "One pinned TLS connection sent a TLS 1.0 ClientHello offering eight bounded cipher suites and an early ChangeCipherSpec record before consuming any ServerHello. The server's first record was a TLS alert rejecting the early ChangeCipherSpec. A rejection is the expected hardened behaviour for this probe, but it does not prove absence of acceptance on other ports, virtual hosts, SNI names, policy profiles or software versions. No handshake completion, ClientKeyExchange, Finished, keys, application data, renegotiation, resumption, heartbeat or retry was performed.";

const NO_CCS_EVIDENCE: &str = "One pinned TLS connection sent a TLS 1.0 ClientHello offering eight bounded cipher suites and an early ChangeCipherSpec record before consuming any ServerHello. A ServerHello arrived, but no ChangeCipherSpec followed within the bounded record window; the connection then closed or the deadline expired. Early-CCS acceptance was not observed, but closure, silence or a later alert does not prove absence on other ports, virtual hosts, SNI names, policy profiles or software versions. No handshake completion, ClientKeyExchange, Finished, keys, application data, renegotiation, resumption, heartbeat or retry was performed.";

fn hello() -> Result<Vec<u8>, Error> {
    let mut random = [0; CLIENT_RANDOM_LENGTH];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Crypto)?;
    let mut body = Vec::with_capacity(55);
    body.extend(TLS10_VERSION.to_be_bytes());
    body.extend(random);
    body.push(0); // Empty session ID: no resumption attempt.
    body.extend(((CIPHER_SUITES.len() * 2) as u16).to_be_bytes());
    for (cipher, _) in CIPHER_SUITES {
        body.extend(cipher.to_be_bytes());
    }
    body.push(1); // A single compression method follows.
    body.push(0); // Null compression only. No extensions are sent.
    let mut message = vec![HANDSHAKE_CLIENT_HELLO];
    message.extend((body.len() as u32).to_be_bytes()[1..].to_vec());
    message.extend(body);
    let mut record = vec![RECORD_HANDSHAKE];
    record.extend(TLS10_VERSION.to_be_bytes());
    record.extend((message.len() as u16).to_be_bytes());
    record.extend(message);
    Ok(record)
}

fn early_change_cipher_spec() -> Vec<u8> {
    vec![RECORD_CCS, 0x03, 0x01, 0x00, 0x01, CCS_CHANGE_CIPHER_SPEC]
}

/// A clean close at a record boundary is not an error for the observation, so
/// it is reported separately from truncated peers and oversized records.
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

fn cipher_name(cipher: u16) -> Option<&'static str> {
    CIPHER_SUITES
        .iter()
        .find(|(code, _)| *code == cipher)
        .map(|(_, name)| *name)
}

fn cipher_label(cipher: u16) -> String {
    match cipher_name(cipher) {
        Some(name) => format!("{name} (0x{cipher:04X})"),
        None => format!("0x{cipher:04X} (not among offered suites)"),
    }
}

fn alert_level_name(level: u8) -> &'static str {
    match level {
        ALERT_LEVEL_WARNING => "warning",
        ALERT_LEVEL_FATAL => "fatal",
        _ => "unknown",
    }
}

/// Parse only the leading handshake message. Additional coalesced handshake
/// messages in the same record are not interpreted.
fn server_hello(message: &[u8]) -> Result<(u16, u16), Error> {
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
    if session_id_length > 32 {
        return Err(Error::InvalidResponse);
    }
    let cipher_offset = 35 + session_id_length;
    if body.len() < cipher_offset + 3 || body[cipher_offset + 2] != 0 {
        return Err(Error::InvalidResponse);
    }
    let cipher = u16::from_be_bytes([body[cipher_offset], body[cipher_offset + 1]]);
    Ok((version, cipher))
}

fn observed(version: u16, cipher: u16) -> ResultRow {
    let mut details = BTreeMap::new();
    details.insert(
        "Early ChangeCipherSpec accepted".into(),
        vec![format!(
            "The server sent ChangeCipherSpec (protocol 0x{version:04X}) after ServerHello without receiving ClientKeyExchange or Finished"
        )],
    );
    details.insert("Selected cipher suite".into(), vec![cipher_label(cipher)]);
    details.insert(
        "Observation scope".into(),
        vec![
            "Acceptance precondition only; handshake completion, keys, ClientKeyExchange, Finished and application data were not performed".into(),
        ],
    );
    ResultRow {
        id: "native-ccs-injection".into(),
        title: "Early ChangeCipherSpec acceptance".into(),
        status: "observed".into(),
        severity: "medium".into(),
        evidence: OBSERVED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details,
    }
}

fn alert_rejected(level: u8, description: u8) -> ResultRow {
    let mut details = BTreeMap::new();
    details.insert(
        "Early alert response".into(),
        vec![format!(
            "Server rejected an early ChangeCipherSpec with a TLS alert; level {level} ({}), description {description}",
            alert_level_name(level)
        )],
    );
    ResultRow {
        id: "native-ccs-injection".into(),
        title: "Early ChangeCipherSpec acceptance".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: ALERT_EVIDENCE.into(),
        recommendation: "No action based on this rejection alone; verify TLS library versions and protocol policy independently across ports and virtual hosts.".into(),
        details,
    }
}

fn no_change_cipher_spec(version: u16, cipher: u16, alert: Option<(u8, u8)>) -> ResultRow {
    let mut details = BTreeMap::new();
    details.insert(
        "ServerHello assessment".into(),
        vec!["ServerHello observed without following ChangeCipherSpec".into()],
    );
    details.insert(
        "Selected protocol version".into(),
        vec![format!("0x{version:04X}")],
    );
    details.insert("Selected cipher suite".into(), vec![cipher_label(cipher)]);
    if let Some((level, description)) = alert {
        details.insert(
            "Final alert response".into(),
            vec![format!(
                "Alert level {level} ({}), description {description}",
                alert_level_name(level)
            )],
        );
    }
    ResultRow {
        id: "native-ccs-injection".into(),
        title: "Early ChangeCipherSpec acceptance".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: NO_CCS_EVIDENCE.into(),
        recommendation: "Observe the early ChangeCipherSpec sequence again with an independent TLS test before drawing conclusions; closure or silence alone is not proof of secure handling.".into(),
        details,
    }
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

fn classify_after_server_hello(
    session: &mut Session<'_>,
    version: u16,
    cipher: u16,
) -> Result<ResultRow, Error> {
    for _ in 1..MAX_RECORDS {
        let reply = match read_record(session) {
            Ok(reply) => reply,
            Err(Error::Deadline) => return Ok(no_change_cipher_spec(version, cipher, None)),
            Err(error) => return Err(error),
        };
        let Some((content_type, body)) = reply else {
            return Ok(no_change_cipher_spec(version, cipher, None));
        };
        match content_type {
            RECORD_CCS => {
                if body != [CCS_CHANGE_CIPHER_SPEC] {
                    return Err(Error::InvalidResponse);
                }
                return Ok(observed(version, cipher));
            }
            RECORD_ALERT => {
                let (level, description) = alert_body(&body)?;
                return Ok(no_change_cipher_spec(
                    version,
                    cipher,
                    Some((level, description)),
                ));
            }
            RECORD_HANDSHAKE => continue,
            _ => return Err(Error::InvalidResponse),
        }
    }
    Ok(no_change_cipher_spec(version, cipher, None))
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(
        Endpoint {
            tls: false,
            ..endpoint
        },
        crate::native_wire::deadline(timeout),
        active,
    )?;
    let mut records = hello()?;
    records.extend(early_change_cipher_spec());
    session.send(&records)?;

    let first = match read_record(&mut session)? {
        Some(record) => record,
        None => return Err(Error::InvalidResponse),
    };
    match first.0 {
        RECORD_ALERT => {
            let (level, description) = alert_body(&first.1)?;
            Ok(alert_rejected(level, description))
        }
        RECORD_HANDSHAKE => {
            let (version, cipher) = server_hello(&first.1)?;
            classify_after_server_hello(&mut session, version, cipher)
        }
        _ => Err(Error::InvalidResponse),
    }
}

#[cfg(test)]
#[path = "native_ccs_injection_tests.rs"]
mod tests;
