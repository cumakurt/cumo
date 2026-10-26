// SPDX-License-Identifier: AGPL-3.0-only
//! SSLv3 CBC offer/selection observation only; no keys, records or application data.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};

const RECORD_HANDSHAKE: u8 = 22;
const RECORD_ALERT: u8 = 21;
const HANDSHAKE_CLIENT_HELLO: u8 = 1;
const HANDSHAKE_SERVER_HELLO: u8 = 2;
const SSL3_VERSION: u16 = 0x0300;
const CLIENT_RANDOM_LENGTH: usize = 32;
const MAX_RECORD: usize = 16384;
const MAX_RECORDS: usize = 4;
const ALERT_LEVEL_WARNING: u8 = 1;
const ALERT_LEVEL_FATAL: u8 = 2;

const CBC_SUITES: [(u16, &str); 3] = [
    (0x000A, "TLS_RSA_WITH_3DES_EDE_CBC_SHA"),
    (0x002F, "TLS_RSA_WITH_AES_128_CBC_SHA"),
    (0x0035, "TLS_RSA_WITH_AES_256_CBC_SHA"),
];

const RECOMMENDATION: &str = "Disable SSLv3 and CBC-only legacy suites where policy requires it; verify intended protocol and cipher policy with an independent TLS configuration review.";

const OBSERVED_EVIDENCE: &str = "One pinned TLS connection sends a fresh ClientHello that offers only three SSLv3 CBC cipher suites (0x000A, 0x002F, 0x0035). No handshake completion, ClientKeyExchange, keys, ChangeCipherSpec, Finished or application data is sent, computed or retried. A selected SSLv3 CBC suite is CBC-mode negotiation evidence (a POODLE precondition), not exploitability, data recovery, vulnerability or CVE proof. Servers may select differently for other offers, SNI names or client profiles. No version downgrade fallback, retry, cookie or credential is used.";

const REJECTED_EVIDENCE: &str = "One pinned TLS connection sends a fresh ClientHello that offers only three SSLv3 CBC cipher suites (0x000A, 0x002F, 0x0035). The server returned a fatal SSL/TLS alert, so no SSLv3 CBC selection was observed. A rejected offer does not prove absence of SSLv3 elsewhere: other cipher lists, SNI names, client profiles or policy may be evaluated differently. No handshake completion, version downgrade fallback, retry, cookie or credential is used.";

const MISMATCH_EVIDENCE: &str = "One pinned TLS connection sends a fresh ClientHello that offers only three SSLv3 CBC cipher suites (0x000A, 0x002F, 0x0035). The ServerHello did not select SSL 3.0 with one of those suites, so no SSLv3 CBC selection was observed. A different selection does not prove absence of SSLv3 elsewhere: other cipher lists, SNI names, client profiles or policy may be evaluated differently. No handshake completion, version downgrade fallback, retry, cookie or credential is used.";

enum Reply {
    Row(ResultRow),
    Warning,
}

fn hello() -> Result<Vec<u8>, Error> {
    let mut random = [0; CLIENT_RANDOM_LENGTH];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Crypto)?;
    let mut body = Vec::with_capacity(45);
    body.extend(SSL3_VERSION.to_be_bytes());
    body.extend(random);
    body.push(0); // Empty session ID: no resumption attempt.
    body.extend(((CBC_SUITES.len() * 2) as u16).to_be_bytes());
    for (cipher, _) in CBC_SUITES {
        body.extend(cipher.to_be_bytes());
    }
    body.push(1); // A single compression method follows.
    body.push(0); // Null compression only.
    let mut message = vec![HANDSHAKE_CLIENT_HELLO];
    message.extend((body.len() as u32).to_be_bytes()[1..].to_vec());
    message.extend(body);
    let mut record = vec![RECORD_HANDSHAKE];
    record.extend(SSL3_VERSION.to_be_bytes());
    record.extend((message.len() as u16).to_be_bytes());
    record.extend(message);
    Ok(record)
}

fn read_record(session: &mut Session<'_>) -> Result<(u8, Vec<u8>), Error> {
    let header = session.exact(5)?;
    let length = u16::from_be_bytes([header[3], header[4]]) as usize;
    if length > MAX_RECORD {
        return Err(Error::ByteLimit);
    }
    if length == 0 {
        return Err(Error::InvalidResponse);
    }
    Ok((header[0], session.exact(length)?))
}

fn cipher_name(cipher: u16) -> Option<&'static str> {
    CBC_SUITES
        .iter()
        .find(|(code, _)| *code == cipher)
        .map(|(_, name)| *name)
}

fn rejected(description: u8) -> ResultRow {
    let mut details = BTreeMap::new();
    details.insert(
        "Legacy alert response".into(),
        vec![format!(
            "Fatal alert description {description}; the server rejected the SSLv3 CBC offer"
        )],
    );
    ResultRow {
        id: "native-sslv3-cbc".into(),
        title: "SSLv3 CBC offer and cipher selection".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: REJECTED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details,
    }
}

fn selection_mismatch(version: u16, cipher: u16) -> ResultRow {
    let mut details = BTreeMap::new();
    let reason = if version != SSL3_VERSION {
        format!(
            "Server selected protocol version 0x{version:04X}; SSL 3.0 (0x0300) CBC selection was not observed"
        )
    } else {
        format!(
            "Server selected cipher suite 0x{cipher:04X} which was not offered; SSLv3 CBC selection was not observed"
        )
    };
    details.insert("ServerHello assessment".into(), vec![reason]);
    details.insert(
        "Observed cipher suite".into(),
        vec![format!("0x{cipher:04X}")],
    );
    ResultRow {
        id: "native-sslv3-cbc".into(),
        title: "SSLv3 CBC offer and cipher selection".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: MISMATCH_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details,
    }
}

fn selected(version: u16, cipher: u16, name: &str) -> ResultRow {
    let mut details = BTreeMap::new();
    details.insert(
        "Selected protocol version".into(),
        vec![format!("SSL 3.0 (0x{version:04X})")],
    );
    details.insert(
        "Selected cipher suite".into(),
        vec![format!("{name} (0x{cipher:04X})")],
    );
    details.insert(
        "Observation scope".into(),
        vec![
            "Offer/selection observation only; handshake completion, keys, ChangeCipherSpec, Finished and application data are not performed".into(),
        ],
    );
    ResultRow {
        id: "native-sslv3-cbc".into(),
        title: "SSLv3 CBC offer and cipher selection".into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: OBSERVED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details,
    }
}

fn server_hello(message: &[u8]) -> Result<ResultRow, Error> {
    if message.len() < 4 || message[0] != HANDSHAKE_SERVER_HELLO {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_be_bytes([0, message[1], message[2], message[3]]) as usize;
    if length + 4 != message.len() {
        return Err(Error::InvalidResponse);
    }
    let body = &message[4..];
    if body.len() < 38 {
        return Err(Error::InvalidResponse);
    }
    let version = u16::from_be_bytes([body[0], body[1]]);
    let session_id_length = body[34] as usize;
    let cipher_offset = 35 + session_id_length;
    if body.len() < cipher_offset + 3 {
        return Err(Error::InvalidResponse);
    }
    let cipher = u16::from_be_bytes([body[cipher_offset], body[cipher_offset + 1]]);
    if body[cipher_offset + 2] != 0 {
        return Err(Error::InvalidResponse);
    }
    match cipher_name(cipher) {
        Some(name) if version == SSL3_VERSION => Ok(selected(version, cipher, name)),
        _ => Ok(selection_mismatch(version, cipher)),
    }
}

fn classify(content_type: u8, body: &[u8]) -> Result<Reply, Error> {
    match content_type {
        RECORD_ALERT => {
            if body.len() != 2 {
                return Err(Error::InvalidResponse);
            }
            match body[0] {
                ALERT_LEVEL_WARNING => Ok(Reply::Warning),
                ALERT_LEVEL_FATAL => Ok(Reply::Row(rejected(body[1]))),
                _ => Err(Error::InvalidResponse),
            }
        }
        RECORD_HANDSHAKE => Ok(Reply::Row(server_hello(body)?)),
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
    let mut session = Session::connect(
        Endpoint {
            tls: false,
            ..endpoint
        },
        crate::native_wire::deadline(timeout),
        active,
    )?;
    session.send(&hello()?)?;
    for _ in 0..MAX_RECORDS {
        let (content_type, body) = read_record(&mut session)?;
        match classify(content_type, &body)? {
            Reply::Row(row) => return Ok(row),
            Reply::Warning => continue,
        }
    }
    Err(Error::InvalidResponse)
}

#[cfg(test)]
#[path = "native_sslv3_cbc_tests.rs"]
mod tests;
