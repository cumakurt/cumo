// SPDX-License-Identifier: AGPL-3.0-only
//! SSLv2 / DROWN-related weak-cipher capability observation.
//!
//! At most two pinned ClientHello probes. A risk_indicator requires a complete
//! ServerHello that advertises or accepts a General-DROWN weak cipher
//! (export40 or single-DES). No master key, encryption, application data, or
//! handshake storm.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};

const ID: &str = "native-sslv2-drown";
const TITLE: &str = "SSLv2 DROWN-related weak cipher advertisement";
const RECOMMENDATION: &str = "Disable SSLv2 and export/single-DES legacy suites; verify current TLS versions and certificate reuse independently. A weak-cipher advertisement is not DROWN exploit proof";

const ALL_CIPHERS: [([u8; 3], &str); 7] = [
    ([1, 0, 128], "SSL2_RC4_128_WITH_MD5"),
    ([2, 0, 128], "SSL2_RC4_128_EXPORT40_WITH_MD5"),
    ([3, 0, 128], "SSL2_RC2_128_CBC_WITH_MD5"),
    ([4, 0, 128], "SSL2_RC2_128_CBC_EXPORT40_WITH_MD5"),
    ([5, 0, 128], "SSL2_IDEA_128_CBC_WITH_MD5"),
    ([6, 0, 64], "SSL2_DES_64_CBC_WITH_MD5"),
    ([7, 0, 192], "SSL2_DES_192_EDE3_CBC_WITH_MD5"),
];

/// Export40 and single-DES suites that enable General DROWN.
const WEAK_CIPHERS: [([u8; 3], &str); 3] = [
    ([2, 0, 128], "SSL2_RC4_128_EXPORT40_WITH_MD5"),
    ([4, 0, 128], "SSL2_RC2_128_CBC_EXPORT40_WITH_MD5"),
    ([6, 0, 64], "SSL2_DES_64_CBC_WITH_MD5"),
];

const RISK_EVIDENCE: &str = "At most two pinned cancellable direct SSLv2 ClientHello probes observed a complete ServerHello that advertised or accepted a General-DROWN weak cipher (export40 or single-DES). This is a DROWN-related configuration/capability indicator associated with CVE-2016-0800 family preconditions, not authenticated identity, completed encryption, certificate trust, key recovery, Special/General DROWN exploitability or CVE proof. No master key, ClientMasterKey, Finished, application data or handshake storm was sent. Certificate and connection-ID bytes are discarded. Direct TLS scope only; STARTTLS and proxy tunnels are not probed.";

const NOT_ASSESSED_EVIDENCE: &str = "At most two pinned cancellable direct SSLv2 ClientHello probes did not observe a complete ServerHello advertising or accepting a General-DROWN weak cipher (export40 or single-DES). SSLv2 without those suites, errors, refusals and silence do not establish DROWN-related weak configuration or a secure policy. No master key, encryption or application data was sent.";

fn is_weak(name: &str) -> bool {
    WEAK_CIPHERS.iter().any(|(_, weak)| *weak == name)
}

fn hello(ciphers: &[([u8; 3], &str)]) -> Result<Vec<u8>, Error> {
    let mut challenge = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut challenge))
        .map_err(|_| Error::Crypto)?;
    let mut body = vec![1, 0, 2, 0, (ciphers.len() * 3) as u8, 0, 0, 0, 32];
    for (cipher, _) in ciphers {
        body.extend(cipher);
    }
    body.extend(challenge);
    let mut bytes = ((body.len() as u16) | 0x8000).to_be_bytes().to_vec();
    bytes.extend(body);
    Ok(bytes)
}

fn record(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let header = session.exact(2)?;
    if header[0] & 0xc0 == 0x40 {
        return Err(Error::InvalidResponse);
    }
    let length = if header[0] & 0x80 != 0 {
        u16::from_be_bytes([header[0] & 0x7f, header[1]]) as usize
    } else {
        if session.exact(1)? != [0] {
            return Err(Error::InvalidResponse);
        }
        u16::from_be_bytes([header[0] & 0x3f, header[1]]) as usize
    };
    if !(1..=16384).contains(&length) {
        return Err(Error::ByteLimit);
    }
    session.exact(length)
}

enum HelloOutcome {
    /// Complete ServerHello with unique offered cipher names.
    ServerHello { ciphers: BTreeSet<String> },
    /// Explicit SSLv2 error record; not a completed negotiation.
    ErrorCode(u16),
}

fn parse_hello(bytes: &[u8], offered: &[([u8; 3], &str)]) -> Result<HelloOutcome, Error> {
    if bytes.len() == 3 && bytes[0] == 0 {
        return Ok(HelloOutcome::ErrorCode(u16::from_be_bytes([
            bytes[1], bytes[2],
        ])));
    }
    if bytes.len() < 11 || bytes[..5] != [4, 0, 1, 0, 2] {
        return Err(Error::InvalidResponse);
    }
    let cert = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
    let ciphers = u16::from_be_bytes([bytes[7], bytes[8]]) as usize;
    let connection = u16::from_be_bytes([bytes[9], bytes[10]]) as usize;
    if cert == 0
        || ciphers == 0
        || ciphers > offered.len() * 3
        || !ciphers.is_multiple_of(3)
        || !(16..=32).contains(&connection)
        || 11 + cert + ciphers + connection != bytes.len()
    {
        return Err(Error::InvalidResponse);
    }
    let certificate = &bytes[11..11 + cert];
    if crate::native_certificate::rsa_key(certificate)?.is_none() {
        return Err(Error::InvalidResponse);
    }
    let mut names = BTreeSet::new();
    for cipher in bytes[11 + cert..11 + cert + ciphers].chunks_exact(3) {
        let name = offered
            .iter()
            .find(|(code, _)| code.as_slice() == cipher)
            .map(|(_, name)| *name)
            .ok_or(Error::InvalidResponse)?;
        if !names.insert(name.to_owned()) {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(HelloOutcome::ServerHello { ciphers: names })
}

fn exchange(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    ciphers: &[([u8; 3], &str)],
) -> Result<HelloOutcome, Error> {
    let mut session = Session::connect(
        Endpoint {
            tls: false,
            ..endpoint
        },
        crate::native_wire::deadline(timeout),
        active,
    )?;
    session.send(&hello(ciphers)?)?;
    parse_hello(&record(&mut session)?, ciphers)
}

fn risk(advertised: BTreeSet<String>, forced: bool) -> ResultRow {
    let weak: Vec<String> = advertised.iter().filter(|n| is_weak(n)).cloned().collect();
    let mut details = BTreeMap::from([
        (
            "Selected SSLv2 cipher advertisements".into(),
            advertised.into_iter().collect(),
        ),
        ("General-DROWN weak cipher advertisements".into(), weak),
        (
            "Observation scope".into(),
            vec![if forced {
                "Second ClientHello offered only export40/single-DES; ServerHello accepted a weak suite".into()
            } else {
                "First ClientHello offered the seven selected SSLv2 suites; ServerHello advertised a weak suite".into()
            }],
        ),
    ]);
    details.insert(
        "Advisory framing".into(),
        vec![
            "Capability indicator for DROWN-related weak SSLv2 configurations (CVE-2015-3197 / CVE-2016-0703 / CVE-2016-0800 family); not exploit proof".into(),
        ],
    );
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        details,
        evidence: RISK_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn not_assessed(details: BTreeMap<String, Vec<String>>) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details,
        evidence: NOT_ASSESSED_EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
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
    let first = exchange(endpoint, timeout, active, &ALL_CIPHERS)?;
    match first {
        HelloOutcome::ErrorCode(code) => Ok(not_assessed(BTreeMap::from([(
            "Legacy response code".into(),
            vec![format!(
                "{code}; explicit error does not establish DROWN-related weak cipher support"
            )],
        )]))),
        HelloOutcome::ServerHello { ciphers } => {
            if ciphers.iter().any(|n| is_weak(n)) {
                return Ok(risk(ciphers, false));
            }
            // Second probe only when SSLv2 worked without advertising weak suites.
            match exchange(endpoint, timeout, active, &WEAK_CIPHERS) {
                Ok(HelloOutcome::ServerHello { ciphers: forced })
                    if forced.iter().any(|n| is_weak(n)) =>
                {
                    Ok(risk(forced, true))
                }
                Ok(HelloOutcome::ServerHello { ciphers: other }) => {
                    Ok(not_assessed(BTreeMap::from([
                        (
                            "Selected SSLv2 cipher advertisements".into(),
                            ciphers.into_iter().collect(),
                        ),
                        (
                            "Forced weak-cipher probe".into(),
                            vec![format!(
                                "ServerHello without General-DROWN weak suites ({})",
                                other.into_iter().collect::<Vec<_>>().join(", ")
                            )],
                        ),
                    ])))
                }
                Ok(HelloOutcome::ErrorCode(code)) => Ok(not_assessed(BTreeMap::from([
                    (
                        "Selected SSLv2 cipher advertisements".into(),
                        ciphers.into_iter().collect(),
                    ),
                    (
                        "Forced weak-cipher probe".into(),
                        vec![format!(
                            "error {code}; General-DROWN weak cipher acceptance was not observed"
                        )],
                    ),
                ]))),
                Err(_) => Ok(not_assessed(BTreeMap::from([
                    (
                        "Selected SSLv2 cipher advertisements".into(),
                        ciphers.into_iter().collect(),
                    ),
                    (
                        "Forced weak-cipher probe".into(),
                        vec![
                            "Inconclusive; General-DROWN weak cipher acceptance was not observed"
                                .into(),
                        ],
                    ),
                ]))),
            }
        }
    }
}

#[cfg(test)]
#[path = "native_sslv2_drown_tests.rs"]
mod tests;
