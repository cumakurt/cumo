// SPDX-License-Identifier: AGPL-3.0-only
//! Direct legacy ServerHello assessment only; no master key, encryption or application data.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};
const CIPHERS: [([u8; 3], &str); 7] = [
    ([1, 0, 128], "SSL2_RC4_128_WITH_MD5"),
    ([2, 0, 128], "SSL2_RC4_128_EXPORT40_WITH_MD5"),
    ([3, 0, 128], "SSL2_RC2_128_CBC_WITH_MD5"),
    ([4, 0, 128], "SSL2_RC2_128_CBC_EXPORT40_WITH_MD5"),
    ([5, 0, 128], "SSL2_IDEA_128_CBC_WITH_MD5"),
    ([6, 0, 64], "SSL2_DES_64_CBC_WITH_MD5"),
    ([7, 0, 192], "SSL2_DES_192_EDE3_CBC_WITH_MD5"),
];
pub fn applicable(service: &crate::model::Service, proxy: &str) -> bool {
    proxy.is_empty()
        && ((service.web_probe_error.is_none()
            && service.web_pages.iter().any(|page| page.scheme == "https"))
            || service
                .fingerprint
                .service_detection
                .as_ref()
                .is_some_and(|value| value.transport == "tls" && value.status != "cancelled"))
}
fn hello() -> Result<Vec<u8>, Error> {
    let mut challenge = [0; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut challenge))
        .map_err(|_| Error::Crypto)?;
    let mut body = vec![1, 0, 2, 0, (CIPHERS.len() * 3) as u8, 0, 0, 0, 32];
    for (cipher, _) in CIPHERS {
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
fn outcome(bytes: &[u8]) -> Result<ResultRow, Error> {
    let mut details = BTreeMap::new();
    let supported = if bytes.len() == 3 && bytes[0] == 0 {
        details.insert("Legacy response code".into(),vec![format!("{}; explicit error does not establish a completed SSLv2 negotiation or secure policy",u16::from_be_bytes([bytes[1],bytes[2]]))]);
        false
    } else {
        if bytes.len() < 11 || bytes[..5] != [4, 0, 1, 0, 2] {
            return Err(Error::InvalidResponse);
        }
        let cert = u16::from_be_bytes([bytes[5], bytes[6]]) as usize;
        let ciphers = u16::from_be_bytes([bytes[7], bytes[8]]) as usize;
        let connection = u16::from_be_bytes([bytes[9], bytes[10]]) as usize;
        if cert == 0
            || ciphers == 0
            || ciphers > CIPHERS.len() * 3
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
            let name = CIPHERS
                .iter()
                .find(|(code, _)| code == cipher)
                .map(|(_, name)| *name)
                .ok_or(Error::InvalidResponse)?;
            if !names.insert(name.to_owned()) {
                return Err(Error::InvalidResponse);
            }
        }
        details.insert(
            "Selected SSLv2 cipher advertisements".into(),
            names.into_iter().collect(),
        );
        details.insert("Hello assessment".into(),vec![format!("Complete version-2 ServerHello; selected X.509 RSA certificate framing validated ({cert} bytes); certificate and connection ID discarded")]);
        true
    };
    Ok(ResultRow{id:"native-sslv2".into(),title:if supported{"Obsolete SSLv2 ServerHello advertisement"}else{"SSLv2 hello assessment"}.into(),status:if supported{"risk_indicator"}else{"not_assessed"}.into(),severity:if supported{"high"}else{"info"}.into(),details,evidence:"One pinned cancellable direct legacy handshake sends a version-2 ClientHello with a fresh 32-byte challenge, no session ID and seven selected cipher identifiers. Complete two/three-byte clear-record framing and ServerHello version, session-hit/type, certificate DER/RSA framing, unique offered cipher subset and connection-ID lengths are required. A ServerHello is an obsolete-protocol exposure indicator, not authenticated identity, cipher usability, completed encryption, certificate trust, successful application access or a particular CVE. No master key, client certificate, finished/verify response, weak-cipher encryption or application data is sent. Certificate, connection ID and challenge bytes are not persisted. SSLv2 has no SNI: this is IP/port evidence, not HTTPS virtual-host policy. Direct TLS scope only; STARTTLS and proxy tunnels are not probed, and no existing TLS session is downgraded".into(),recommendation:if supported{"Disable obsolete SSLv2 support and verify intended current TLS versions, trusted certificates and application access"}else{"Verify configured protocol versions independently; an error, refusal or silence is not a clean protocol-policy result"}.into()})
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.tls {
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
    outcome(&record(&mut session)?)
}
#[cfg(test)]
#[path = "native_sslv2_tests.rs"]
mod tests;
