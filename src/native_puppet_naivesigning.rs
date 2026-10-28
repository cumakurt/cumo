// SPDX-License-Identifier: AGPL-3.0-only
//! Submit a fixed probe CSR and observe Puppet autosign; best-effort cert DELETE cleanup.
use crate::{
    native_http::HeaderMetadata,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};

const ID: &str = "native-puppet-naivesigning";
const TITLE: &str = "Puppet naive autosign CSR probe";
const CERTNAME: &str = "cumo-naivesign-probe.invalid";
const BODY_LIMIT: usize = 65536;
/// Fixed RSA CSR for CN=cumo-naivesign-probe.invalid; private key is discarded and never retained.
const CSR_PEM: &str = "-----BEGIN CERTIFICATE REQUEST-----\n\
MIICbDCCAVQCAQAwJzElMCMGA1UEAwwcY3Vtby1uYWl2ZXNpZ24tcHJvYmUuaW52\n\
YWxpZDCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBALM24gR6aJ2oWziP\n\
32zgfPK37HdSfeF7/x8PeXMc4DB8VfkhcnHm+52XU7VyUfInm3jKFIpntCkps0Yg\n\
5Rg44/81fB8PmFMNvPbxrcDpm4sjtBLh1vmfWXAxZiGa85n4bWflfeb/XpPaqGjx\n\
ifXIcXNPNwYatg+x0T/yBCLzTI1goLcb0NIpriUBcC+czmjvKcixoHlaa9fXMtKq\n\
qMMfcc/9QgRZNqvY1iguN6iDsyg+uM8msYJe2c/DeQuOjqiKhbG6F8h7IVuFyh8z\n\
H6t0ZOF8JbHtVtTuFxe+4j28TROt5Aj7+G+kFXEnG1E6c3BAzsKF580dQDEGL74H\n\
Kk/9jpsCAwEAAaAAMA0GCSqGSIb3DQEBCwUAA4IBAQAygIIkT/ZY2pQOuimI/3Tz\n\
DkwljfcEGtGhufoPy2nIR1FIX1P2GXGzZ11JMdz92JxyfVp6rx5y3r+VTLQbhGPo\n\
Lt/3yyn0IuAWyd5qBSfh712jut5s/29qlAZlaB9fDUlY2p9OfiFPf+1NK39dN0+4\n\
rQnVtMpxSwlqcF+u1zcyUG3eNUEt/gD6dx+EXKX3uwVL76eY+tcUVAfRiNnZMp4a\n\
wZy7Pe+j2Aq3wfOCDpd/gz1HV6J/CeKx8dtyRxXfsILnKSj+ShQR726EXPn2qNJi\n\
jNIAmX8dqFc3Xs9cnTWI3BXMilUg9wEKrLEbXZLMaLan6cw+EnbQ15QtfDI5bJEX\n\
-----END CERTIFICATE REQUEST-----\n";
const EVIDENCE: &str = "One fixed probe CSR for CN=cumo-naivesign-probe.invalid is PUT to /puppet-ca/v1/certificate_request/<certname> on the selected peer, followed by GET /puppet-ca/v1/certificate/<certname> to observe autosign. On a signed certificate response, one best-effort DELETE of the same certificate path is issued for cleanup. Response bodies are discarded after status classification; private keys are never generated at scan time and never retained. Autosign observation is not proof of broad CA compromise";
const RECOMMENDATION: &str = "Disable naive autosign, require CSR policy/challenge validation, and independently revoke unexpected certificates";

fn path_request() -> String {
    format!("/puppet-ca/v1/certificate_request/{CERTNAME}")
}
fn path_certificate() -> String {
    format!("/puppet-ca/v1/certificate/{CERTNAME}")
}

fn discard_body(session: &mut Session<'_>, metadata: &HeaderMetadata) -> Result<(), Error> {
    if matches!(metadata.status, 204 | 304) {
        return Ok(());
    }
    if metadata.ambiguous.contains("content-length")
        || metadata.ambiguous.contains("transfer-encoding")
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(encoding) = metadata.headers.get("transfer-encoding") {
        if !encoding.eq_ignore_ascii_case("chunked") {
            return Err(Error::InvalidResponse);
        }
        session.until_eof(BODY_LIMIT)?;
        return Ok(());
    }
    if let Some(length) = metadata.headers.get("content-length") {
        if length.is_empty() || !length.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let length = length
            .parse::<usize>()
            .map_err(|_| Error::InvalidResponse)?;
        if length > BODY_LIMIT {
            return Err(Error::ByteLimit);
        }
        if length > 0 {
            session.exact(length)?;
        }
        return Ok(());
    }
    match session.until_eof(BODY_LIMIT) {
        Ok(_) | Err(Error::InvalidResponse) => Ok(()),
        Err(error) => Err(error),
    }
}

fn exchange(
    endpoint: Endpoint<'_>,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    content_type: Option<&str>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<u16, Error> {
    if !["PUT", "GET", "DELETE"].contains(&method)
        || !path.starts_with('/')
        || path.contains(['\r', '\n', ' '])
    {
        return Err(Error::InvalidResponse);
    }
    let host = crate::targets::authority(endpoint.host);
    if host.contains(['\r', '\n', ' ']) {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, deadline, active)?;
    let mut wire = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Cumo/0.1\r\nAccept: text/plain\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
        endpoint.address.port()
    );
    if let Some(body) = body {
        wire.push_str(&format!("Content-Length: {}\r\n", body.len()));
        if let Some(mime) = content_type {
            wire.push_str(&format!("Content-Type: {mime}\r\n"));
        }
    }
    wire.push_str("\r\n");
    session.send(wire.as_bytes())?;
    if let Some(body) = body {
        session.send(body)?;
    }
    let head = crate::native_http::read_stream_head(&mut session)?;
    let metadata = crate::native_http::response_head(&head).ok_or(Error::InvalidResponse)?;
    discard_body(&mut session, &metadata)?;
    Ok(metadata.status)
}

pub fn selected(port: u16, identified: &str) -> bool {
    let name = identified.to_ascii_uppercase();
    name.contains("PUPPET") || matches!(port, 8140 | 8141)
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return Vec::new();
    }
    let deadline =
        (Instant::now() + Duration::from_secs(4)).min(crate::native_wire::deadline(timeout));
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let put = exchange(
        endpoint,
        "PUT",
        &path_request(),
        Some(CSR_PEM.as_bytes()),
        Some("text/plain"),
        deadline,
        active,
    );
    let put_status = match put {
        Ok(status) => status,
        Err(Error::Cancelled) => return Vec::new(),
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("PUT CSR: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    row.details
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("PUT CSR: HTTP {put_status}"));
    if !(200..=299).contains(&put_status) && put_status != 400 {
        // 400 may mean CSR already present; still try GET.
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("CSR submission denied or unsupported".into());
        return vec![row];
    }
    let get = exchange(
        endpoint,
        "GET",
        &path_certificate(),
        None,
        None,
        deadline,
        active,
    );
    let get_status = match get {
        Ok(status) => status,
        Err(error) => {
            row.details
                .entry("Bounded exchanges".into())
                .or_default()
                .push(format!("GET certificate: not assessed: {}", error.reason()));
            return vec![row];
        }
    };
    row.details
        .entry("Bounded exchanges".into())
        .or_default()
        .push(format!("GET certificate: HTTP {get_status}"));
    if (200..=299).contains(&get_status) {
        row.status = "risk_indicator".into();
        row.severity = "high".into();
        row.details.entry("Outcome".into()).or_default().push(
            "Certificate returned after probe CSR submission; naive autosign indicator".into(),
        );
        let cleanup = exchange(
            endpoint,
            "DELETE",
            &path_certificate(),
            None,
            None,
            deadline,
            active,
        );
        let note = match cleanup {
            Ok(status) if (200..=299).contains(&status) || status == 204 => {
                format!("DELETE certificate: HTTP {status}; cleanup succeeded")
            }
            Ok(status) => format!("DELETE certificate: HTTP {status}; cleanup not confirmed"),
            Err(error) => format!(
                "DELETE certificate: not assessed: {}; cleanup not confirmed",
                error.reason()
            ),
        };
        row.details
            .entry("Cleanup disposition".into())
            .or_default()
            .push(note);
    } else {
        row.details
            .entry("Outcome".into())
            .or_default()
            .push("Certificate not returned after CSR submission; autosign not established".into());
    }
    vec![row]
}

#[cfg(test)]
#[path = "native_puppet_naivesigning_tests.rs"]
mod tests;
