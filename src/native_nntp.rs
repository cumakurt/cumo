// SPDX-License-Identifier: AGPL-3.0-only
//! NNTP capability-gated SASL/legacy NTLM metadata, stopping before authentication.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::Duration;
fn line(session: &mut Session<'_>, limit: usize) -> Result<String, Error> {
    let mut bytes = Vec::new();
    while bytes.len() < limit {
        let byte = session.exact(1)?[0];
        bytes.push(byte);
        if byte == b'\n' {
            if !bytes.ends_with(b"\r\n") {
                return Err(Error::InvalidResponse);
            }
            bytes.truncate(bytes.len() - 2);
            let value = String::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
            if value.chars().any(|c| c.is_control() && c != '\t') {
                return Err(Error::InvalidResponse);
            }
            return Ok(value);
        }
    }
    Err(Error::ByteLimit)
}
fn code(line: &str) -> Result<u16, Error> {
    if line.len() < 3
        || !line.as_bytes()[..3].iter().all(u8::is_ascii_digit)
        || (line.len() > 3 && line.as_bytes()[3] != b' ')
    {
        return Err(Error::InvalidResponse);
    }
    line[..3].parse().map_err(|_| Error::InvalidResponse)
}
#[derive(Default)]
struct Capabilities {
    starttls: bool,
    sasl: bool,
    ntlm: bool,
    generic: bool,
    legacy: bool,
}
fn capabilities(session: &mut Session<'_>) -> Result<Capabilities, Error> {
    session.send(b"CAPABILITIES\r\n")?;
    let status = code(&line(session, 512)?)?;
    if matches!(status, 500 | 501) {
        return Ok(Capabilities {
            legacy: true,
            ..Default::default()
        });
    }
    if status != 101 {
        return Err(Error::InvalidResponse);
    }
    let mut capabilities = Capabilities::default();
    let mut seen = std::collections::BTreeSet::new();
    for _ in 0..65 {
        let line = line(session, 512)?;
        if line == "." {
            return Ok(capabilities);
        }
        if seen.len() >= 64 || line.is_empty() {
            return Err(Error::ByteLimit);
        }
        let mut words = line.split_whitespace();
        let label = words
            .next()
            .ok_or(Error::InvalidResponse)?
            .to_ascii_uppercase();
        if !seen.insert(label.clone()) {
            return Err(Error::InvalidResponse);
        }
        match label.as_str() {
            "STARTTLS" => {
                if words.next().is_some() {
                    return Err(Error::InvalidResponse);
                }
                capabilities.starttls = true;
            }
            "AUTHINFO" => {
                for word in words {
                    capabilities.sasl |= word.eq_ignore_ascii_case("SASL");
                    capabilities.generic |= word.eq_ignore_ascii_case("GENERIC");
                }
            }
            "SASL" => capabilities.ntlm = words.any(|word| word.eq_ignore_ascii_case("NTLM")),
            _ => (),
        }
    }
    Err(Error::ByteLimit)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    if !matches!(code(&line(&mut session, 512)?)?, 200 | 201) {
        return Err(Error::InvalidResponse);
    }
    let mut caps = capabilities(&mut session)?;
    let mut upgraded = false;
    if !endpoint.tls && caps.starttls {
        session.send(b"STARTTLS\r\n")?;
        if code(&line(&mut session, 512)?)? != 382 {
            return Err(Error::InvalidResponse);
        }
        session.start_tls(endpoint.host)?;
        upgraded = true;
        caps = capabilities(&mut session)?;
    }
    let type1 = crate::digest::base64_encode(&crate::auth_attempt::ntlm_type1());
    let (mode, response) = if caps.sasl && caps.ntlm {
        session.send(format!("AUTHINFO SASL NTLM {type1}\r\n").as_bytes())?;
        ("Advertised SASL NTLM", line(&mut session, 11000)?)
    } else if caps.generic || caps.legacy {
        session.send(b"AUTHINFO GENERIC NTLM\r\n")?;
        if code(&line(&mut session, 512)?)? != 381 {
            return Err(Error::InvalidResponse);
        }
        session.send(format!("AUTHINFO GENERIC {type1}\r\n").as_bytes())?;
        (
            if caps.legacy {
                "Legacy GENERIC NTLM after explicit CAPABILITIES unsupported status"
            } else {
                "Advertised GENERIC NTLM"
            },
            line(&mut session, 11000)?,
        )
    } else {
        return Err(Error::InvalidResponse);
    };
    let prefix = if caps.sasl && caps.ntlm {
        "383 "
    } else {
        "381 "
    };
    let mut details = crate::native_ntlm::parse_base64(
        response
            .strip_prefix(prefix)
            .ok_or(Error::InvalidResponse)?,
    )?;
    details.insert("Negotiation path".into(), vec![mode.into()]);
    details.insert(
        "Transport".into(),
        vec![
            if endpoint.tls {
                "Previously identified TLS"
            } else if upgraded {
                "Advertised STARTTLS upgraded on the original socket"
            } else {
                "Selected plaintext transport; no credentials sent"
            }
            .into(),
        ],
    );
    Ok(ResultRow{id:"native-nntp-ntlm-info".into(),title:"NNTP NTLM target metadata".into(),status:"observed".into(),severity:"info".into(),details,evidence:"Validated NNTP greeting and complete bounded capabilities; selected advertised SASL/GENERIC or one legacy GENERIC negotiation only after explicit 500/501 unsupported CAPABILITIES. Advertised STARTTLS is upgraded on the same pinned socket with capabilities refreshed, and failures never retry plaintext. A credential-free Type-1 produced a strictly validated Type-2; challenge bytes and tokens were discarded. Names/version/time are unverified advertisements. No Type-3, login credentials, authenticated session, news group, article, post or returned-target request was sent".into(),recommendation:"Review intentional NTLM metadata disclosure and transport policy; independently verify advertised identity and effective authorization".into()})
}
#[cfg(test)]
#[path = "native_nntp_tests.rs"]
mod tests;
