// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed NRPE built-in version query only; no configured plugin or arbitrary command.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
#[derive(Clone, Copy)]
pub enum Version {
    V2,
    V4,
}
impl Version {
    fn number(self) -> u16 {
        match self {
            Self::V2 => 2,
            Self::V4 => 4,
        }
    }
}
fn checksum(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb88320 } else { 0 };
        }
    }
    !crc
}
fn signed(mut bytes: Vec<u8>) -> Vec<u8> {
    bytes[4..8].fill(0);
    let crc = checksum(&bytes);
    bytes[4..8].copy_from_slice(&crc.to_be_bytes());
    bytes
}
fn request(version: Version) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(version.number().to_be_bytes());
    bytes.extend(1u16.to_be_bytes());
    bytes.extend([0; 6]);
    match version {
        Version::V2 => {
            bytes.extend(b"_NRPE_CHECK\0");
            bytes.resize(1036, 0);
        }
        Version::V4 => {
            bytes.extend([0; 2]);
            bytes.extend(12u32.to_be_bytes());
            bytes.extend(b"_NRPE_CHECK\0");
        }
    }
    signed(bytes)
}
fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn response(session: &mut Session<'_>, version: Version) -> Result<Vec<u8>, Error> {
    let mut bytes = session.exact(10)?;
    if word(&bytes, 0)? != version.number() || word(&bytes, 2)? != 2 {
        return Err(Error::InvalidResponse);
    }
    match version {
        Version::V2 => bytes.extend(session.exact(1026)?),
        Version::V4 => {
            bytes.extend(session.exact(6)?);
            if word(&bytes, 10)? != 0 {
                return Err(Error::InvalidResponse);
            }
            let length = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
            if !(1..=4096).contains(&length) {
                return Err(Error::ByteLimit);
            }
            bytes.extend(session.exact(length)?);
        }
    }
    Ok(bytes)
}
fn metadata(bytes: &[u8], version: Version) -> Result<(u16, Option<String>), Error> {
    if bytes.len() < 10 || word(bytes, 0)? != version.number() || word(bytes, 2)? != 2 {
        return Err(Error::InvalidResponse);
    }
    let expected = u32::from_be_bytes(bytes[4..8].try_into().unwrap());
    let mut checked = bytes.to_vec();
    checked[4..8].fill(0);
    if checksum(&checked) != expected {
        return Err(Error::InvalidResponse);
    }
    let body = match version {
        Version::V2 => {
            if bytes.len() != 1036 {
                return Err(Error::InvalidResponse);
            }
            let buffer = &bytes[10..1034];
            let end = buffer
                .iter()
                .position(|b| *b == 0)
                .ok_or(Error::InvalidResponse)?;
            &buffer[..end]
        }
        Version::V4 => {
            if bytes.len() < 17 || word(bytes, 10)? != 0 {
                return Err(Error::InvalidResponse);
            }
            let length = u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize;
            if !(1..=4096).contains(&length)
                || bytes.len() != 16 + length
                || bytes.last() != Some(&0)
            {
                return Err(Error::InvalidResponse);
            }
            &bytes[16..bytes.len() - 1]
        }
    };
    let code = word(bytes, 8)?;
    if code > 3 {
        return Err(Error::InvalidResponse);
    }
    let version = body
        .strip_prefix(b"NRPE v")
        .and_then(|value| std::str::from_utf8(value).ok())
        .filter(|value| {
            let parts = value.split('.').collect::<Vec<_>>();
            (2..=4).contains(&parts.len())
                && parts.iter().all(|part| {
                    !part.is_empty() && part.len() <= 5 && part.bytes().all(|b| b.is_ascii_digit())
                })
        });
    Ok((
        code,
        if code == 0 {
            version.map(str::to_owned)
        } else {
            None
        },
    ))
}
pub fn run(
    endpoint: Endpoint<'_>,
    version: Version,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&request(version))?;
    let (code, advertised) = metadata(&response(&mut session, version)?, version)?;
    let observed = advertised.is_some();
    let mut details = BTreeMap::from([
        (
            "Validated transport".into(),
            vec![if endpoint.tls { "tls" } else { "tcp" }.into()],
        ),
        (
            "Protocol profile".into(),
            vec![format!(
                "NRPE wire version {}; no downgrade or retry",
                version.number()
            )],
        ),
        ("Result code".into(), vec![code.to_string()]),
    ]);
    if let Some(version) = advertised {
        details.insert("Daemon version advertisement".into(), vec![version]);
    } else {
        details.insert("Version assessment".into(),vec!["Not assessed: non-success or unsupported built-in version response; output discarded without plugin/command interpretation".into()]);
    }
    Ok(ResultRow { id:"native-nrpe-version".into(),title:"NRPE built-in daemon version advertisement".into(),status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"One pinned cancellable fixed _NRPE_CHECK built-in query, with no argument or configured plugin name. Default wire v4 has a bounded complete length; explicit v2 uses its fixed 1036-byte frame. Version/type, complete frame and CRC32 must validate before the result code and narrow numeric version advertisement are retained. Output, padding and non-version contents are discarded. TLS is preserved with no plaintext, legacy-profile or anonymous-cipher fallback. This is partial NRPE inventory: plugin/command enumeration, system/load/user/process checks and effective command authorization remain unassessed. No configured monitoring plugin, arbitrary command, argument, shell expression, credential or returned target is used; version text is not installed-product/OS, certificate-trust or vulnerability proof".into(),
        recommendation:"Restrict monitoring-agent reachability and independently review daemon maintenance, TLS trust and configured plugin/argument authorization".into() })
}
/// Explicit monitoring inventory only: configured command names, never arguments.
/// Callers must gate this on the operator's configured read-only check opt-in.
pub fn configured(
    endpoint: Endpoint<'_>,
    version: Version,
    checks: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast()
        || checks.is_empty()
        || checks.len() > 16
        || checks.iter().any(|name| {
            name.is_empty()
                || name.len() > 64
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    {
        return Err(Error::InvalidResponse);
    }
    let deadline = crate::native_wire::deadline(timeout);
    let mut details = BTreeMap::new();
    let mut observed = false;
    for name in checks {
        let outcome = (|| {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            let mut packet = request(version);
            match version {
                Version::V2 => {
                    packet[10..].fill(0);
                    packet[10..10 + name.len()].copy_from_slice(name.as_bytes());
                }
                Version::V4 => {
                    packet.truncate(16);
                    packet[12..16].copy_from_slice(&((name.len() + 1) as u32).to_be_bytes());
                    packet.extend(name.as_bytes());
                    packet.push(0);
                }
            }
            session.send(&signed(packet))?;
            let bytes = response(&mut session, version)?;
            let (code, _) = metadata(&bytes, version)?;
            let start = if matches!(version, Version::V2) {
                10
            } else {
                16
            };
            let body = &bytes[start..];
            let end = body
                .iter()
                .position(|b| *b == 0)
                .ok_or(Error::InvalidResponse)?;
            let output = std::str::from_utf8(&body[..end]).map_err(|_| Error::InvalidResponse)?;
            if output
                .chars()
                .any(|c| c.is_control() && c != '\n' && c != '\r' && c != '\t')
            {
                return Err(Error::InvalidResponse);
            }
            let mut output = output.split_whitespace().collect::<Vec<_>>().join(" ");
            while output.len() > 400 {
                output.pop();
            }
            Ok(format!("plugin result {code}: {output}"))
        })();
        details.insert(
            name.clone(),
            vec![match outcome {
                Ok(value) => {
                    observed = true;
                    value
                }
                Err(error) => format!("Not assessed: {}", error.reason()),
            }],
        );
    }
    Ok(ResultRow { id: "native-nrpe-configured-checks".into(),
        title: "Configured NRPE read-only monitoring checks".into(), status: if observed { "observed" } else { "not_assessed" }.into(),
        severity: "info".into(), details,
        evidence: "Explicitly configured read-only NRPE check names only, one bounded request each under one deadline. No arguments, shell text, command guessing, profile downgrade or returned peers. CRC/type/version framing is validated before projecting bounded plugin results; plugin output is an unverified monitoring report and failures do not establish access or secure configuration".into(),
        recommendation: "Review the selected checks and NRPE command/argument authorization".into() })
}

#[cfg(test)]
#[path = "native_nrpe_tests.rs"]
mod tests;
