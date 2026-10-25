// SPDX-License-Identifier: AGPL-3.0-only
//! Legacy SSH1 public-key advertisement only; no session key, encryption, user or authentication.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ if crc & 1 != 0 { 0xedb88320 } else { 0 };
        }
    }
    crc
}
fn payload(length: usize, bytes: &[u8]) -> Result<&[u8], Error> {
    if !(5..=16384).contains(&length) {
        return Err(Error::ByteLimit);
    }
    let padding = 8 - (length % 8);
    if bytes.len() != length + padding {
        return Err(Error::InvalidResponse);
    }
    let end = bytes.len() - 4;
    if crc32(&bytes[..end]) != u32::from_be_bytes(bytes[end..].try_into().unwrap()) {
        return Err(Error::InvalidResponse);
    }
    Ok(&bytes[padding..end])
}
fn take<'a>(bytes: &mut &'a [u8], count: usize) -> Result<&'a [u8], Error> {
    let value = bytes.get(..count).ok_or(Error::InvalidResponse)?;
    *bytes = &bytes[count..];
    Ok(value)
}
fn integer(bytes: &mut &[u8]) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(take(bytes, 4)?.try_into().unwrap()))
}
fn mpint<'a>(
    bytes: &mut &'a [u8],
    minimum: usize,
    maximum: usize,
) -> Result<(usize, &'a [u8]), Error> {
    let bits = u16::from_be_bytes(take(bytes, 2)?.try_into().unwrap()) as usize;
    if !(minimum..=maximum).contains(&bits) {
        return Err(Error::InvalidResponse);
    }
    let value = take(bytes, bits.div_ceil(8))?;
    let actual = value.len() * 8 - value[0].leading_zeros() as usize;
    if actual != bits {
        return Err(Error::InvalidResponse);
    }
    Ok((bits, value))
}
fn key(bytes: &mut &[u8]) -> Result<usize, Error> {
    let declared = integer(bytes)? as usize;
    let (_, exponent) = mpint(bytes, 2, 64)?;
    let mut encoded = [0; 8];
    encoded[8 - exponent.len()..].copy_from_slice(exponent);
    let exponent = u64::from_be_bytes(encoded);
    let (bits, modulus) = mpint(bytes, 512, 16384)?;
    if declared != bits
        || exponent < 3
        || exponent & 1 == 0
        || modulus.last().is_none_or(|byte| byte & 1 == 0)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(bits)
}
fn public_key(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut input = bytes;
    if take(&mut input, 1)? != [2] {
        return Err(Error::InvalidResponse);
    }
    take(&mut input, 8)?;
    let server = key(&mut input)?;
    let host = key(&mut input)?;
    let flags = integer(&mut input)?;
    let ciphers = integer(&mut input)?;
    let authentication = integer(&mut input)?;
    if !input.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(BTreeMap::from([
        (
            "Server RSA key-size advertisement".into(),
            vec![server.to_string()],
        ),
        (
            "Host RSA key-size advertisement".into(),
            vec![host.to_string()],
        ),
        (
            "Raw protocol capability advertisements".into(),
            vec![format!(
                "flags=0x{flags:08x}; ciphers=0x{ciphers:08x}; authentication=0x{authentication:08x}; masks are not successful negotiations or logins"
            )],
        ),
    ]))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut advertised = None;
    for _ in 0..16 {
        let line = session.line()?;
        if let Some(rest) = line.strip_prefix("SSH-") {
            if line.len() > 253 || !line.is_ascii() {
                return Err(Error::InvalidResponse);
            }
            let (version, software) = rest.split_once('-').ok_or(Error::InvalidResponse)?;
            if software.split_whitespace().next().is_none() {
                return Err(Error::InvalidResponse);
            }
            if !matches!(version, "2.0" | "1.99" | "1.5") {
                return Err(Error::InvalidResponse);
            }
            advertised = Some(version.to_owned());
            break;
        }
    }
    let advertised = advertised.ok_or(Error::InvalidResponse)?;
    let legacy = advertised != "2.0";
    let mut details = BTreeMap::from([(
        "Server identification protocol advertisement".into(),
        vec![advertised],
    )]);
    if legacy {
        session.send(b"SSH-1.5-Cumo_0.1\r\n")?;
        let length = u32::from_be_bytes(session.exact(4)?.try_into().unwrap()) as usize;
        if !(5..=16384).contains(&length) {
            return Err(Error::ByteLimit);
        }
        let packet = session.exact(length + 8 - (length % 8))?;
        details.extend(public_key(payload(length, &packet)?)?);
        details.insert("Legacy protocol assessment".into(),vec!["A complete supported SSH1 public-key advertisement followed the selected SSH-1.5 identification; obsolete protocol exposure indicator only".into()]);
    } else {
        details.insert("Legacy protocol assessment".into(),vec!["This connection advertised SSH-2.0; no legacy client identification was sent. This is not proof of all server policy or alternate-profile behavior".into()]);
    }
    Ok(ResultRow{id:"native-sshv1".into(),title:if legacy{"Obsolete SSH1 protocol advertisement"}else{"SSH protocol-version advertisement"}.into(),status:if legacy{"risk_indicator"}else{"observed"}.into(),severity:if legacy{"high"}else{"info"}.into(),details,evidence:"One pinned cancellable connection reads a bounded SSH identification. Only advertised SSH-1.5/1.99 profiles receive a fixed SSH-1.5 client identification. A legacy indicator requires complete bounded packet length/padding/CRC32, message type and canonical supported public RSA field framing; a banner or short prefix alone is insufficient. CRC32 detects framing errors and does not authenticate the server. Public-key fields, cookie, software comments and pre-banner contents are discarded; only key sizes and raw capability masks remain. No session key, weak-cipher negotiation, encryption, username, authentication, credential, forwarding, channel or shell data is sent. The indicator does not establish server-key possession, trusted host/vendor/OS identity, successful login or a particular CVE. Observed TLS wrapping is preserved without plaintext fallback".into(),recommendation:if legacy{"Disable SSH protocol version 1 and verify intended SSH2 access, algorithms and trusted host keys"}else{"Maintain SSH2-only policy and verify actual configuration and trusted host keys independently"}.into()})
}
#[cfg(test)]
#[path = "native_ssh1_tests.rs"]
mod tests;
