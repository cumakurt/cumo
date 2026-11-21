// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Kerberos 5 client for an SMB2 session, driven from an existing
//! `kinit` credential cache.
//!
//! Scope, deliberately narrow:
//!
//! * aes128-cts-hmac-sha1-96 (etype 17) and aes256-cts-hmac-sha1-96 (18) are
//!   the only enctypes accepted for the ticket-granting key and for the
//!   service session key. Older enctypes are refused, never downgraded.
//! * The KDC address comes from `krb5.conf`; DNS SRV discovery is not used.
//! * Only TGS-REQ is sent. Initial credentials must already exist in the
//!   cache, so no password is ever handled here.
//! * SPNEGO wraps one mechanism (Kerberos 5). NTLM fallback is never offered
//!   from this path, so a server that refuses Kerberos fails the session
//!   instead of silently authenticating with a weaker mechanism.

use crate::kerberos_ccache::{self, CcFile};
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream, ToSocketAddrs},
    path::Path,
    time::{Duration, Instant},
};

/// KDC frames are small; a larger reply is not a valid Kerberos message.
const MAX_KDC_FRAME: usize = 64 * 1024;
const MAX_TOKEN: usize = 64 * 1024;
const KRB5_OID: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02];
const SPNEGO_OID: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x02];

// ---------------------------------------------------------------------------
// DER
// ---------------------------------------------------------------------------

fn der_length(length: usize) -> Vec<u8> {
    if length < 0x80 {
        return vec![length as u8];
    }
    let bytes = length.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let mut out = vec![0x80 | (bytes.len() - start) as u8];
    out.extend_from_slice(&bytes[start..]);
    out
}

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(content.len() + 6);
    out.push(tag);
    out.extend_from_slice(&der_length(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_sequence(parts: &[Vec<u8>]) -> Vec<u8> {
    der(0x30, &parts.concat())
}

fn der_explicit(number: u8, content: &[u8]) -> Vec<u8> {
    der(0xa0 | number, content)
}

/// Minimal positive DER INTEGER. Kerberos values used here are small
/// non-negative numbers; a leading zero is added when the high bit is set.
fn der_integer(value: u64) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len() - 1);
    let mut content = bytes[start..].to_vec();
    if content[0] & 0x80 != 0 {
        content.insert(0, 0);
    }
    der(0x02, &content)
}

fn der_octet_string(value: &[u8]) -> Vec<u8> {
    der(0x04, value)
}

fn der_bit_string(value: &[u8], unused_bits: u8) -> Vec<u8> {
    let mut content = Vec::with_capacity(value.len() + 1);
    content.push(unused_bits);
    content.extend_from_slice(value);
    der(0x03, &content)
}

fn der_general_string(value: &str) -> Vec<u8> {
    der(0x1b, value.as_bytes())
}

fn der_generalized_time(value: u32) -> Vec<u8> {
    der(0x18, format_utc(value).as_bytes())
}

#[derive(Clone, Copy)]
struct Tlv<'a> {
    tag: u8,
    content: &'a [u8],
}

impl<'a> Tlv<'a> {
    fn children(&self) -> Result<Vec<Tlv<'a>>, String> {
        let mut rest = self.content;
        let mut out = Vec::new();
        while !rest.is_empty() {
            out.push(read_tlv(&mut rest)?);
        }
        Ok(out)
    }

    fn child(&self, tag: u8) -> Option<Tlv<'a>> {
        self.children()
            .ok()?
            .into_iter()
            .find(|child| child.tag == tag)
    }

    fn integer(&self) -> Result<u64, String> {
        if self.tag != 0x02 || self.content.is_empty() || self.content.len() > 8 {
            return Err("Invalid Kerberos integer".into());
        }
        let mut value = 0u64;
        for byte in self.content {
            value = value.checked_shl(8).ok_or("Kerberos integer overflow")? | u64::from(*byte);
        }
        Ok(value)
    }

    fn text(&self) -> Result<&'a str, String> {
        std::str::from_utf8(self.content).map_err(|_| "Kerberos string is not UTF-8".into())
    }

    /// Context-specific fields in Kerberos are explicit: the tagged value
    /// contains one complete inner TLV (RFC 4120 module uses EXPLICIT TAGS).
    fn inner(&self) -> Result<Tlv<'a>, String> {
        let mut rest = self.content;
        let inner = read_tlv(&mut rest)?;
        if !rest.is_empty() {
            return Err("Trailing bytes inside a tagged Kerberos field".into());
        }
        Ok(inner)
    }

    fn explicit_integer(&self) -> Result<u64, String> {
        self.inner()?.integer()
    }

    fn explicit_text(&self) -> Result<&'a str, String> {
        self.inner()?.text()
    }

    fn explicit_octets(&self) -> Result<&'a [u8], String> {
        let inner = self.inner()?;
        if inner.tag != 0x04 || inner.content.is_empty() {
            return Err("Kerberos field is not an OCTET STRING".into());
        }
        Ok(inner.content)
    }
}

/// Kerberos application tags wrap the sequence explicitly, so `[APPLICATION n]`
/// contains a complete SEQUENCE. Some producers omit the wrapper for the
/// encrypted KDC parts; both forms are accepted.
fn application_sequence(tlv: Tlv<'_>, application: u8) -> Result<Tlv<'_>, String> {
    let tlv = if tlv.tag == application {
        tlv.inner()?
    } else {
        tlv
    };
    if tlv.tag != 0x30 {
        return Err("Kerberos message is not a sequence".into());
    }
    Ok(tlv)
}

fn read_tlv<'a>(rest: &mut &'a [u8]) -> Result<Tlv<'a>, String> {
    let mut header = *rest;
    if header.len() < 2 {
        return Err("Truncated Kerberos DER".into());
    }
    let tag = header[0];
    let first = header[1];
    let (length, header_length) = if first & 0x80 == 0 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7f) as usize;
        if count == 0 || count > 4 || header.len() < 2 + count {
            return Err("Unsupported Kerberos DER length".into());
        }
        let mut length = 0usize;
        for byte in &header[2..2 + count] {
            length = length
                .checked_mul(256)
                .and_then(|value| value.checked_add(*byte as usize))
                .ok_or("Kerberos DER length overflow")?;
        }
        (length, 2 + count)
    };
    let end = header_length
        .checked_add(length)
        .filter(|end| *end <= header.len())
        .ok_or("Truncated Kerberos DER value")?;
    let content = &header[header_length..end];
    *rest = &header[end..];
    Ok(Tlv { tag, content })
}

// ---------------------------------------------------------------------------
// Time
// ---------------------------------------------------------------------------

/// GeneralizedTime in the Kerberos profile: UTC, `YYYYMMDDHHMMSSZ`.
pub fn format_utc(seconds: u32) -> String {
    let days = (seconds / 86_400) as i64;
    let rest = seconds % 86_400;
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}{month:02}{day:02}{:02}{:02}{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

/// Howard Hinnant's civil-from-days algorithm, proleptic Gregorian calendar.
fn civil_from_days(days_since_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_epoch + 719_468;
    let era = z.div_euclid(146_097);
    let day_of_era = z.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let year = year_of_era + era * 400;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let mp = (5 * day_of_year + 2) / 153;
    let day = (day_of_year - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

pub fn now_utc() -> u32 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs().min(u64::from(u32::MAX)) as u32)
        .unwrap_or(0)
}

fn parse_utc(value: &str) -> Option<u32> {
    let bytes = value.as_bytes();
    if bytes.len() != 15 || bytes[14] != b'Z' {
        return None;
    }
    let number = |start: usize, length: usize| -> Option<i64> {
        std::str::from_utf8(&bytes[start..start + length])
            .ok()?
            .parse::<i64>()
            .ok()
    };
    let (year, month, day) = (number(0, 4)?, number(4, 2)?, number(6, 2)?);
    let (hour, minute, second) = (number(8, 2)?, number(10, 2)?, number(12, 2)?);
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month as u32, day as u32);
    if civil_from_days(days) != (year, month as u32, day as u32) {
        return None;
    }
    let seconds = days * 86_400 + hour * 3600 + minute * 60 + second;
    u32::try_from(seconds).ok()
}

fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let month = i64::from(month);
    let day = i64::from(day);
    let day_of_year = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

// ---------------------------------------------------------------------------
// krb5.conf
// ---------------------------------------------------------------------------

pub struct RealmConfig {
    pub realm: String,
    pub kdcs: Vec<(String, u16)>,
}

impl RealmConfig {
    /// Resolve the realm and its KDCs from `KRB5_CONFIG` (default
    /// `/etc/krb5.conf`). Only `[libdefaults] default_realm` and explicit
    /// `[realms]` KDC entries are read.
    pub fn load(realm: &str) -> Result<Self, String> {
        let path = std::env::var("KRB5_CONFIG")
            .ok()
            .filter(|value| !value.trim().is_empty())
            .unwrap_or_else(|| "/etc/krb5.conf".to_string());
        Self::load_from(realm, Path::new(&path))
    }

    pub fn load_from(realm: &str, path: &Path) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|_| {
            format!(
                "Kerberos configuration {} is missing; set KRB5_CONFIG",
                path.display()
            )
        })?;
        let config = parse_config(&text, realm)?;
        if config.kdcs.is_empty() {
            return Err(format!(
                "No KDC is configured for realm {realm} in {}",
                path.display()
            ));
        }
        Ok(config)
    }
}

fn strip_comment(line: &str) -> &str {
    let mut result = line;
    for marker in ['#', ';'] {
        if let Some(index) = result.find(marker) {
            result = &result[..index];
        }
    }
    result.trim()
}

/// Parse the small subset of `krb5.conf` this client needs. Unknown keys and
/// sections are ignored, which matches the MIT behaviour of ignoring unknown
/// relations inside a known section.
pub fn parse_config(text: &str, wanted_realm: &str) -> Result<RealmConfig, String> {
    let mut section = String::new();
    let mut realm: Option<String> = None;
    let mut kdcs = Vec::new();
    let mut in_wanted = false;
    for raw in text.lines() {
        let line = strip_comment(raw);
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            section = line
                .trim_start_matches('[')
                .trim_end_matches(']')
                .trim()
                .to_ascii_lowercase();
            in_wanted = false;
            continue;
        }
        if section == "libdefaults" {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("default_realm") && realm.is_none() {
                    let value = value.trim().trim_matches('"');
                    if !value.is_empty() {
                        realm = Some(value.to_string());
                    }
                }
            }
            continue;
        }
        if section != "realms" {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        let value = value.trim();
        if value == "{" {
            in_wanted = key.eq_ignore_ascii_case(wanted_realm);
            if in_wanted && realm.is_none() {
                realm = Some(key.to_string());
            }
            continue;
        }
        if value == "}" {
            in_wanted = false;
            continue;
        }
        if in_wanted && key.eq_ignore_ascii_case("kdc") {
            if let Some((host, port)) = parse_kdc(value) {
                kdcs.push((host, port));
            }
        }
    }
    Ok(RealmConfig {
        realm: realm.unwrap_or_else(|| wanted_realm.to_string()),
        kdcs,
    })
}

fn parse_kdc(value: &str) -> Option<(String, u16)> {
    let value = value.trim().trim_matches('"');
    if value.is_empty() {
        return None;
    }
    if let Some(rest) = value.strip_prefix('[') {
        // [IPv6]:port
        let end = rest.find(']')?;
        let host = rest[..end].to_string();
        let port = rest[end + 1..]
            .strip_prefix(':')
            .and_then(|port| port.parse::<u16>().ok())
            .unwrap_or(88);
        return Some((host, port));
    }
    match value.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => {
            Some((host.to_string(), port.parse().unwrap()))
        }
        _ => Some((value.to_string(), 88)),
    }
}

// ---------------------------------------------------------------------------
// Randomness
// ---------------------------------------------------------------------------

fn random_bytes<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| "Secure Kerberos randomness is unavailable".to_string())?;
    Ok(bytes)
}

fn random_u32() -> Result<u32, String> {
    Ok(u32::from_be_bytes(random_bytes::<4>()?))
}

// ---------------------------------------------------------------------------
// Kerberos messages
// ---------------------------------------------------------------------------

const ENCTYPE_AES128: u16 = 17;
const ENCTYPE_AES256: u16 = 18;

/// A decrypted or to-be-encrypted Kerberos key. Cleared on drop.
pub struct SessionKey {
    pub enctype: u16,
    pub bytes: Vec<u8>,
}

impl Drop for SessionKey {
    fn drop(&mut self) {
        self.bytes.fill(0);
    }
}

impl SessionKey {
    fn from_parts(enctype: u16, bytes: &[u8]) -> Result<Self, String> {
        let expected = match enctype {
            ENCTYPE_AES128 => 16,
            ENCTYPE_AES256 => 32,
            _ => {
                return Err(format!(
                    "Refresh the Kerberos ticket: enctype {enctype} is not supported (aes128/aes256 only)"
                ));
            }
        };
        if bytes.len() != expected {
            return Err("Kerberos key length does not match its enctype".into());
        }
        Ok(Self {
            enctype,
            bytes: bytes.to_vec(),
        })
    }
}

fn principal_name(components: &[&str]) -> Vec<u8> {
    let mut strings = Vec::new();
    for component in components {
        strings.push(der_general_string(component));
    }
    der_sequence(&[
        der_explicit(0, &der_integer(1)), // KRB5_NT_PRINCIPAL
        der_explicit(1, &der_sequence(&strings)),
    ])
}

fn encryption_key(key: &SessionKey) -> Vec<u8> {
    der_sequence(&[
        der_explicit(0, &der_integer(u64::from(key.enctype))),
        der_explicit(1, &der_octet_string(&key.bytes)),
    ])
}

fn encrypted_data(enctype: u16, cipher: &[u8]) -> Vec<u8> {
    der_sequence(&[
        der_explicit(0, &der_integer(u64::from(enctype))),
        der_explicit(2, &der_octet_string(cipher)),
    ])
}

struct Authenticator {
    ctime: String,
    cusec: u32,
}

/// Build the authenticator for an AP-REQ and encrypt it with `key` at the
/// given key usage.
fn make_authenticator(
    realm: &str,
    components: &[&str],
    key: &SessionKey,
    usage: u32,
    timestamp: u32,
    checksum: Option<(u16, [u8; 12])>,
) -> Result<(Vec<u8>, Authenticator), String> {
    let cusec = random_u32()? % 1_000_000;
    let ctime = format_utc(timestamp);
    let mut fields = vec![
        der_explicit(0, &der_integer(5)),
        der_explicit(1, &der_general_string(realm)),
        der_explicit(2, &principal_name(components)),
    ];
    if let Some((checksum_type, value)) = checksum {
        fields.push(der_explicit(
            3,
            &der_sequence(&[
                der_explicit(0, &der_integer(u64::from(checksum_type))),
                der_explicit(1, &der_octet_string(&value)),
            ]),
        ));
    }
    fields.push(der_explicit(4, &der_integer(u64::from(cusec))));
    fields.push(der_explicit(5, &der_generalized_time(timestamp)));
    let authenticator = der(0x62, &der_sequence(&fields));
    let confounder = random_bytes::<16>()?;
    let cipher = crate::digest::kerberos_encrypt(
        key.enctype,
        &key.bytes,
        usage,
        &confounder,
        &authenticator,
    )
    .ok_or("Kerberos authenticator encryption failed")?;
    Ok((
        encrypted_data(key.enctype, &cipher),
        Authenticator { ctime, cusec },
    ))
}

fn ap_request(ticket: &[u8], authenticator: &[u8], mutual: bool) -> Vec<u8> {
    // AP-REQ is [APPLICATION 14] explicitly wrapping the sequence.
    //
    // mutual-required is needed for the service ticket: the AP-REP is what
    // authenticates the server to this client and its subkey signs SMB2
    // packets. The KDC rejects a PA-TGS-REQ whose AP-REQ requests mutual
    // authentication (KRB5KDC_ERR_POLICY), so the TGS call must not set it.
    let options = if mutual {
        [0x20, 0, 0, 0]
    } else {
        [0, 0, 0, 0]
    };
    der(
        0x6e,
        &der_sequence(&[
            der_explicit(0, &der_integer(5)),
            der_explicit(1, &der_integer(14)),
            der_explicit(2, &der_bit_string(&options, 0)),
            der_explicit(3, ticket),
            der_explicit(4, authenticator),
        ]),
    )
}

fn parse_encrypted_data(tlv: &Tlv<'_>) -> Result<(u16, Vec<u8>), String> {
    // Accept either EncryptedData itself or its explicit [n] wrapper.
    let tlv = if tlv.tag == 0x30 { *tlv } else { tlv.inner()? };
    let children = tlv.children()?;
    let mut enctype = None;
    let mut cipher = None;
    for child in children {
        match child.tag {
            0xa0 => enctype = Some(child.explicit_integer()? as u16),
            0xa2 => cipher = Some(child.explicit_octets()?.to_vec()),
            _ => {}
        }
    }
    match (enctype, cipher) {
        (Some(enctype), Some(cipher)) if !cipher.is_empty() => Ok((enctype, cipher)),
        _ => Err("Kerberos EncryptedData is incomplete".into()),
    }
}

struct TgsReply {
    ticket: Vec<u8>,
    key: SessionKey,
}

/// Parse and validate a TGS-REP, decrypting EncTGSRepPart with the TGT key.
fn parse_tgs_reply(
    message: &[u8],
    tgt_key: &SessionKey,
    nonce: u32,
    service: &[&str],
) -> Result<TgsReply, String> {
    let mut rest = message;
    let outer = read_tlv(&mut rest)?;
    if outer.tag != 0x6d || !rest.is_empty() {
        return Err(kdc_error(message).unwrap_or_else(|| "Invalid TGS reply".into()));
    }
    let outer = outer.inner()?;
    if outer.tag != 0x30 {
        return Err("Invalid TGS reply".into());
    }
    let children = outer.children()?;
    let mut ticket = None;
    let mut enc_part = None;
    let mut crealm = None;
    let mut cname = None;
    for child in children {
        match child.tag {
            0xa3 => crealm = Some(child.explicit_text()?.to_string()),
            0xa4 => cname = Some(parse_principal(&child)?),
            0xa5 => ticket = Some(child.content.to_vec()),
            0xa6 => enc_part = Some(child),
            _ => {}
        }
    }
    let ticket = ticket.ok_or("TGS reply has no ticket")?;
    let (enctype, cipher) =
        parse_encrypted_data(&enc_part.ok_or("TGS reply has no encrypted part")?)?;
    let plain = crate::digest::kerberos_decrypt(
        enctype,
        &tgt_key.bytes,
        crate::digest::KEY_USAGE_TGS_REP_ENCPART,
        &cipher,
    )
    .ok_or("TGS reply did not decrypt with the cached TGT key")?;
    let mut rest = plain.as_slice();
    // EncTGSRepPart is [APPLICATION 26] around EncKDCRepPart.
    let inner = application_sequence(read_tlv(&mut rest)?, 0x7a)?;
    if !rest.is_empty() {
        return Err("Trailing bytes in the TGS reply encrypted part".into());
    }
    let mut key = None;
    let mut reply_nonce = None;
    let mut realm = None;
    let mut sname = None;
    let mut endtime = None;
    for child in inner.children()? {
        match child.tag {
            0xa0 => key = Some(parse_encryption_key(&child)?),
            0xa2 => reply_nonce = Some(child.explicit_integer()? as u32),
            0xa7 => endtime = Some(child.explicit_text()?.to_string()),
            0xa9 => realm = Some(child.explicit_text()?.to_string()),
            0xaa => sname = Some(parse_principal(&child)?),
            _ => {}
        }
    }
    if reply_nonce != Some(nonce) {
        return Err("TGS reply nonce does not match the request".into());
    }
    let sname = sname.ok_or("TGS reply has no service principal")?;
    if sname.len() != service.len()
        || !sname
            .iter()
            .zip(service)
            .all(|(left, right)| left.eq_ignore_ascii_case(right))
    {
        return Err("TGS reply is for a different service principal".into());
    }
    let realm = realm.ok_or("TGS reply has no service realm")?;
    if let Some(crealm) = crealm {
        if let Some(cname) = cname {
            if cname.is_empty() || crealm.is_empty() {
                return Err("TGS reply identity is malformed".into());
            }
        }
    }
    let endtime = endtime
        .as_deref()
        .and_then(parse_utc)
        .ok_or("TGS reply has no valid end time")?;
    if endtime <= now_utc() {
        return Err("The KDC issued an already expired service ticket".into());
    }
    let key = key.ok_or("TGS reply has no session key")?;
    let _ = realm;
    Ok(TgsReply { ticket, key })
}

fn parse_principal(tlv: &Tlv<'_>) -> Result<Vec<String>, String> {
    // Accept either a bare PrincipalName sequence or its explicit [n] wrapper.
    let tlv = if tlv.tag == 0x30 { *tlv } else { tlv.inner()? };
    if tlv.tag != 0x30 {
        return Err("Invalid Kerberos principal".into());
    }
    let mut components = Vec::new();
    for child in tlv.children()? {
        if child.tag != 0xa1 {
            continue;
        }
        let list = child.inner()?;
        if list.tag != 0x30 {
            return Err("Invalid Kerberos principal string list".into());
        }
        for entry in list.children()? {
            if entry.tag != 0x1b {
                return Err("Invalid Kerberos principal string".into());
            }
            components.push(entry.text()?.to_string());
        }
    }
    Ok(components)
}

fn parse_encryption_key(tlv: &Tlv<'_>) -> Result<SessionKey, String> {
    // Accept either EncryptionKey itself or its explicit [n] wrapper.
    let tlv = if tlv.tag == 0x30 { *tlv } else { tlv.inner()? };
    if tlv.tag != 0x30 {
        return Err("Invalid Kerberos EncryptionKey".into());
    }
    let mut enctype = None;
    let mut value = None;
    for child in tlv.children()? {
        match child.tag {
            0xa0 => enctype = Some(child.explicit_integer()? as u16),
            0xa1 => value = Some(child.explicit_octets()?.to_vec()),
            _ => {}
        }
    }
    SessionKey::from_parts(
        enctype.ok_or("Kerberos key has no enctype")?,
        &value.ok_or("Kerberos key has no value")?,
    )
}

/// KRB-ERROR `[APPLICATION 30]` carries a numeric error code at `[6]`.
fn kdc_error(message: &[u8]) -> Option<String> {
    let mut rest = message;
    let outer = read_tlv(&mut rest).ok()?;
    if outer.tag != 0x7e {
        return None;
    }
    let outer = outer.inner().ok()?;
    for child in outer.children().ok()? {
        if child.tag == 0xa6 {
            let code = child.explicit_integer().ok()?;
            return Some(format!(
                "The KDC rejected the ticket request (Kerberos error {code})"
            ));
        }
    }
    None
}

fn tgs_body(realm: &str, service: &[&str], nonce: u32, till: u32) -> Vec<u8> {
    der_sequence(&[
        der_explicit(0, &der_bit_string(&[0u8; 4], 0)),
        der_explicit(2, &der_general_string(realm)),
        der_explicit(3, &principal_name(service)),
        der_explicit(5, &der_generalized_time(till)),
        der_explicit(7, &der_integer(u64::from(nonce))),
        der_explicit(8, &der_sequence(&[der_integer(u64::from(ENCTYPE_AES128))])),
    ])
}

fn tgs_request(body: &[u8], ap_req: &[u8]) -> Vec<u8> {
    let padata = der_sequence(&[der_sequence(&[
        der_explicit(1, &der_integer(1)), // PA-TGS-REQ
        der_explicit(2, &der_octet_string(ap_req)),
    ])]);
    der(
        0x6c,
        &der_sequence(&[
            der_explicit(1, &der_integer(5)),
            der_explicit(2, &der_integer(12)),
            der_explicit(3, &padata),
            der_explicit(4, body),
        ]),
    )
}

fn send_kdc(
    kdcs: &[(String, u16)],
    message: &[u8],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, String> {
    let mut last_error = String::from("No KDC could be reached");
    for (host, port) in kdcs.iter().take(2) {
        if !active() {
            return Err("Kerberos ticket request cancelled".into());
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err("Kerberos ticket request timed out".into());
        }
        let timeout = remaining.min(Duration::from_secs(5));
        let addresses: Vec<SocketAddr> = (host.as_str(), *port)
            .to_socket_addrs()
            .map_err(|_| format!("Cannot resolve KDC host {host}"))?
            .take(2)
            .collect();
        for address in addresses {
            let mut stream = match TcpStream::connect_timeout(&address, timeout) {
                Ok(stream) => stream,
                Err(_) => {
                    last_error = format!("KDC {host}:{port} is unreachable");
                    continue;
                }
            };
            let _ = stream.set_read_timeout(Some(timeout));
            let _ = stream.set_write_timeout(Some(timeout));
            let mut framed = (message.len() as u32).to_be_bytes().to_vec();
            framed.extend_from_slice(message);
            if stream.write_all(&framed).is_err() {
                last_error = format!("KDC {host}:{port} rejected the request");
                continue;
            }
            let mut length = [0u8; 4];
            if stream.read_exact(&mut length).is_err() {
                last_error = format!("KDC {host}:{port} closed the connection");
                continue;
            }
            let length = u32::from_be_bytes(length) as usize;
            if !(64..=MAX_KDC_FRAME).contains(&length) {
                return Err("KDC reply length is outside the accepted bound".into());
            }
            let mut reply = vec![0u8; length];
            stream
                .read_exact(&mut reply)
                .map_err(|_| format!("KDC {host}:{port} sent a truncated reply"))?;
            return Ok(reply);
        }
    }
    Err(last_error)
}

// ---------------------------------------------------------------------------
// SPNEGO
// ---------------------------------------------------------------------------

/// GSS-API InitialContextToken wrapping a SPNEGO NegTokenInit with one
/// mechanism (Kerberos 5) and the AP-REQ as mechToken.
pub fn spnego_initial_token(ap_req: &[u8]) -> Vec<u8> {
    let mech_types = der_sequence(&[der(0x06, KRB5_OID)]);
    let neg_token_init = der_sequence(&[
        der_explicit(0, &mech_types),
        der_explicit(2, &der_octet_string(ap_req)),
    ]);
    let mut inner = der(0x06, SPNEGO_OID);
    inner.extend_from_slice(&der_explicit(0, &neg_token_init));
    der(0x60, &inner)
}

#[derive(Debug, PartialEq, Eq)]
enum NegState {
    Completed,
    Incomplete,
    Rejected,
    Absent,
}

struct SpnegoResponse {
    state: NegState,
    response_token: Option<Vec<u8>>,
}

/// Parse a server SPNEGO token. Both the bare `[1] NegTokenResp` used in SMB2
/// and a full GSS wrapper are accepted.
fn parse_spnego_response(token: &[u8]) -> Result<SpnegoResponse, String> {
    if token.len() > MAX_TOKEN {
        return Err("SPNEGO token exceeds the accepted bound".into());
    }
    let mut rest = token;
    let outer = read_tlv(&mut rest)?;
    if !rest.is_empty() {
        return Err("Trailing bytes after the SPNEGO token".into());
    }
    let token = match outer.tag {
        0x60 => {
            let children = outer.children()?;
            let mech = children.first().ok_or("SPNEGO wrapper has no mechanism")?;
            if mech.tag != 0x06 || mech.content != SPNEGO_OID {
                return Err("SPNEGO wrapper negotiates an unsupported mechanism".into());
            }
            children
                .get(1)
                .ok_or("SPNEGO wrapper has no negotiation token")?
                .clone()
        }
        _ => outer,
    };
    if token.tag != 0xa1 {
        return Err("Server did not send a SPNEGO negotiation response".into());
    }
    let sequence = token.children()?;
    let sequence = sequence
        .first()
        .filter(|child| child.tag == 0x30)
        .ok_or("SPNEGO response is not a sequence")?;
    let mut state = NegState::Absent;
    let mut response_token = None;
    for child in sequence.children()? {
        match child.tag {
            0xa0 => {
                let state_value = child.inner()?;
                if state_value.tag != 0x0a {
                    return Err("SPNEGO response state is not an ENUMERATED".into());
                }
                state = match state_value.content {
                    [0] => NegState::Completed,
                    [1] => NegState::Incomplete,
                    [2] => NegState::Rejected,
                    _ => return Err("SPNEGO response has an invalid state".into()),
                };
            }
            0xa1 => {
                let mech = child.inner()?;
                if mech.tag != 0x06 || mech.content != KRB5_OID {
                    return Err("Server selected a mechanism other than Kerberos".into());
                }
            }
            0xa2 => response_token = Some(child.explicit_octets()?.to_vec()),
            _ => {}
        }
    }
    Ok(SpnegoResponse {
        state,
        response_token,
    })
}

/// SPNEGO response the client sends after accepting the server's AP-REP.
pub fn spnego_completion_token() -> Vec<u8> {
    der(0xa1, &der_sequence(&[der_explicit(0, &der(0x0a, &[0]))]))
}

// ---------------------------------------------------------------------------
// Client context
// ---------------------------------------------------------------------------

pub struct Context {
    pub realm: String,
    pub client: Vec<String>,
    pub service_host: String,
    ap_req: Vec<u8>,
    tgs_key: SessionKey,
    signing_key: SessionKey,
    authenticator: Authenticator,
    accepted: bool,
}

impl Context {
    /// Build a Kerberos context for `cifs/host` from the credential cache at
    /// `cache_path`, obtaining a service ticket from the KDC when the cache
    /// holds none.
    pub fn prepare(
        host: &str,
        cache_path: &Path,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<Self, String> {
        Self::prepare_with(host, cache_path, None, deadline, active)
    }

    /// Same as [`Context::prepare`] with an explicit `krb5.conf` path, used by
    /// the private fixture so tests never mutate process-wide environment
    /// variables.
    pub fn prepare_with(
        host: &str,
        cache_path: &Path,
        config_path: Option<&Path>,
        deadline: Instant,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<Self, String> {
        if host.is_empty() || host.len() > 253 || host.chars().any(char::is_control) {
            return Err("Kerberos service host is invalid".into());
        }
        let cache = kerberos_ccache::load(cache_path)?;
        let tgt = cache
            .tgt()
            .ok_or("The Kerberos cache holds no ticket-granting ticket")?;
        let now = now_utc();
        if !tgt.is_valid_at(now) {
            return Err(format!(
                "The cached TGT for {}@{} is expired; run kinit again",
                cache.principal.components.join("/"),
                cache.principal.realm
            ));
        }
        let tgt_key = SessionKey::from_parts(tgt.key_type, &tgt.key)
            .map_err(|error| format!("{error}; run kinit with aes128 or aes256"))?;
        let realm = cache.principal.realm.clone();
        if realm.is_empty() {
            return Err("The Kerberos cache has no realm".into());
        }
        let service = ["cifs", host];
        let components = owned_components(&cache);
        let component_refs: Vec<&str> = components.iter().map(String::as_str).collect();
        let deadline = deadline.min(Instant::now() + Duration::from_secs(10));

        let (ticket, service_key) = match cache.service(host) {
            Some(cached) if cached.is_valid_at(now) && cached.key_type == ENCTYPE_AES128 => (
                cached.ticket.clone(),
                SessionKey::from_parts(17, &cached.key)?,
            ),
            _ => {
                let config = match config_path {
                    Some(path) => RealmConfig::load_from(&realm, path)?,
                    None => RealmConfig::load(&realm)?,
                };
                let nonce = random_u32()?;
                let till = tgt.endtime.min(now.saturating_add(36_000));
                let body = tgs_body(&config.realm, &service, nonce, till);
                // RFC 4120 5.4.1: the PA-TGS-REQ authenticator carries a
                // checksum of KDC-REQ-BODY at key usage 6.
                let checksum = crate::digest::kerberos_checksum(
                    tgt_key.enctype,
                    &tgt_key.bytes,
                    crate::digest::KEY_USAGE_TGS_REQ_AUTH_CKSUM,
                    &body,
                )
                .ok_or("Kerberos TGS request checksum failed")?;
                let (authenticator, _) = make_authenticator(
                    &realm,
                    &component_refs,
                    &tgt_key,
                    crate::digest::KEY_USAGE_TGS_REQ_AUTH,
                    now,
                    Some(checksum),
                )?;
                let ap_req = ap_request(&tgt.ticket, &authenticator, false);
                let request = tgs_request(&body, &ap_req);
                let reply = send_kdc(&config.kdcs, &request, deadline, active)?;
                let reply = parse_tgs_reply(&reply, &tgt_key, nonce, &service)?;
                (reply.ticket, reply.key)
            }
        };

        let (authenticator, context) = make_authenticator(
            &realm,
            &component_refs,
            &service_key,
            crate::digest::KEY_USAGE_AP_REQ_AUTH,
            now,
            None,
        )?;
        let ap_req = ap_request(&ticket, &authenticator, true);
        let signing_key = SessionKey::from_parts(service_key.enctype, &service_key.bytes)?;
        Ok(Self {
            realm,
            client: components,
            service_host: host.to_string(),
            ap_req,
            tgs_key: service_key,
            signing_key,
            authenticator: context,
            accepted: false,
        })
    }

    pub fn initial_token(&self) -> Vec<u8> {
        spnego_initial_token(&self.ap_req)
    }

    pub fn completion_token(&self) -> Vec<u8> {
        spnego_completion_token()
    }

    /// Validate the server's SPNEGO response, decrypt and verify the AP-REP and
    /// adopt the acceptor subkey as the SMB session key when one is returned.
    pub fn accept(&mut self, token: &[u8]) -> Result<(), String> {
        let response = parse_spnego_response(token)?;
        match response.state {
            NegState::Rejected => {
                return Err(format!(
                    "The server rejected Kerberos for cifs/{}; NTLM fallback is not offered",
                    self.service_host
                ));
            }
            NegState::Completed | NegState::Incomplete | NegState::Absent => {}
        }
        let ap_rep = response
            .response_token
            .ok_or("The server sent no Kerberos AP-REP")?;
        let mut rest = ap_rep.as_slice();
        let mut outer = read_tlv(&mut rest)?;
        // Some servers wrap the AP-REP in a GSS InitialContextToken:
        // 60 { 06 <krb5 oid>, 01 00, 6f ... }.
        if outer.tag == 0x60 {
            let children = outer.children()?;
            let token = children
                .iter()
                .find(|child| child.tag == 0x6f)
                .ok_or("GSS token holds no Kerberos AP-REP")?;
            outer = *token;
        }
        if outer.tag != 0x6f {
            return Err("Server response is not a Kerberos AP-REP".into());
        }
        let outer = outer.inner()?;
        let mut enc_part = None;
        for child in outer.children()? {
            if child.tag == 0xa2 {
                enc_part = Some(child);
            }
        }
        let (enctype, cipher) =
            parse_encrypted_data(&enc_part.ok_or("AP-REP has no encrypted part")?)?;
        let plain = crate::digest::kerberos_decrypt(
            enctype,
            &self.tgs_key.bytes,
            crate::digest::KEY_USAGE_AP_REP_ENCPART,
            &cipher,
        )
        .ok_or("AP-REP did not decrypt with the service session key")?;
        let mut rest = plain.as_slice();
        // EncAPRepPart is [APPLICATION 27].
        let inner = application_sequence(read_tlv(&mut rest)?, 0x7b)?;
        if !rest.is_empty() {
            return Err("Trailing bytes in the AP-REP encrypted part".into());
        }
        let mut ctime = None;
        let mut cusec = None;
        let mut subkey = None;
        for child in inner.children()? {
            match child.tag {
                0xa0 => ctime = Some(child.explicit_text()?.to_string()),
                0xa1 => cusec = Some(child.explicit_integer()? as u32),
                0xa2 => subkey = Some(parse_encryption_key(&child)?),
                _ => {}
            }
        }
        if ctime.as_deref() != Some(self.authenticator.ctime.as_str())
            || cusec != Some(self.authenticator.cusec)
        {
            return Err("AP-REP does not match the authenticator (possible replay)".into());
        }
        if let Some(subkey) = subkey {
            self.signing_key = subkey;
        }
        self.accepted = true;
        Ok(())
    }

    pub fn is_accepted(&self) -> bool {
        self.accepted
    }

    /// Key SMB2 packet signing with. The acceptor subkey is used when the
    /// server returned one, otherwise the ticket session key.
    pub fn signing_key(&self) -> &[u8] {
        &self.signing_key.bytes
    }

    pub fn client_principal(&self) -> String {
        format!("{}@{}", self.client.join("/"), self.realm)
    }
}

fn owned_components(cache: &CcFile) -> Vec<String> {
    cache.principal.components.clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn generalized_time_uses_the_kerberos_profile() {
        assert_eq!(format_utc(0), "19700101000000Z");
        assert_eq!(format_utc(1_700_000_000), "20231114221320Z");
        assert_eq!(format_utc(951_827_696), "20000229123456Z");
        assert_eq!(format_utc(4_102_444_800), "21000101000000Z");
        for value in [0u32, 1, 86_399, 86_400, 1_700_000_000, 4_102_444_799] {
            assert_eq!(parse_utc(&format_utc(value)), Some(value), "{value}");
        }
        assert_eq!(parse_utc("20230230000000Z"), None, "invalid day");
        assert_eq!(parse_utc("2023010100000Z"), None, "short");
    }

    /// Token produced by MIT GSSAPI (`gss_init_sec_context`) for
    /// `cifs/localhost@CUMO.TEST` against the throwaway test realm. It is the
    /// independent reference for the explicit tagging rules used here.
    const MIT_AP_REQ: &str = "608202c806092a864886f71201020201006e8202b7308202b3a003020105a10302010ea20703050020000000a38201db618201d7308201d3a003020105a10b1b0943554d4f2e54455354a21c301aa003020101a11330111b04636966731b096c6f63616c686f7374a382019f3082019ba003020111a103020102a282018d04820189e01f2f349f11921fd4b2c34231d84d45329438b46fd5a50ab48fa81f6be9e248a789cf90501d90f0050b61a705e456460679759d9c9b3764332edabfa93acfd573ee11ea6afd3e77643ae298d92512cbb7c81ea7bf99fbb48c7bfeb72d088c2ea2a3da62dfe97848d14972592a6b735435b9c3fde73a3641be7608fa0dbc5b6a979acf1a3e50c4c3957f40dbd187ff92822b6ad0fbe4620a728e9f77bfee7e984e1da1725ece59ccbaa8baf440538dd29d21b3fe0586d3aa095add4a65b80bfdcbfc2545cc60487bf8f947c3fc71081464cb6dfba43f7348f404fec136c2e43d8a5c6a7f2d6fe25c5653e4c1e98919e99c542a5388c82fe1bead0ea0ad03e18e51c0a4de703aa8a74017c3a138dc835179b2d5ffc214b6fe03f63b398fa735eb1bfb4a83f150e970d1d567d9e401c4d0f8c60dc808c203452fe5d95fda695289c1c5ea62590a32c7957fa498db2b61c28a017bf5b5462ab532529ef1d6cbdca672feeb2625a62f0512050e77dd82c8183b04dfe35fd6e7f1617bb48087ec5a73d5564ba038a83c5037a481be3081bba003020111a281b30481b05efc87a9101c44a97da77364ac226ea25d8b7839b195268a1c65a2865b935141cc2f7d8c4fb61cee62b89694523bde10f1600c2b57a11350aa708e6dad88d87ee2455353dacbb87150bffe9b7822abcdc918a54bf95befa6b3f04e08532ba2d2ccc56e2c58dfbb4c435494c8fec04545fd28f390ca492e9baa3e37e85a2b1889a8e8e1b5cebdfe8789eba7fe7a1494e63fd52b44237351e5920f1ac09e57e34ae938c1949581a74733de76fb228b7825";

    fn unhex(value: &str) -> Vec<u8> {
        (0..value.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&value[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn real_mit_ap_req_uses_explicit_tags_and_parses() {
        let token = unhex(MIT_AP_REQ);
        let mut rest = token.as_slice();
        let outer = read_tlv(&mut rest).unwrap();
        assert_eq!(outer.tag, 0x60, "GSS InitialContextToken");
        let children = outer.children().unwrap();
        assert_eq!(children[0].tag, 0x06);
        assert_eq!(children[0].content, KRB5_OID);
        let ap_req = &children[2];
        assert_eq!(ap_req.tag, 0x6e, "AP-REQ [APPLICATION 14]");
        let sequence = ap_req.inner().unwrap();
        assert_eq!(sequence.tag, 0x30);
        let fields = sequence.children().unwrap();
        assert_eq!(fields[0].explicit_integer().unwrap(), 5, "pvno");
        assert_eq!(fields[1].explicit_integer().unwrap(), 14, "msg-type");

        // ticket [3]: [APPLICATION 1] wrapping a sequence.
        let ticket = &fields[3];
        assert_eq!(ticket.tag, 0xa3);
        let mut ticket_rest = ticket.content;
        let ticket = read_tlv(&mut ticket_rest).unwrap();
        assert_eq!(ticket.tag, 0x61);
        assert!(ticket_rest.is_empty());
        let ticket = ticket.inner().unwrap();
        let ticket_fields = ticket.children().unwrap();
        assert_eq!(ticket_fields[1].explicit_text().unwrap(), "CUMO.TEST");
        assert_eq!(
            parse_principal(&ticket_fields[2]).unwrap(),
            vec!["cifs".to_string(), "localhost".to_string()]
        );
        let (enctype, cipher) = parse_encrypted_data(&ticket_fields[3]).unwrap();
        assert_eq!(enctype, ENCTYPE_AES128);
        assert!(cipher.len() > 100);

        // authenticator [4]: EncryptedData with the same enctype.
        let authenticator = fields[4].inner().unwrap();
        assert_eq!(authenticator.tag, 0x30);
        let (enctype, cipher) = parse_encrypted_data(&authenticator).unwrap();
        assert_eq!(enctype, ENCTYPE_AES128);
        assert_eq!(cipher.len() % 16, 0, "CTS keeps the ciphertext length");
    }

    #[test]
    fn der_round_trips_and_rejects_truncation() {
        let inner = der_sequence(&[
            der_explicit(0, &der_integer(5)),
            der_explicit(1, &der_general_string("CUMO.TEST")),
            der_octet_string(&[0xde, 0xad, 0xbe, 0xef]),
        ]);
        let mut rest = inner.as_slice();
        let outer = read_tlv(&mut rest).unwrap();
        assert!(rest.is_empty());
        assert_eq!(outer.tag, 0x30);
        let children = outer.children().unwrap();
        assert_eq!(children[0].tag, 0xa0);
        assert_eq!(children[0].children().unwrap()[0].integer().unwrap(), 5);
        assert_eq!(
            children[1].children().unwrap()[0].text().unwrap(),
            "CUMO.TEST"
        );
        assert_eq!(children[2].content, [0xde, 0xad, 0xbe, 0xef]);
        // Long-form length starts at 128 bytes of content.
        let long = der_sequence(&[der_octet_string(&[0x41; 200])]);
        assert_eq!(long[1] & 0x80, 0x80);
        let mut rest = long.as_slice();
        assert_eq!(
            read_tlv(&mut rest).unwrap().children().unwrap()[0]
                .content
                .len(),
            200
        );
        for cut in 0..inner.len() {
            let mut rest = &inner[..cut];
            assert!(read_tlv(&mut rest).is_err() || !rest.is_empty());
        }
        // A length that runs past the buffer is refused.
        let mut rest = &[0x30, 0x7f, 0x00][..];
        assert!(read_tlv(&mut rest).is_err());
        // Non-canonical 5-byte lengths are refused.
        let mut rest = &[0x30, 0x85, 0, 0, 0, 0, 1][..];
        assert!(read_tlv(&mut rest).is_err());
    }

    #[test]
    fn spnego_initial_token_wraps_the_ap_req() {
        let token = spnego_initial_token(b"ap-req-bytes");
        let mut rest = token.as_slice();
        let outer = read_tlv(&mut rest).unwrap();
        assert_eq!(outer.tag, 0x60, "GSS InitialContextToken");
        let children = outer.children().unwrap();
        assert_eq!(children[0].tag, 0x06);
        assert_eq!(children[0].content, SPNEGO_OID);
        let negotiation = children[1].children().unwrap();
        assert_eq!(negotiation[0].tag, 0x30, "NegTokenInit sequence");
        let fields = negotiation[0].children().unwrap();
        assert_eq!(fields[0].tag, 0xa0);
        let mechs = fields[0].children().unwrap();
        assert_eq!(mechs[0].tag, 0x30);
        assert_eq!(mechs[0].children().unwrap()[0].content, KRB5_OID);
        assert_eq!(fields[1].tag, 0xa2);
        assert_eq!(fields[1].explicit_octets().unwrap(), b"ap-req-bytes");
    }

    #[test]
    fn spnego_responses_are_parsed_strictly() {
        let ap_rep = [0x6f, 0x03, 0x30, 0x01, 0x00];
        let incomplete = der(
            0xa1,
            &der_sequence(&[
                der_explicit(0, &der(0x0a, &[1])),
                der_explicit(2, &der_octet_string(&ap_rep)),
            ]),
        );
        let parsed = parse_spnego_response(&incomplete).unwrap();
        assert_eq!(parsed.state, NegState::Incomplete);
        assert_eq!(parsed.response_token.unwrap(), ap_rep);

        let rejected = der(0xa1, &der_sequence(&[der_explicit(0, &der(0x0a, &[2]))]));
        assert_eq!(
            parse_spnego_response(&rejected).unwrap().state,
            NegState::Rejected
        );
        // NTLM must never be accepted as a substitute.
        let ntlm = der(
            0xa1,
            &der_sequence(&[der_explicit(
                1,
                &der(
                    0x06,
                    &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a],
                ),
            )]),
        );
        assert!(parse_spnego_response(&ntlm).is_err());
        // A KRB-ERROR or arbitrary blob is not a SPNEGO response.
        assert!(parse_spnego_response(&[0x7e, 0x00]).is_err());
        assert!(parse_spnego_response(&[]).is_err());
        assert!(parse_spnego_response(&[0xa1, 0x02, 0x05, 0x00]).is_err());
    }

    #[test]
    fn completion_token_is_an_accept_completed_response() {
        let token = spnego_completion_token();
        let mut rest = token.as_slice();
        let outer = read_tlv(&mut rest).unwrap();
        assert_eq!(outer.tag, 0xa1);
        let sequence = outer.children().unwrap()[0].clone();
        assert_eq!(sequence.tag, 0x30);
        let fields = sequence.children().unwrap();
        assert_eq!(fields[0].tag, 0xa0);
        assert_eq!(fields[0].inner().unwrap().content, [0]);
    }

    #[test]
    fn krb5_conf_resolves_only_the_wanted_realm() {
        let text = "\
[libdefaults]
 default_realm = CUMO.TEST
[realms]
 CUMO.TEST = {
   kdc = 127.0.0.1:8888
   kdc = kdc2.cumo.test
   admin_server = 127.0.0.1:749
 }
 OTHER.TEST = {
   kdc = 192.0.2.5
 }
[domain_realm]
 .cumo.test = CUMO.TEST
";
        let config = parse_config(text, "CUMO.TEST").unwrap();
        assert_eq!(config.realm, "CUMO.TEST");
        assert_eq!(
            config.kdcs,
            vec![
                ("127.0.0.1".to_string(), 8888),
                ("kdc2.cumo.test".to_string(), 88)
            ]
        );
        let other = parse_config(text, "other.test").unwrap();
        assert_eq!(other.kdcs, vec![("192.0.2.5".to_string(), 88)]);
        assert!(parse_config(text, "MISSING.TEST").unwrap().kdcs.is_empty());
        assert_eq!(parse_kdc("[::1]:1088"), Some(("::1".to_string(), 1088)));
        assert_eq!(
            parse_kdc("kdc.example"),
            Some(("kdc.example".to_string(), 88))
        );
    }

    #[test]
    fn kdc_errors_are_reported_with_their_code() {
        // KRB-ERROR [APPLICATION 30] with only the error-code field present.
        let message = der(
            0x7e,
            &der_sequence(&[
                der_explicit(0, &der_integer(5)),
                der_explicit(1, &der_integer(30)),
                der_explicit(6, &der_integer(30)),
            ]),
        );
        let text = kdc_error(&message).unwrap();
        assert!(text.contains("error 30"), "{text}");
    }
}
