// SPDX-License-Identifier: AGPL-3.0-only
//! Novell eDirectory NMAS getpass / password-attribute read with mandatory redaction.
//!
//! Simple bind with one explicit audit pair, then either the NMAS get-password
//! extended operation or a base-scope read of password-bearing attributes for the
//! configured account DN (`ldap_search_base`). Attribute names may be retained;
//! every secret value is replaced with `[redacted]` before any ResultRow is built.
use crate::{
    auth::AuditConfig,
    native_ldap::{Ber, frame, number, tlv},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const ID: &str = "native-ldap-novell-getpass";
const TITLE: &str = "Novell LDAP password-attribute advertisements";
const RECOMMENDATION: &str = "Disable administrative password retrieval in eDirectory password policy, restrict LDAP bind privileges, and rotate any credentials that may have been exposed";
const EVIDENCE: &str = "One explicit audit simple bind on a selected LDAP/LDAPS peer, then either the Novell NMAS get-password extended request or a base-scope read of password-bearing attributes for the configured account DN. Attribute names are retained at most 32 times; every secret value is replaced with [redacted] before retention. Bind secrets, universal passwords, hashes and raw BER payloads never enter result rows, logs or advertisements. No referral chase, subtree walk, write or returned-target follow-up.";
const REDACTED: &str = "[redacted]";
const NMAS_REQUEST_OID: &str = "2.16.840.1.113719.1.39.42.100.13";
const NMAS_RESPONSE_OID: &str = "2.16.840.1.113719.1.39.42.100.14";
const PASSWORD_ATTRIBUTES: [&str; 6] = [
    "userpassword",
    "nspmdistributionpassword",
    "nspmpassword",
    "sambaNTPassword",
    "sambaLMPassword",
    "unicodepwd",
];
const MAX_ADS: usize = 32;

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Novell LDAP password-attribute advertisements were not assessed: {reason}. No plaintext password was retained"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn risk(details: BTreeMap<String, Vec<String>>) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        details,
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn validate_account(account: &str) -> Result<(), String> {
    if account.is_empty() {
        return Err("Novell getpass account DN requires ldap_search_base".into());
    }
    crate::native_ldap_search::validate_base(account)?;
    let lower = account.to_ascii_lowercase();
    if !lower.starts_with("cn=") || !account.contains(',') {
        return Err(
            "Novell getpass account DN should look like CN=name,OU=...,O=... (ldap_search_base)"
                .into(),
        );
    }
    Ok(())
}

pub fn validate_audit(audit: &AuditConfig) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.usernames.len() != 1
        || audit.passwords.len() != 1
        || audit.usernames[0].is_empty()
        || [&audit.usernames[0], &audit.passwords[0]]
            .iter()
            .any(|value| value.len() > 256 || value.chars().any(char::is_control))
    {
        return Err(
            "Novell LDAP getpass requires an enabled audit with exactly one username/password pair and factory defaults disabled"
                .into(),
        );
    }
    Ok(())
}

fn bind_request(message_id: u32, username: &str, password: &str) -> Vec<u8> {
    let mut bind = integer(3);
    bind.extend(tlv(4, username.as_bytes()));
    bind.extend(tlv(0x80, password.as_bytes()));
    let mut message = integer(message_id);
    message.extend(tlv(0x60, &bind));
    tlv(0x30, &message)
}

fn integer(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
    let mut body = bytes[start..].to_vec();
    if body[0] & 128 != 0 {
        body.insert(0, 0);
    }
    tlv(2, &body)
}

fn bind_result(bytes: &[u8]) -> Result<u32, Error> {
    let mut cursor = Ber { bytes, at: 0 };
    let code = number(cursor.expected(0x0a)?)?;
    let _matched = cursor.expected(4)?;
    let _diagnostic = cursor.expected(4)?;
    cursor.finished()?;
    Ok(code)
}

/// Like `native_ldap::operation`, but accepts any message-id (bind/NMAS/search).
fn ldap_operation(bytes: &[u8]) -> Result<(u8, &[u8]), Error> {
    let mut wrapper = Ber { bytes, at: 0 };
    let body = wrapper.expected(0x30)?;
    wrapper.finished()?;
    let mut message = Ber { bytes: body, at: 0 };
    let _message_id = number(message.expected(2)?)?;
    let result = {
        let tag = *message
            .bytes
            .get(message.at)
            .ok_or(Error::InvalidResponse)?;
        let value = message.expected(tag)?;
        (tag, value)
    };
    message.finished()?;
    Ok(result)
}

fn nmas_request(message_id: u32, account: &str) -> Vec<u8> {
    let mut account_bytes = account.as_bytes().to_vec();
    account_bytes.push(0);
    let account_tlv = tlv(4, &account_bytes);
    let mut seq = integer(1);
    seq.extend(account_tlv);
    let seq = tlv(0x30, &seq);
    let value = tlv(0x81, &seq);
    let mut request = tlv(0x80, NMAS_REQUEST_OID.as_bytes());
    request.extend(value);
    let mut message = integer(message_id);
    message.extend(tlv(0x77, &request));
    tlv(0x30, &message)
}

fn search_request(message_id: u32, account: &str) -> Vec<u8> {
    let mut search = tlv(4, account.as_bytes());
    search.extend([0x0a, 1, 0, 0x0a, 1, 0, 2, 1, 1, 2, 1, 2, 1, 1, 0]);
    search.extend(tlv(0x87, b"objectClass"));
    let attributes = PASSWORD_ATTRIBUTES
        .iter()
        .flat_map(|name| tlv(4, name.as_bytes()))
        .collect::<Vec<_>>();
    search.extend(tlv(0x30, &attributes));
    let mut message = integer(message_id);
    message.extend(tlv(0x63, &search));
    tlv(0x30, &message)
}

fn parse_nmas_response(bytes: &[u8]) -> Result<bool, Error> {
    let mut cursor = Ber { bytes, at: 0 };
    let code = number(cursor.expected(0x0a)?)?;
    let _matched = cursor.expected(4)?;
    let _diagnostic = cursor.expected(4)?;
    if code != 0 {
        return Ok(false);
    }
    let mut response_name = String::new();
    let mut has_secret = false;
    while cursor.at < cursor.bytes.len() {
        let remaining = &cursor.bytes[cursor.at..];
        if remaining.is_empty() {
            break;
        }
        let tag = remaining[0];
        let Ok(value) = cursor.expected(tag) else {
            break;
        };
        match tag {
            0x8a => {
                response_name = std::str::from_utf8(value).unwrap_or("").to_owned();
            }
            0x8b | 0x30 => has_secret = !value.is_empty(),
            _ => {}
        }
    }
    if !response_name.is_empty() && response_name != NMAS_RESPONSE_OID {
        return Err(Error::InvalidResponse);
    }
    Ok(has_secret || response_name == NMAS_RESPONSE_OID)
}

fn parse_search_entry(bytes: &[u8], account: &str) -> Result<Vec<String>, Error> {
    let mut entry = Ber { bytes, at: 0 };
    let dn = std::str::from_utf8(entry.expected(4)?).map_err(|_| Error::InvalidResponse)?;
    if !dn.eq_ignore_ascii_case(account) {
        return Err(Error::InvalidResponse);
    }
    let mut attributes = Ber {
        bytes: entry.expected(0x30)?,
        at: 0,
    };
    entry.finished()?;
    let mut names = Vec::new();
    let mut seen = BTreeSet::new();
    while attributes.at < attributes.bytes.len() {
        if names.len() >= MAX_ADS {
            return Err(Error::ByteLimit);
        }
        let mut attribute = Ber {
            bytes: attributes.expected(0x30)?,
            at: 0,
        };
        let name = std::str::from_utf8(attribute.expected(4)?)
            .map_err(|_| Error::InvalidResponse)?
            .to_ascii_lowercase();
        if name.is_empty()
            || name.len() > 128
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".;-".contains(&b))
            || !seen.insert(name.clone())
        {
            return Err(Error::InvalidResponse);
        }
        let mut values = Ber {
            bytes: attribute.expected(0x31)?,
            at: 0,
        };
        attribute.finished()?;
        let mut present = false;
        while values.at < values.bytes.len() {
            let value = values.expected(4)?;
            if !value.is_empty() {
                present = true;
            }
        }
        let allowed = PASSWORD_ATTRIBUTES
            .iter()
            .any(|allowed| allowed.eq_ignore_ascii_case(&name));
        if allowed && present {
            names.push(name);
        }
    }
    Ok(names)
}

fn exchange(
    endpoint: Endpoint<'_>,
    username: &str,
    password: &str,
    account: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let deadline = Instant::now() + timeout.min(Duration::from_secs(2));
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(&bind_request(1, username, password))?;
    let bind = frame(&mut session)?;
    let (tag, body) = ldap_operation(&bind)?;
    if tag != 0x61 || bind_result(body)? != 0 {
        return Ok(unassessed("LDAP simple bind was not accepted"));
    }
    session.send(&nmas_request(2, account))?;
    let extended = frame(&mut session)?;
    let (tag, body) = ldap_operation(&extended)?;
    if tag == 0x78 && parse_nmas_response(body)? {
        let mut details = BTreeMap::new();
        details.insert(
            "Account DN".into(),
            vec![account.chars().take(256).collect()],
        );
        details.insert(
            "Password attributes".into(),
            vec![format!("nmas_universal_password={REDACTED}")],
        );
        return Ok(risk(details));
    }
    session.send(&search_request(3, account))?;
    let mut names = Vec::new();
    for _ in 0..8 {
        if Instant::now() >= deadline {
            break;
        }
        let bytes = frame(&mut session)?;
        let (tag, body) = ldap_operation(&bytes)?;
        match tag {
            0x64 => names.extend(parse_search_entry(body, account)?),
            0x65 => {
                let mut done = Ber { bytes: body, at: 0 };
                let code = number(done.expected(0x0a)?)?;
                let _ = done.expected(4)?;
                let _ = done.expected(4)?;
                done.finished()?;
                if code != 0 && names.is_empty() {
                    return Ok(unassessed("password-attribute search was denied or empty"));
                }
                break;
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    names.truncate(MAX_ADS);
    if names.is_empty() {
        return Ok(unassessed(
            "no password-bearing attributes or NMAS response were returned",
        ));
    }
    let mut details = BTreeMap::new();
    details.insert(
        "Account DN".into(),
        vec![account.chars().take(256).collect()],
    );
    details.insert(
        "Password attributes".into(),
        names
            .into_iter()
            .map(|name| format!("{name}={REDACTED}"))
            .collect(),
    );
    Ok(risk(details))
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    account: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return vec![];
    }
    if validate_audit(audit).is_err() {
        return vec![unassessed(
            "enabled audit with exactly one username/password pair is required",
        )];
    }
    if validate_account(account).is_err() {
        return vec![unassessed(
            "ldap_search_base must be a CN=... account DN when secret extraction is enabled",
        )];
    }
    let username = audit.usernames[0].as_str();
    let password = audit.passwords[0].as_str();
    match exchange(endpoint, username, password, account, timeout, active) {
        Ok(row) => {
            let encoded = serde_json::to_string(&row).unwrap_or_default();
            if encoded.contains(password)
                || (!password.is_empty()
                    && encoded
                        .to_ascii_lowercase()
                        .contains(&password.to_ascii_lowercase()))
            {
                return vec![unassessed(
                    "bind secret reflection was rejected before retention",
                )];
            }
            vec![row]
        }
        Err(error) => vec![crate::native_wire::failed(ID, TITLE, error)],
    }
}

#[cfg(test)]
#[path = "native_ldap_novell_getpass_tests.rs"]
mod tests;
