// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit single-object anonymous LDAP metadata; no search expansion or bind.
use crate::{
    native_ldap::{Ber, frame, number, operation, tlv},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const ATTRIBUTES: [&str; 12] = [
    "objectClass",
    "name",
    "distinguishedName",
    "whenCreated",
    "whenChanged",
    "operatingSystem",
    "operatingSystemVersion",
    "dNSHostName",
    "msDS-SupportedEncryptionTypes",
    "userAccountControl",
    "pwdLastSet",
    "instanceType",
];
pub fn validate_base(base: &str) -> Result<(), String> {
    if base.is_empty() {
        return Ok(());
    }
    let attribute = base.split_once('=').map(|(a, _)| a).unwrap_or("");
    if base.len() > 512
        || base.trim() != base
        || base.chars().any(char::is_control)
        || attribute.is_empty()
        || attribute.len() > 64
        || !attribute
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
    {
        return Err("LDAP object DN requires at most 512 UTF-8 bytes, an attribute=value prefix and no control characters or outer whitespace".into());
    }
    Ok(())
}
fn request(base: &str) -> Vec<u8> {
    let mut search = tlv(4, base.as_bytes());
    search.extend([0x0a, 1, 0, 0x0a, 1, 0, 2, 1, 1, 2, 1, 2, 1, 1, 0]);
    search.extend(tlv(0x87, b"objectClass"));
    search.extend(tlv(
        0x30,
        &ATTRIBUTES
            .iter()
            .flat_map(|name| tlv(4, name.as_bytes()))
            .collect::<Vec<_>>(),
    ));
    let mut body = vec![2, 1, 1];
    body.extend(tlv(0x63, &search));
    tlv(0x30, &body)
}
fn entry(bytes: &[u8], base: &str) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut cursor = Ber { bytes, at: 0 };
    let dn = std::str::from_utf8(cursor.expected(4)?).map_err(|_| Error::InvalidResponse)?;
    // Different DN encodings/normalizations are not silently treated as the
    // configured object. A server's canonical alternate spelling is unassessed.
    if !dn.eq_ignore_ascii_case(base) {
        return Err(Error::InvalidResponse);
    }
    let mut attributes = Ber {
        bytes: cursor.expected(0x30)?,
        at: 0,
    };
    cursor.finished()?;
    let mut seen = BTreeSet::new();
    let mut details = BTreeMap::new();
    let mut total = 0;
    let mut display_bytes = 0;
    while attributes.at < attributes.bytes.len() {
        if seen.len() == 32 {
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
                .all(|b| b.is_ascii_alphanumeric() || b".-;".contains(&b))
            || !seen.insert(name.clone())
        {
            return Err(Error::InvalidResponse);
        }
        let mut values = Ber {
            bytes: attribute.expected(0x31)?,
            at: 0,
        };
        attribute.finished()?;
        let selected = ATTRIBUTES.iter().any(|a| a.eq_ignore_ascii_case(&name));
        let mut projected = Vec::new();
        let mut count = 0;
        while values.at < values.bytes.len() {
            count += 1;
            total += 1;
            if count > 16 || total > 128 {
                return Err(Error::ByteLimit);
            }
            let value = values.expected(4)?;
            if !selected {
                continue;
            }
            if value.len() > 512 {
                return Err(Error::ByteLimit);
            }
            let value = std::str::from_utf8(value).map_err(|_| Error::InvalidResponse)?;
            if value.chars().any(char::is_control) {
                return Err(Error::InvalidResponse);
            }
            if name == "distinguishedname" && !value.eq_ignore_ascii_case(base) {
                return Err(Error::InvalidResponse);
            }
            if !projected.iter().any(|old| old == value) {
                display_bytes += name.len() + value.len();
                if display_bytes > 16384 {
                    return Err(Error::ByteLimit);
                }
                projected.push(value.to_owned());
            }
        }
        if selected && !projected.is_empty() {
            details.insert(name, projected);
        }
    }
    if details.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(details)
}
fn done(bytes: &[u8]) -> Result<u32, Error> {
    let mut cursor = Ber { bytes, at: 0 };
    let code = number(cursor.expected(0x0a)?)?;
    cursor.expected(4)?;
    cursor.expected(4)?;
    // Referral-bearing completion is unsupported, even after entries.
    cursor.finished()?;
    Ok(code)
}
pub fn run(
    endpoint: Endpoint<'_>,
    base: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let result = (|| {
        if base.is_empty() || validate_base(base).is_err() {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&request(base))?;
        let mut selected = None;
        for _ in 0..2 {
            let bytes = frame(&mut session)?;
            let (tag, body) = operation(&bytes)?;
            match tag {
                0x64 if selected.is_none() => selected = Some(entry(body, base)?),
                0x65 => {
                    let code = done(body)?;
                    return Ok((if code == 0 { selected } else { None }, code));
                }
                _ => return Err(Error::InvalidResponse),
            }
        }
        Err(Error::InvalidResponse)
    })();
    match result {
        Ok((details, code)) => {
            let complete = details.is_some();
            let mut details = details.unwrap_or_default();
            details.insert("Configured object DN".into(), vec![base.into()]);
            details.insert("Search result code".into(), vec![code.to_string()]);
            ResultRow{id:"native-ldap-selected-object".into(),title:"LDAP explicitly selected object metadata".into(),status:if complete{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One anonymous base-scope objectClass-present query for the explicitly configured DN, size limit one and two-second server time limit. Complete fixed message-ID/entry/result framing and matching returned DN are required. Only twelve selected text attributes are retained; access denial, missing object, partial results, referrals and alternative DN encodings remain unassessed. Values are advertisements, not verified AD identity, effective permissions, password ages, secure policy or CVE evidence. No bind, credentials, subtree, pagination, user/group enumeration, returned-name connection or write".into(),..Default::default()}
        }
        Err(error) => crate::native_wire::failed(
            "native-ldap-selected-object",
            "LDAP explicitly selected object metadata",
            error,
        ),
    }
}
#[cfg(test)]
#[path = "native_ldap_search_tests.rs"]
mod tests;
