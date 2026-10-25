// SPDX-License-Identifier: AGPL-3.0-only
//! Anonymous base-scope RootDSE only. No directory traversal, bind or referral chasing.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const ATTRIBUTES: [&str; 15] = [
    "vendorName",
    "vendorVersion",
    "supportedLDAPVersion",
    "supportedSASLMechanisms",
    "supportedControl",
    "supportedExtension",
    "namingContexts",
    "defaultNamingContext",
    "rootDomainNamingContext",
    "configurationNamingContext",
    "schemaNamingContext",
    "dnsHostName",
    "supportedCapabilities",
    "subschemaSubentry",
    "altServer",
];
pub(crate) fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    if body.len() < 128 {
        bytes.push(body.len() as u8);
    } else {
        let length = (body.len() as u32).to_be_bytes();
        let at = length.iter().position(|b| *b != 0).unwrap_or(3);
        bytes.push(0x80 + (4 - at) as u8);
        bytes.extend(&length[at..]);
    }
    bytes.extend(body);
    bytes
}
fn request() -> Vec<u8> {
    let mut search = vec![4, 0, 0x0a, 1, 0, 0x0a, 1, 0, 2, 1, 1, 2, 1, 2, 1, 1, 0];
    search.extend(tlv(0x87, b"objectClass"));
    let attributes = ATTRIBUTES
        .iter()
        .flat_map(|name| tlv(4, name.as_bytes()))
        .collect::<Vec<_>>();
    search.extend(tlv(0x30, &attributes));
    let mut message = vec![2, 1, 1];
    message.extend(tlv(0x63, &search));
    tlv(0x30, &message)
}
pub(crate) struct Ber<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) at: usize,
}
impl<'a> Ber<'a> {
    fn take(&mut self) -> Result<(u8, &'a [u8]), Error> {
        let tag = *self.bytes.get(self.at).ok_or(Error::InvalidResponse)?;
        let first = *self.bytes.get(self.at + 1).ok_or(Error::InvalidResponse)?;
        self.at += 2;
        let length = if first < 128 {
            usize::from(first)
        } else {
            let octets = usize::from(first & 127);
            if octets == 0 || octets > 4 {
                return Err(Error::InvalidResponse);
            }
            let mut length = 0usize;
            for _ in 0..octets {
                length = length
                    .checked_mul(256)
                    .and_then(|length| {
                        self.bytes
                            .get(self.at)
                            .and_then(|byte| length.checked_add(usize::from(*byte)))
                    })
                    .ok_or(Error::InvalidResponse)?;
                self.at += 1;
            }
            length
        };
        if length > 65536 {
            return Err(Error::ByteLimit);
        }
        let end = self.at.checked_add(length).ok_or(Error::InvalidResponse)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok((tag, value))
    }
    pub(crate) fn expected(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        let (actual, value) = self.take()?;
        if actual != tag {
            return Err(Error::InvalidResponse);
        }
        Ok(value)
    }
    pub(crate) fn finished(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
pub(crate) fn number(bytes: &[u8]) -> Result<u32, Error> {
    if bytes.is_empty() || bytes.len() > 4 || bytes[0] & 128 != 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(bytes
        .iter()
        .fold(0, |value, byte| (value << 8) | u32::from(*byte)))
}
pub(crate) fn frame(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = session.exact(2)?;
    if bytes[0] != 0x30 {
        return Err(Error::InvalidResponse);
    }
    let length = if bytes[1] < 128 {
        usize::from(bytes[1])
    } else {
        let octets = usize::from(bytes[1] & 127);
        if octets == 0 || octets > 4 {
            return Err(Error::InvalidResponse);
        }
        let tail = session.exact(octets)?;
        let length = tail
            .iter()
            .try_fold(0usize, |length, byte| {
                length
                    .checked_mul(256)
                    .and_then(|length| length.checked_add(usize::from(*byte)))
            })
            .ok_or(Error::InvalidResponse)?;
        bytes.extend(tail);
        length
    };
    if length > 65530 {
        return Err(Error::ByteLimit);
    }
    bytes.extend(session.exact(length)?);
    Ok(bytes)
}
pub(crate) fn operation(bytes: &[u8]) -> Result<(u8, &[u8]), Error> {
    let mut wrapper = Ber { bytes, at: 0 };
    let body = wrapper.expected(0x30)?;
    wrapper.finished()?;
    let mut message = Ber { bytes: body, at: 0 };
    if number(message.expected(2)?)? != 1 {
        return Err(Error::InvalidResponse);
    }
    let result = message.take()?;
    message.finished()?;
    Ok(result)
}
#[derive(Default)]
struct Inventory {
    details: BTreeMap<String, Vec<String>>,
    entry: bool,
    referral: bool,
    omitted: usize,
    display_bytes: usize,
}
impl Inventory {
    fn entry(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if self.entry {
            return Err(Error::InvalidResponse);
        }
        self.entry = true;
        let mut entry = Ber { bytes, at: 0 };
        if !entry.expected(4)?.is_empty() {
            return Err(Error::InvalidResponse);
        }
        let mut attributes = Ber {
            bytes: entry.expected(0x30)?,
            at: 0,
        };
        entry.finished()?;
        let mut seen = BTreeSet::new();
        let mut value_count = 0;
        while attributes.at < attributes.bytes.len() {
            if seen.len() >= 32 {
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
            while values.at < values.bytes.len() {
                value_count += 1;
                if value_count > 1024 {
                    return Err(Error::ByteLimit);
                }
                let value = values.expected(4)?;
                if !ATTRIBUTES
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(&name))
                {
                    continue;
                }
                let Some(value) = std::str::from_utf8(value)
                    .ok()
                    .filter(|value| value.len() <= 512 && !value.chars().any(char::is_control))
                else {
                    self.omitted += 1;
                    continue;
                };
                let selected = self.details.entry(name.clone()).or_default();
                if selected.len() >= 128 || self.display_bytes + value.len() + name.len() > 32768 {
                    self.omitted += 1;
                    continue;
                }
                self.display_bytes += value.len() + name.len();
                selected.push(value.into());
            }
        }
        Ok(())
    }
    fn done(mut self, bytes: &[u8]) -> Result<ResultRow, Error> {
        let mut result = Ber { bytes, at: 0 };
        let code = number(result.expected(0x0a)?)?;
        let _matched = result.expected(4)?;
        let _diagnostic = result.expected(4)?;
        if result.at < result.bytes.len() {
            let mut referrals = Ber {
                bytes: result.expected(0xa3)?,
                at: 0,
            };
            let mut count = 0;
            while referrals.at < referrals.bytes.len() {
                let _uri = referrals.expected(4)?;
                count += 1;
                if count > 16 {
                    return Err(Error::ByteLimit);
                }
            }
            self.referral = true;
        }
        result.finished()?;
        let complete = code == 0 && self.entry && !self.referral;
        if !complete {
            self.details.clear();
        }
        self.details.retain(|_, values| !values.is_empty());
        self.details.insert("Assessment".into(),vec![format!("Search result code {code}; complete selected root entry: {complete}; referrals discarded: {}; omitted oversized, unsupported or display-limited values: {}. Missing attributes are not inferred",self.referral,self.omitted)]);
        Ok(ResultRow{id:"native-ldap-rootdse".into(),title:"LDAP RootDSE metadata".into(),status:if complete{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details:self.details,evidence:"One anonymous base-scope empty-DN search with objectClass-present filter, size limit one, two-second server time limit and 15 selected operational attributes. Complete message-ID/framing/result validation is required. Returned names, contexts, controls, extensions and alternative servers are advertisements and are never followed; they do not prove Active Directory identity, effective authentication or vulnerability applicability. No bind, subtree search, non-root directory-object read, credential, referral connection or write was performed".into(),recommendation:"Review intentional RootDSE disclosure and independently verify effective directory access and TLS policy".into()})
    }
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&request())?;
    let mut inventory = Inventory::default();
    for _ in 0..18 {
        let bytes = frame(&mut session)?;
        let (tag, body) = operation(&bytes)?;
        match tag {
            0x64 => inventory.entry(body)?,
            0x65 => return inventory.done(body),
            0x73 => {
                let mut references = Ber { bytes: body, at: 0 };
                let mut count = 0;
                while references.at < references.bytes.len() {
                    let _uri = references.expected(4)?;
                    count += 1;
                    if count > 16 {
                        return Err(Error::ByteLimit);
                    }
                }
                inventory.referral = true;
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    Err(Error::ByteLimit)
}
#[cfg(test)]
#[path = "native_ldap_tests.rs"]
mod tests;
