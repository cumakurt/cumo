// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed CUPS-Get-Printers attribute inventory; no jobs, documents, devices or administration.
use crate::{native_wire::Error, protocol_checks::ResultRow};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
};
pub struct Query {
    pub id: u32,
    pub body: Vec<u8>,
}
const SELECTED: [&str; 6] = [
    "printer-name",
    "printer-make-and-model",
    "printer-state",
    "printer-is-accepting-jobs",
    "queued-job-count",
    "document-format-supported",
];
pub(crate) fn attribute(bytes: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    bytes.push(tag);
    bytes.extend((name.len() as u16).to_be_bytes());
    bytes.extend(name.as_bytes());
    bytes.extend((value.len() as u16).to_be_bytes());
    bytes.extend(value);
}
pub(crate) fn query(operation: u16) -> Result<Query, Error> {
    let mut nonce = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(|_| Error::Crypto)?;
    let id = (u32::from_be_bytes(nonce) & 0x7fff_ffff).max(1);
    let mut body = vec![1, 1];
    body.extend(operation.to_be_bytes());
    body.extend(id.to_be_bytes());
    body.push(1);
    attribute(&mut body, 0x47, "attributes-charset", b"utf-8");
    attribute(&mut body, 0x48, "attributes-natural-language", b"en");
    Ok(Query { id, body })
}
pub fn request() -> Result<Query, Error> {
    let Query { id, mut body } = query(0x4002)?;
    attribute(&mut body, 0x21, "limit", &32u32.to_be_bytes());
    for (index, name) in SELECTED.iter().enumerate() {
        attribute(
            &mut body,
            0x44,
            if index == 0 {
                "requested-attributes"
            } else {
                ""
            },
            name.as_bytes(),
        );
    }
    body.push(3);
    Ok(Query { id, body })
}
pub fn advertised(value: &str) -> bool {
    value.split_ascii_whitespace().any(|token| {
        token
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("CUPS/"))
            && token.as_bytes().get(5).is_some_and(u8::is_ascii_digit)
    })
}
#[derive(Default)]
pub(crate) struct Attribute {
    tag: u8,
    values: Vec<Vec<u8>>,
}
pub(crate) type Group = BTreeMap<String, Attribute>;
pub(crate) fn field<'a>(group: &'a Group, name: &str, tag: u8) -> Result<Option<&'a [u8]>, Error> {
    let Some(value) = group.get(name) else {
        return Ok(None);
    };
    if matches!(value.tag, 0x10..=0x17) && value.values.len() == 1 && value.values[0].is_empty() {
        return Ok(None);
    }
    if value.tag != tag || value.values.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    Ok(Some(&value.values[0]))
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    let value = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}
pub(crate) fn number(group: &Group, name: &str, tag: u8) -> Result<Option<u32>, Error> {
    let Some(bytes) = field(group, name, tag)? else {
        return Ok(None);
    };
    let value = u32::from_be_bytes(bytes.try_into().map_err(|_| Error::InvalidResponse)?);
    if value > i32::MAX as u32 {
        return Err(Error::InvalidResponse);
    }
    Ok(Some(value))
}
fn operation(group: &Group) -> Result<(), Error> {
    if !field(group, "attributes-charset", 0x47)?
        .is_some_and(|value| value.eq_ignore_ascii_case(b"utf-8"))
    {
        return Err(Error::InvalidResponse);
    }
    let language =
        field(group, "attributes-natural-language", 0x48)?.ok_or(Error::InvalidResponse)?;
    if language.is_empty()
        || language.len() > 64
        || !language
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
    {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
fn length<'a>(bytes: &'a [u8], at: &mut usize, limit: usize) -> Result<&'a [u8], Error> {
    let header = bytes.get(*at..*at + 2).ok_or(Error::InvalidResponse)?;
    let length = u16::from_be_bytes([header[0], header[1]]) as usize;
    *at += 2;
    if length > limit {
        return Err(Error::ByteLimit);
    }
    let value = bytes.get(*at..*at + length).ok_or(Error::InvalidResponse)?;
    *at += length;
    Ok(value)
}
fn groups(bytes: &[u8], id: u32) -> Result<(u16, Vec<Group>), Error> {
    groups_for(bytes, id, 4)
}
pub(crate) fn groups_for(bytes: &[u8], id: u32, expected: u8) -> Result<(u16, Vec<Group>), Error> {
    if id == 0
        || id > i32::MAX as u32
        || !(9..=32768).contains(&bytes.len())
        || bytes[..2] != [1, 1]
        || bytes[4..8] != id.to_be_bytes()
        || bytes[8] != 1
        || !matches!(expected, 2 | 4)
    {
        return Err(Error::InvalidResponse);
    }
    let status = u16::from_be_bytes([bytes[2], bytes[3]]);
    let mut at = 9;
    let mut group = Group::new();
    let mut printers = Vec::new();
    let mut kind = 1;
    let mut unsupported = false;
    let mut previous = String::new();
    let mut values = 0;
    while at < bytes.len() {
        let tag = bytes[at];
        at += 1;
        if matches!(tag, 1..=5) {
            if kind == 5 && group.is_empty() {
                return Err(Error::InvalidResponse);
            }
            if kind == 1 {
                operation(&group)?;
            } else if kind == expected {
                if group.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                printers.push(group);
                group = Group::new();
            }
            if tag == 3 {
                if at != bytes.len() {
                    return Err(Error::InvalidResponse);
                }
                return Ok((status, printers));
            }
            if tag == expected {
                if printers.len() >= 32 {
                    return Err(Error::ByteLimit);
                }
            } else if tag == 5 && kind == 1 && !unsupported {
                unsupported = true;
            } else {
                return Err(Error::InvalidResponse);
            }
            group.clear();
            previous.clear();
            kind = tag;
            continue;
        }
        values += 1;
        if values > 1024 || !(0x10..=0x49).contains(&tag) || matches!(tag, 0x34 | 0x37) {
            return Err(Error::InvalidResponse);
        }
        let name = length(bytes, &mut at, 64)?;
        let value = length(bytes, &mut at, 1024)?;
        if !name.is_empty() {
            if !name.iter().all(|byte| {
                byte.is_ascii_lowercase()
                    || byte.is_ascii_digit()
                    || matches!(byte, b'-' | b'_' | b'.')
            }) {
                return Err(Error::InvalidResponse);
            }
            previous = std::str::from_utf8(name)
                .map_err(|_| Error::InvalidResponse)?
                .into();
            if group.len() >= 64 || group.contains_key(&previous) {
                return Err(Error::InvalidResponse);
            }
            group.insert(
                previous.clone(),
                Attribute {
                    tag,
                    values: Vec::new(),
                },
            );
        }
        let attribute = group.get_mut(&previous).ok_or(Error::InvalidResponse)?;
        if attribute.tag != tag || attribute.values.len() >= 128 {
            return Err(Error::InvalidResponse);
        }
        attribute.values.push(value.to_vec());
    }
    Err(Error::InvalidResponse)
}
fn inventory(bytes: &[u8], id: u32) -> Result<(u16, BTreeMap<String, Vec<String>>), Error> {
    let (status, printers) = groups(bytes, id)?;
    let mut details = BTreeMap::from([(
        "IPP response status".into(),
        vec![format!("0x{status:04x}")],
    )]);
    if status > 2 {
        details.insert("IPP assessment".into(),vec!["Unsupported or denied selected Get-Printers result; raw error text discarded, no credential fallback or administration attempted".into()]);
        return Ok((status, details));
    }
    let mut seen = BTreeSet::new();
    let mut names = Vec::new();
    let mut models = Vec::new();
    let mut states = Vec::new();
    let mut formats = Vec::new();
    for (index, printer) in printers.iter().enumerate() {
        let name = text(field(printer, "printer-name", 0x42)?.ok_or(Error::InvalidResponse)?)?;
        if !seen.insert(name.clone()) {
            return Err(Error::InvalidResponse);
        }
        let model = field(printer, "printer-make-and-model", 0x41)?
            .map(text)
            .transpose()?;
        let state = number(printer, "printer-state", 0x23)?;
        if state.is_some_and(|value| !matches!(value, 3..=5)) {
            return Err(Error::InvalidResponse);
        }
        let queued = number(printer, "queued-job-count", 0x21)?;
        let accepting = match field(printer, "printer-is-accepting-jobs", 0x22)? {
            Some([0]) => Some(false),
            Some([1]) => Some(true),
            None => None,
            _ => return Err(Error::InvalidResponse),
        };
        if index < 16 {
            names.push(format!("{}: {name}", index + 1));
            if let Some(model) = model {
                models.push(format!("{}: {model}", index + 1));
            }
            states.push(format!(
                "{}: state={}; accepting_jobs={}; queued_job_count={}",
                index + 1,
                state.map_or("not returned".into(), |value| value.to_string()),
                accepting.map_or("not returned".into(), |value| value.to_string()),
                queued.map_or("not returned".into(), |value| value.to_string())
            ));
        }
        if let Some(attribute) = printer.get("document-format-supported") {
            if attribute.tag != 0x49 {
                return Err(Error::InvalidResponse);
            }
            let mut unique = BTreeSet::new();
            for (n, value) in attribute.values.iter().enumerate() {
                let value = std::str::from_utf8(value).map_err(|_| Error::InvalidResponse)?;
                if value.len() > 128
                    || value.is_empty()
                    || !value.contains('/')
                    || !value.bytes().all(|byte| byte.is_ascii_graphic())
                    || !unique.insert(value)
                {
                    return Err(Error::InvalidResponse);
                }
                if index < 16 && n < 8 {
                    formats.push(format!("{}: {value}", index + 1));
                }
            }
        }
    }
    details.insert("Printer name advertisements".into(), names);
    details.insert("Printer model advertisements".into(), models);
    details.insert("Printer state and queue advertisements".into(), states);
    details.insert("Document format advertisements".into(), formats);
    details.insert("Inventory coverage".into(),vec![format!("{} printer groups returned for requested limit=32; at most 16 printers and 8 formats per displayed printer shown; additional or filtered printers and actual job access remain unassessed",printers.len())]);
    Ok((status, details))
}
pub fn unavailable() -> ResultRow {
    crate::native_wire::failed(
        "native-cups-info",
        "IPP selected printer advertisements",
        Error::InvalidResponse,
    )
}
pub fn assess(status: u16, mime: Option<&str>, bytes: &[u8], id: Option<u32>) -> ResultRow {
    let parsed = if status == 200
        && mime.is_some_and(|mime| {
            mime.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/ipp")
        }) {
        id.and_then(|id| inventory(bytes, id).ok())
    } else {
        None
    };
    let Some((code, mut details)) = parsed else {
        let mut result = unavailable();
        result
            .details
            .insert("HTTP response status".into(), vec![status.to_string()]);
        return result;
    };
    details.insert("HTTP response status".into(), vec![status.to_string()]);
    ResultRow{id:"native-cups-info".into(),title:"IPP selected printer advertisements".into(),status:if code<=2{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned HTTP(S) POST to the selected root resource sends only CUPS-Get-Printers (0x4002), a fresh positive request ID, limit=32 and six selected attributes. Complete bounded HTTP/IPP content type, version, echoed ID, group/attribute/value framing and selected typed fields are required. Unknown flat attribute values, error text, users, locations, device/printer URIs, credentials and other unrequested data are discarded; collections and other unsupported encodings remain unassessed. Returned printer groups and queue counts are advertisements, not complete topology, job access, vendor/OS identity or vulnerability proof. This request retrieves no job/document content and performs no device, credential, print/scan, subscription or administration operation; a separately reported state-only Get-Jobs stage may follow supported printer inventory".into(),recommendation:"Review intended printer inventory exposure and independently verify authentication, authorization and actual job/document access policy".into()}
}
#[cfg(test)]
#[path = "native_ipp_tests.rs"]
mod tests;
