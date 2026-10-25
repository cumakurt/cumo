// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed JRMP Registry.list only; restricted String[] wire decoding, never Java deserialization.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const CALL: &[u8] = &[
    0x4a, 0x52, 0x4d, 0x49, 0x0, 0x2, 0x4c, 0x50, 0xac, 0xed, 0x0, 0x5, 0x77, 0x22, 0x0, 0x0, 0x0,
    0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0, 0x0,
    0x0, 0x0, 0x0, 0x1, 0x44, 0x15, 0x4d, 0xc9, 0xd4, 0xe6, 0x3b, 0xdf,
];
struct Cursor<'a> {
    bytes: &'a [u8],
}
impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let value = self.bytes.get(..len).ok_or(Error::InvalidResponse)?;
        self.bytes = &self.bytes[len..];
        Ok(value)
    }
    fn byte(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    fn short(&mut self) -> Result<usize, Error> {
        Ok(usize::from(u16::from_be_bytes(
            self.take(2)?.try_into().unwrap(),
        )))
    }
    fn int(&mut self) -> Result<usize, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
}
fn modified(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() > 1536 {
        return Err(Error::ByteLimit);
    }
    let mut units = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let first = bytes[at];
        at += 1;
        let unit = if (1..=127).contains(&first) {
            u16::from(first)
        } else if (0xc0..=0xdf).contains(&first) {
            let second = *bytes.get(at).ok_or(Error::InvalidResponse)?;
            at += 1;
            if second & 0xc0 != 0x80 {
                return Err(Error::InvalidResponse);
            }
            let unit = (u16::from(first & 31) << 6) | u16::from(second & 63);
            if unit < 128 && unit != 0 {
                return Err(Error::InvalidResponse);
            }
            unit
        } else if (0xe0..=0xef).contains(&first) {
            let tail = bytes.get(at..at + 2).ok_or(Error::InvalidResponse)?;
            at += 2;
            if tail.iter().any(|b| b & 0xc0 != 0x80) {
                return Err(Error::InvalidResponse);
            }
            let unit = (u16::from(first & 15) << 12)
                | (u16::from(tail[0] & 63) << 6)
                | u16::from(tail[1] & 63);
            if unit < 2048 {
                return Err(Error::InvalidResponse);
            }
            unit
        } else {
            return Err(Error::InvalidResponse);
        };
        units.push(unit);
    }
    let text = String::from_utf16(&units).map_err(|_| Error::InvalidResponse)?;
    if text.len() > 512 {
        return Err(Error::ByteLimit);
    }
    Ok(text)
}
fn names(bytes: &[u8]) -> Result<Option<Vec<String>>, Error> {
    if bytes.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let mut cursor = Cursor { bytes };
    if cursor.take(5)? != [0x51, 0xac, 0xed, 0, 5] {
        return Err(Error::InvalidResponse);
    }
    let mut header = Vec::new();
    while header.len() < 15 {
        let length = match cursor.byte()? {
            0x77 => usize::from(cursor.byte()?),
            0x7a => cursor.int()?,
            _ => return Err(Error::InvalidResponse),
        };
        if length == 0 || length > 15 - header.len() {
            return Err(Error::InvalidResponse);
        }
        header.extend(cursor.take(length)?);
    }
    match header[0] {
        2 => return Ok(None),
        1 => {}
        _ => return Err(Error::InvalidResponse),
    }
    if cursor.take(2)? != [0x75, 0x72] {
        return Err(Error::InvalidResponse);
    }
    let length = cursor.short()?;
    if cursor.take(length)? != b"[Ljava.lang.String;"
        || cursor.take(11)? != [0xad, 0xd2, 0x56, 0xe7, 0xe9, 0x1d, 0x7b, 0x47, 2, 0, 0]
    {
        return Err(Error::InvalidResponse);
    }
    let annotation = cursor.byte()?;
    if annotation == 0x70 {
        if cursor.byte()? != 0x78 {
            return Err(Error::InvalidResponse);
        }
    } else if annotation != 0x78 {
        return Err(Error::InvalidResponse);
    }
    if cursor.byte()? != 0x70 {
        return Err(Error::InvalidResponse);
    }
    let count = cursor.int()?;
    if count > 128 {
        return Err(Error::ByteLimit);
    }
    let mut values: Vec<String> = Vec::new();
    let mut strings: Vec<String> = Vec::new();
    for _ in 0..count {
        let entry = match cursor.byte()? {
            0x74 => {
                let length = cursor.short()?;
                let value = modified(cursor.take(length)?)?;
                strings.push(value.clone());
                value
            }
            0x7c => {
                let length = u64::from_be_bytes(cursor.take(8)?.try_into().unwrap());
                if length > 1536 {
                    return Err(Error::ByteLimit);
                }
                let value = modified(cursor.take(length as usize)?)?;
                strings.push(value.clone());
                value
            }
            0x71 => {
                let handle = cursor
                    .int()?
                    .checked_sub(0x7e0002)
                    .ok_or(Error::InvalidResponse)?;
                strings.get(handle).ok_or(Error::InvalidResponse)?.clone()
            }
            _ => return Err(Error::InvalidResponse),
        };
        values.push(entry);
    }
    if !cursor.bytes.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(Some(values))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(CALL)?;
    let bytes = session.until_eof(32768)?;
    let parsed = names(&bytes)?;
    let observed = parsed.is_some();
    let mut details = BTreeMap::new();
    if let Some(names) = parsed {
        let total = names.len();
        let mut omitted = 0;
        let selected = names
            .into_iter()
            .take(32)
            .filter(|name| {
                let retain = !name.is_empty()
                    && !name.chars().any(char::is_control)
                    && !name.contains("://")
                    && !name.contains('@');
                if !retain {
                    omitted += 1;
                }
                retain
            })
            .collect();
        details.insert("Advertised binding names".into(), selected);
        details.insert("Advertised binding count".into(), vec![total.to_string()]);
        details.insert("Display coverage".into(),vec![format!("At most first 32 bindings from a complete list of at most 128; {omitted} displayed positions omitted for empty/control/address-like contents; not complete application inventory")]);
    } else {
        details.insert(
            "Return assessment".into(),
            vec![
                "Exceptional return; object contents discarded without class decoding or execution"
                    .into(),
            ],
        );
    }
    Ok(ResultRow{id:"native-rmi-registry-list".into(),title:"RMI registry binding advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned cancellable JRMP v2 SingleOp fixed Registry.list call with no arguments, requiring bounded EOF-framed serialization and only a supported String[] descriptor, fixed serial UID, canonical modified UTF-8 and prior string references. At most 128 bindings are decoded and 32 displayed; URI-like/control-containing names are omitted. Return UID, exceptional objects and codebase annotations are not interpreted or followed. This is partial registry discovery: object lookup/classpath/interface/reference enumeration is not performed. No Java classes are loaded, deserialized or executed; no arbitrary method, lookup, bind, rebind, unbind, DGC, callback, HTTP fallback, authentication or returned-endpoint request is sent. Names remain advertisements, not reachable services, software/OS identity, authorization policy or vulnerability proof".into(),recommendation:"Restrict registry reachability, review intended binding-name exposure and independently validate application authorization".into()})
}
#[cfg(test)]
#[path = "native_rmi_tests.rs"]
mod tests;
