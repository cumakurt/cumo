// SPDX-License-Identifier: AGPL-3.0-only
//! Inert, schema-specific Java wire metadata reader. No generic object graph decoder.
use super::{Cursor, modified};
use crate::native_wire::Error;
use std::collections::{BTreeMap, BTreeSet};
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Metadata {
    pub classes: Vec<String>,
    pub interfaces: Vec<String>,
    pub codebases: Vec<String>,
    pub reference: String,
}
struct Decoder<'a> {
    cursor: Cursor<'a>,
    next: u32,
    strings: BTreeMap<u32, String>,
    codebases: BTreeSet<String>,
}
fn class_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.split('.').all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'$'))
        })
}
impl Decoder<'_> {
    fn handle(&mut self) -> u32 {
        let handle = self.next;
        self.next += 1;
        handle
    }
    fn utf(&mut self) -> Result<String, Error> {
        let length = self.cursor.short()?;
        modified(self.cursor.take(length)?)
    }
    fn string(&mut self) -> Result<Option<String>, Error> {
        match self.cursor.byte()? {
            0x70 => Ok(None),
            0x74 => {
                let value = self.utf()?;
                let handle = self.handle();
                self.strings.insert(handle, value.clone());
                Ok(Some(value))
            }
            0x71 => {
                let handle = self.cursor.int()? as u32;
                self.strings
                    .get(&handle)
                    .cloned()
                    .map(Some)
                    .ok_or(Error::InvalidResponse)
            }
            _ => Err(Error::InvalidResponse),
        }
    }
    fn annotation(&mut self) -> Result<(), Error> {
        // MarshalOutputStream supplies one location String/null (or no annotation).
        if self.cursor.bytes.first() != Some(&0x78)
            && let Some(value) = self.string()?
        {
            for location in value.split_ascii_whitespace().take(8) {
                if (location.starts_with("http://") || location.starts_with("https://"))
                    && !location.contains(['@', '?', '#', '\\'])
                    && location.bytes().all(|b| b.is_ascii_graphic())
                {
                    self.codebases.insert(location.to_owned());
                }
            }
        }
        if self.cursor.byte()? != 0x78 {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }
    fn descriptor(
        &mut self,
        expected: Option<(&str, u64)>,
        proxy_field: bool,
    ) -> Result<String, Error> {
        if self.cursor.byte()? != 0x72 {
            return Err(Error::InvalidResponse);
        }
        let name = self.utf()?;
        let uid = u64::from_be_bytes(self.cursor.take(8)?.try_into().unwrap());
        self.handle();
        if let Some((expected, expected_uid)) = expected {
            if name != expected || uid != expected_uid {
                return Err(Error::InvalidResponse);
            }
        } else if !class_name(&name) || !name.ends_with("_Stub") {
            return Err(Error::InvalidResponse);
        }
        let flags = self.cursor.byte()?;
        let count = self.cursor.short()?;
        let expected_flags = if name == "java.rmi.server.RemoteObject" {
            3
        } else {
            2
        };
        if flags != expected_flags || count != usize::from(proxy_field) {
            return Err(Error::InvalidResponse);
        }
        if proxy_field
            && (self.cursor.byte()? != b'L'
                || self.utf()? != "h"
                || self.string()?.as_deref() != Some("Ljava/lang/reflect/InvocationHandler;"))
        {
            return Err(Error::InvalidResponse);
        }
        self.annotation()?;
        Ok(name)
    }
    fn remote_object(&mut self, classes: &mut Vec<String>) -> Result<(), Error> {
        classes.push(self.descriptor(
            Some(("java.rmi.server.RemoteObject", 0xd361b4910c61331e)),
            false,
        )?);
        if self.cursor.byte()? != 0x70 {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }
    fn reference(&mut self) -> Result<String, Error> {
        let mut block = Vec::new();
        loop {
            let length = match self.cursor.byte()? {
                0x77 => usize::from(self.cursor.byte()?),
                0x7a => self.cursor.int()?,
                0x78 => break,
                _ => return Err(Error::InvalidResponse),
            };
            if length == 0 || block.len() + length > 2048 {
                return Err(Error::ByteLimit);
            }
            block.extend(self.cursor.take(length)?);
        }
        let mut cursor = Cursor { bytes: &block };
        let length = cursor.short()?;
        let kind = modified(cursor.take(length)?)?;
        match kind.as_str() {
            "UnicastRef" => (),
            "UnicastRef2" if cursor.byte()? == 0 => (),
            _ => return Err(Error::InvalidResponse),
        }
        // Ref2 format 1 embeds a socket factory object and is intentionally rejected.
        let length = cursor.short()?;
        let host = modified(cursor.take(length)?)?;
        crate::targets::valid_host(&host).map_err(|_| Error::InvalidResponse)?;
        let port = cursor.int()?;
        if !(1..=65535).contains(&port) {
            return Err(Error::InvalidResponse);
        }
        cursor.take(22)?; // ObjID long + UID int/long/short: opaque identifier, never reused.
        if cursor.byte()? > 1 || !cursor.bytes.is_empty() {
            return Err(Error::InvalidResponse);
        }
        Ok(format!(
            "{kind} advertised host={host} port={port}; endpoint not contacted"
        ))
    }
}
pub(super) fn parse(bytes: &[u8]) -> Result<Option<Metadata>, Error> {
    if bytes.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let mut decoder = Decoder {
        cursor: Cursor { bytes },
        next: 0x7e0000,
        strings: BTreeMap::new(),
        codebases: BTreeSet::new(),
    };
    if decoder.cursor.take(5)? != [0x51, 0xac, 0xed, 0, 5] {
        return Err(Error::InvalidResponse);
    }
    let mut header: Vec<u8> = Vec::new();
    while header.len() < 15 {
        let length = match decoder.cursor.byte()? {
            0x77 => usize::from(decoder.cursor.byte()?),
            0x7a => decoder.cursor.int()?,
            _ => return Err(Error::InvalidResponse),
        };
        if length == 0 || length > 15 - header.len() {
            return Err(Error::InvalidResponse);
        }
        header.extend_from_slice(decoder.cursor.take(length)?);
    }
    if header[0] == 2 {
        return Ok(None);
    }
    if header[0] != 1 || decoder.cursor.byte()? != 0x73 {
        return Err(Error::InvalidResponse);
    }
    let mut classes = Vec::new();
    let mut interfaces = Vec::new();
    if decoder.cursor.bytes.first() == Some(&0x7d) {
        decoder.cursor.byte()?;
        decoder.handle();
        let count = decoder.cursor.int()?;
        if count == 0 || count > 16 {
            return Err(Error::ByteLimit);
        }
        for _ in 0..count {
            let name = decoder.utf()?;
            if !class_name(&name) || interfaces.contains(&name) {
                return Err(Error::InvalidResponse);
            }
            interfaces.push(name);
        }
        decoder.annotation()?;
        classes
            .push(decoder.descriptor(Some(("java.lang.reflect.Proxy", 0xe127da20cc1043cb)), true)?);
        if decoder.cursor.byte()? != 0x70 {
            return Err(Error::InvalidResponse);
        }
        decoder.handle(); // outer proxy object handle
        if decoder.cursor.byte()? != 0x73 {
            return Err(Error::InvalidResponse);
        }
        classes.push(decoder.descriptor(
            Some(("java.rmi.server.RemoteObjectInvocationHandler", 2)),
            false,
        )?);
        decoder.remote_object(&mut classes)?;
        decoder.handle(); // handler object handle
    } else {
        classes.push(decoder.descriptor(None, false)?);
        classes.push(decoder.descriptor(
            Some(("java.rmi.server.RemoteStub", 0xe9fedcc98be1651a)),
            false,
        )?);
        decoder.remote_object(&mut classes)?;
        decoder.handle();
    }
    let reference = decoder.reference()?;
    if !decoder.cursor.bytes.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(Some(Metadata {
        classes,
        interfaces,
        codebases: decoder.codebases.into_iter().collect(),
        reference,
    }))
}
