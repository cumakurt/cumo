// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded canonical bencoding. Binary strings stay borrowed and never execute.
use crate::native_wire::Error;
use std::collections::BTreeMap;
#[derive(Debug, PartialEq)]
pub enum Value<'a> {
    Bytes(&'a [u8]),
    Integer(i64),
    List(Vec<Value<'a>>),
    Dictionary(BTreeMap<&'a [u8], Value<'a>>),
}
impl<'a> Value<'a> {
    pub fn bytes(&self) -> Result<&'a [u8], Error> {
        if let Self::Bytes(bytes) = self {
            Ok(bytes)
        } else {
            Err(Error::InvalidResponse)
        }
    }
    pub fn dictionary(&self) -> Result<&BTreeMap<&'a [u8], Value<'a>>, Error> {
        if let Self::Dictionary(values) = self {
            Ok(values)
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
struct Decoder<'a> {
    bytes: &'a [u8],
    at: usize,
    entries: usize,
}
impl<'a> Decoder<'a> {
    fn string(&mut self) -> Result<&'a [u8], Error> {
        let start = self.at;
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_digit) {
            self.at += 1;
            if self.at - start > 4 {
                return Err(Error::ByteLimit);
            }
        }
        let digits = self
            .bytes
            .get(start..self.at)
            .filter(|s| !s.is_empty())
            .ok_or(Error::InvalidResponse)?;
        if self.bytes.get(self.at) != Some(&b':') || (digits.len() > 1 && digits[0] == b'0') {
            return Err(Error::InvalidResponse);
        }
        self.at += 1;
        let size = std::str::from_utf8(digits)
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|n| *n <= 8192)
            .ok_or(Error::ByteLimit)?;
        let end = self.at.checked_add(size).ok_or(Error::InvalidResponse)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(value)
    }
    fn value(&mut self, depth: usize) -> Result<Value<'a>, Error> {
        self.entries += 1;
        if depth > 16 || self.entries > 512 {
            return Err(Error::ByteLimit);
        }
        match *self.bytes.get(self.at).ok_or(Error::InvalidResponse)? {
            b'0'..=b'9' => Ok(Value::Bytes(self.string()?)),
            b'i' => {
                self.at += 1;
                let start = self.at;
                while self
                    .bytes
                    .get(self.at)
                    .is_some_and(|b| b.is_ascii_digit() || *b == b'-')
                {
                    self.at += 1;
                    if self.at - start > 20 {
                        return Err(Error::ByteLimit);
                    }
                }
                let raw = self
                    .bytes
                    .get(start..self.at)
                    .ok_or(Error::InvalidResponse)?;
                if self.bytes.get(self.at) != Some(&b'e')
                    || raw.is_empty()
                    || raw == b"-0"
                    || raw.starts_with(b"-0")
                    || (raw.len() > 1 && raw[0] == b'0')
                {
                    return Err(Error::InvalidResponse);
                }
                let value = std::str::from_utf8(raw)
                    .ok()
                    .and_then(|s| s.parse().ok())
                    .ok_or(Error::InvalidResponse)?;
                self.at += 1;
                Ok(Value::Integer(value))
            }
            b'l' => {
                self.at += 1;
                let mut values = Vec::new();
                while self.bytes.get(self.at) != Some(&b'e') {
                    if values.len() == 128 {
                        return Err(Error::ByteLimit);
                    }
                    values.push(self.value(depth + 1)?);
                }
                self.at += 1;
                Ok(Value::List(values))
            }
            b'd' => {
                self.at += 1;
                let mut values = BTreeMap::new();
                let mut previous: Option<&[u8]> = None;
                while self.bytes.get(self.at) != Some(&b'e') {
                    if values.len() == 64 {
                        return Err(Error::ByteLimit);
                    }
                    let key = self.string()?;
                    if key.len() > 64 || previous.is_some_and(|p| p >= key) {
                        return Err(Error::InvalidResponse);
                    }
                    previous = Some(key);
                    let value = self.value(depth + 1)?;
                    values.insert(key, value);
                }
                self.at += 1;
                Ok(Value::Dictionary(values))
            }
            _ => Err(Error::InvalidResponse),
        }
    }
}
pub fn parse(bytes: &[u8]) -> Result<Value<'_>, Error> {
    if bytes.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    let mut decoder = Decoder {
        bytes,
        at: 0,
        entries: 0,
    };
    let value = decoder.value(0)?;
    if decoder.at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
pub fn string(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend(bytes.len().to_string().as_bytes());
    out.push(b':');
    out.extend(bytes);
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn canonical_frames_support_binary_strings_and_reject_duplicate_ordering_truncation_and_noncanonical_numbers()
     {
        let frame = b"d1:ai-2e1:bl3:a\0bee";
        assert!(parse(frame).is_ok());
        for cut in 0..frame.len() {
            assert!(parse(&frame[..cut]).is_err());
        }
        for bad in [
            b"i-0e".as_slice(),
            b"i01e",
            b"i--1e",
            b"01:x",
            b"d1:ai1e1:ai2ee",
            b"d1:bi1e1:ai2ee",
            b"0:extra",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
        let nested = [vec![b'l'; 18], b"0:".to_vec(), vec![b'e'; 18]].concat();
        assert!(parse(&nested).is_err());
        assert!(parse(&vec![b'x'; 8193]).is_err());
    }
}
