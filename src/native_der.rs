// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded definite-length DER primitives shared by selected authentication metadata decoders.
use crate::native_wire::Error;
pub(crate) fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![tag];
    if body.len() < 128 {
        bytes.push(body.len() as u8);
    } else if body.len() < 256 {
        bytes.extend([0x81, body.len() as u8]);
    } else {
        bytes.push(0x82);
        bytes.extend((body.len() as u16).to_be_bytes());
    }
    bytes.extend(body);
    bytes
}
pub(crate) struct Der<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) at: usize,
}
impl<'a> Der<'a> {
    pub(crate) fn take(&mut self) -> Result<(u8, &'a [u8]), Error> {
        let tag = *self.bytes.get(self.at).ok_or(Error::InvalidResponse)?;
        let first = *self.bytes.get(self.at + 1).ok_or(Error::InvalidResponse)?;
        self.at += 2;
        let length = if first < 128 {
            usize::from(first)
        } else {
            let count = usize::from(first & 127);
            if count == 0 || count > 2 || self.bytes.get(self.at) == Some(&0) {
                return Err(Error::InvalidResponse);
            }
            let mut length = 0;
            for _ in 0..count {
                length = length * 256
                    + usize::from(*self.bytes.get(self.at).ok_or(Error::InvalidResponse)?);
                self.at += 1;
            }
            if length < 128 {
                return Err(Error::InvalidResponse);
            }
            length
        };
        if length > 16384 {
            return Err(Error::ByteLimit);
        }
        let end = self.at + length;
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
    pub(crate) fn done(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
pub(crate) fn unsigned(bytes: &[u8]) -> Result<u32, Error> {
    if bytes.is_empty()
        || bytes.len() > 5
        || bytes[0] & 128 != 0
        || (bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 128 == 0)
    {
        return Err(Error::InvalidResponse);
    }
    let bytes = if bytes.len() == 5 {
        if bytes[0] != 0 {
            return Err(Error::InvalidResponse);
        }
        &bytes[1..]
    } else {
        bytes
    };
    Ok(bytes
        .iter()
        .fold(0, |value, byte| (value << 8) | u32::from(*byte)))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn definite_lengths_and_unsigned_numbers_reject_ambiguous_or_unbounded_der() {
        for invalid in [
            b"\x04\x80\0\0".as_slice(),
            b"\x04\x81\x01x",
            b"\x04\x82\x00\x80",
            b"\x04\x83\x01\0\0",
            b"\x04\x82\xff\xff",
            b"\x04\x02x",
        ] {
            assert!(
                Der {
                    bytes: invalid,
                    at: 0
                }
                .take()
                .is_err()
            );
        }
        for invalid in [
            &[][..],
            &[128],
            &[0, 1],
            &[0, 128, 0, 0, 0, 0],
            &[1, 0, 0, 0, 0],
        ] {
            assert!(unsigned(invalid).is_err());
        }
        assert_eq!(unsigned(&[0, 255, 255, 255, 255]).unwrap(), u32::MAX);
        for length in [0, 1, 127, 128, 255, 256, 16384] {
            let encoded = tlv(4, &vec![42; length]);
            let mut decoder = Der {
                bytes: &encoded,
                at: 0,
            };
            assert_eq!(decoder.expected(4).unwrap(), &vec![42; length]);
            decoder.done().unwrap();
        }
    }
}
