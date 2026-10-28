// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded NDR32 RPC over the authenticated, signed SMB2 canonical pipes.
use crate::{
    native_smb_session::{Smb, decode_utf16},
    native_wire::Error,
};

const NDR32: [u8; 20] = [
    4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2, 0, 0,
    0,
];
pub fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_le_bytes()).collect()
}
fn packet(kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
    let mut p = vec![5, 0, kind, 3, 0x10, 0, 0, 0];
    p.extend(((16 + body.len()) as u16).to_le_bytes());
    p.extend([0, 0]);
    p.extend(id.to_le_bytes());
    p.extend(body);
    p
}
fn header(p: &[u8], kind: u8, id: u32) -> Result<(), Error> {
    if p.len() < 16
        || p[..3] != [5, 0, kind]
        || p[3] & !3 != 0
        || p[4..8] != [0x10, 0, 0, 0]
        || p[10..12] != [0, 0]
        || p[12..16] != id.to_le_bytes()
    {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
fn bind_ack(p: &[u8]) -> Result<(), Error> {
    header(p, 12, 1)?;
    if p[3] != 3
        || u16::from_le_bytes(p[8..10].try_into().unwrap()) as usize != p.len()
        || p.len() < 26
    {
        return Err(Error::InvalidResponse);
    }
    let address = u16::from_le_bytes(p[24..26].try_into().unwrap()) as usize;
    let at = (26 + address + 3) & !3;
    let result = p.get(at..at + 28).ok_or(Error::InvalidResponse)?;
    if at + 28 != p.len() || result[..8] != [1, 0, 0, 0, 0, 0, 0, 0] || result[8..] != NDR32 {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
fn response(p: &[u8], id: u32) -> Result<Vec<u8>, Error> {
    if p.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    let mut at = 0;
    let mut out = vec![];
    let mut finished = false;
    while at < p.len() {
        let fragment = p.get(at..).ok_or(Error::InvalidResponse)?;
        header(fragment, 2, id)?;
        let size = u16::from_le_bytes(fragment[8..10].try_into().unwrap()) as usize;
        let f = fragment
            .get(..size)
            .filter(|f| f.len() >= 24)
            .ok_or(Error::InvalidResponse)?;
        if finished || (at == 0) != (f[3] & 1 != 0) || f[20..24] != [0, 0, 0, 0] {
            return Err(Error::InvalidResponse);
        }
        // Allocation hints are advisory, but never permit an oversized result.
        if u32::from_le_bytes(f[16..20].try_into().unwrap()) > 8192 {
            return Err(Error::ByteLimit);
        }
        out.extend_from_slice(&f[24..]);
        finished = f[3] & 2 != 0;
        at += size;
    }
    if !finished {
        return Err(Error::InvalidResponse);
    }
    Ok(out)
}
fn complete(p: &[u8], kind: u8, id: u32) -> Result<bool, Error> {
    let mut at = 0;
    while at < p.len() {
        if p.len() - at < 16 {
            return Ok(false);
        }
        let f = &p[at..];
        header(f, kind, id)?;
        let size = u16::from_le_bytes(f[8..10].try_into().unwrap()) as usize;
        if size < 16 {
            return Err(Error::InvalidResponse);
        }
        if size > f.len() {
            return Ok(false);
        }
        at += size;
        if f[3] & 2 != 0 {
            return if at == p.len() {
                Ok(true)
            } else {
                Err(Error::InvalidResponse)
            };
        }
    }
    Ok(false)
}
fn receive(
    smb: &mut Smb<'_>,
    file: [u8; 16],
    request: &[u8],
    kind: u8,
    id: u32,
) -> Result<Vec<u8>, Error> {
    let mut p = smb.pipe_transceive(file, request)?;
    for _ in 0..8 {
        if complete(&p, kind, id)? {
            return Ok(p);
        }
        if p.len() >= 8192 {
            return Err(Error::ByteLimit);
        }
        p.extend(smb.pipe_read(file, 8192 - p.len())?);
    }
    Err(Error::ByteLimit)
}
pub struct Rpc<'s, 'a> {
    smb: &'s mut Smb<'a>,
    file: [u8; 16],
    id: u32,
}
impl<'s, 'a> Rpc<'s, 'a> {
    pub fn bind(
        smb: &'s mut Smb<'a>,
        host: &str,
        pipe: &str,
        uuid: [u8; 16],
        version: u32,
    ) -> Result<Self, Error> {
        if !["srvsvc", "samr", "svcctl", "winreg", "spoolss"].contains(&pipe) {
            return Err(Error::InvalidResponse);
        }
        smb.tree_connect(host, "IPC$")?;
        let file = smb.open(pipe, false)?;
        let mut body = vec![0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0];
        body.extend(uuid);
        body.extend(version.to_le_bytes());
        body.extend(NDR32);
        let result = receive(smb, file, &packet(11, 1, &body), 12, 1).and_then(|p| bind_ack(&p));
        if let Err(error) = result {
            smb.close(file);
            return Err(error);
        }
        Ok(Self { smb, file, id: 1 })
    }
    pub fn call(&mut self, opnum: u16, stub: &[u8]) -> Result<Vec<u8>, Error> {
        if stub.len() > 4096 {
            return Err(Error::ByteLimit);
        }
        self.id = self.id.checked_add(1).ok_or(Error::ByteLimit)?;
        let mut body = words(&[stub.len() as u32]);
        body.extend([0, 0]);
        body.extend(opnum.to_le_bytes());
        body.extend(stub);
        response(
            &receive(self.smb, self.file, &packet(0, self.id, &body), 2, self.id)?,
            self.id,
        )
    }
}
impl Drop for Rpc<'_, '_> {
    fn drop(&mut self) {
        self.smb.close(self.file)
    }
}

pub struct Ndr<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Ndr<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    pub fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(n).ok_or(Error::InvalidResponse)?;
        let b = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(b)
    }
    pub fn word(&mut self) -> Result<u32, Error> {
        Ok(u32::from_le_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    pub fn align(&mut self) -> Result<(), Error> {
        let n = (4 - self.at % 4) % 4;
        self.bytes(n)?;
        Ok(())
    }
    pub fn string(&mut self) -> Result<String, Error> {
        let maximum = self.word()?;
        let offset = self.word()?;
        let actual = self.word()?;
        if offset != 0 || actual == 0 || actual > 513 || actual > maximum || maximum > 65536 {
            return Err(Error::InvalidResponse);
        }
        let b = self.bytes(actual as usize * 2)?;
        if b[b.len() - 2..] != [0, 0] {
            return Err(Error::InvalidResponse);
        }
        let value = decode_utf16(&b[..b.len() - 2])?;
        self.align()?;
        Ok(value)
    }
    pub fn finish(&self) -> Result<(), Error> {
        if self.at != self.bytes.len() {
            Err(Error::InvalidResponse)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bind_requires_accepted_ndr32_and_complete_correlated_pdu() {
        // Independent bind_ack: 4-byte secondary address, alignment, one result.
        let mut body = vec![
            0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 4, 0, b'x', 0, 0, 0, 0, 0,
        ];
        body.extend([1, 0, 0, 0, 0, 0, 0, 0]);
        body.extend(NDR32);
        let mut p = packet(12, 1, &body);
        assert!(bind_ack(&p).is_ok());
        assert!(!complete(&p[..p.len() - 1], 12, 1).unwrap());
        assert!(complete(&p, 12, 2).is_err());
        let end = p.len();
        p[end - 4] = 3;
        assert!(bind_ack(&p).is_err());
    }
    #[test]
    fn fragments_require_correlation_and_termination() {
        let mut first = packet(2, 2, &[0; 12]);
        first[3] = 1;
        let mut last = packet(2, 2, &[0; 12]);
        last[3] = 2;
        let mut p = first.clone();
        p.extend(last);
        assert_eq!(response(&p, 2).unwrap(), [0; 8]);
        assert!(response(&p, 3).is_err());
        assert!(response(&first, 2).is_err());
        p[10] = 1;
        assert!(response(&p, 2).is_err());
    }
    #[test]
    fn ndr_rejects_truncation_offsets_and_missing_terminators() {
        let mut b = words(&[2, 0, 2]);
        b.extend([65, 0, 0, 0]);
        assert_eq!(Ndr::new(&b).string().unwrap(), "A");
        b[4] = 1;
        assert!(Ndr::new(&b).string().is_err());
        b[4] = 0;
        b[14] = 1;
        assert!(Ndr::new(&b).string().is_err());
        assert!(Ndr::new(&[0; 3]).word().is_err());
    }
}
