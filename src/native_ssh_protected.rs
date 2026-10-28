// SPDX-License-Identifier: AGPL-3.0-only
//! Narrow RFC 4253 AES-CTR/HMAC transport after verified X25519/Ed25519 exchange.
use crate::{
    native_ssh_crypto::{self, Secret},
    native_ssh_hostkey::{self, Exchange},
    native_wire::{Error, Session},
};
use std::{
    ffi::{c_int, c_uint, c_void},
    io::Read,
    ptr,
};
#[link(name = "crypto")]
unsafe extern "C" {
    fn EVP_CIPHER_CTX_new() -> *mut c_void;
    fn EVP_CIPHER_CTX_free(context: *mut c_void);
    fn EVP_aes_128_ctr() -> *const c_void;
    fn EVP_EncryptInit_ex(
        context: *mut c_void,
        cipher: *const c_void,
        engine: *mut c_void,
        key: *const u8,
        iv: *const u8,
    ) -> c_int;
    fn EVP_EncryptUpdate(
        context: *mut c_void,
        output: *mut u8,
        length: *mut c_int,
        input: *const u8,
        input_length: c_int,
    ) -> c_int;
    fn EVP_sha256() -> *const c_void;
    fn HMAC(
        digest: *const c_void,
        key: *const c_void,
        key_length: c_int,
        input: *const u8,
        input_length: usize,
        output: *mut u8,
        output_length: *mut c_uint,
    ) -> *mut u8;
    fn CRYPTO_memcmp(first: *const c_void, second: *const c_void, length: usize) -> c_int;
}
struct Cipher(*mut c_void);
impl Drop for Cipher {
    fn drop(&mut self) {
        unsafe {
            EVP_CIPHER_CTX_free(self.0);
        }
    }
}
impl Cipher {
    fn new(key: &Secret, iv: &Secret) -> Result<Self, Error> {
        let context = Self(unsafe { EVP_CIPHER_CTX_new() });
        if context.0.is_null()
            || unsafe {
                EVP_EncryptInit_ex(
                    context.0,
                    EVP_aes_128_ctr(),
                    ptr::null_mut(),
                    key.bytes().as_ptr(),
                    iv.bytes().as_ptr(),
                )
            } != 1
        {
            return Err(Error::Crypto);
        }
        Ok(context)
    }
    fn apply(&mut self, input: &[u8]) -> Result<Vec<u8>, Error> {
        if input.len() > 16384 {
            return Err(Error::ByteLimit);
        }
        let mut output = vec![0; input.len() + 16];
        let mut length = 0;
        if unsafe {
            EVP_EncryptUpdate(
                self.0,
                output.as_mut_ptr(),
                &mut length,
                input.as_ptr(),
                input.len() as c_int,
            )
        } != 1
            || usize::try_from(length).ok() != Some(input.len())
        {
            return Err(Error::Crypto);
        }
        output.truncate(input.len());
        Ok(output)
    }
}
fn mac(key: &Secret, sequence: u32, packet: &[u8]) -> Result<[u8; 32], Error> {
    let mut input = sequence.to_be_bytes().to_vec();
    input.extend(packet);
    let mut output = [0; 32];
    let mut length = 0;
    if unsafe {
        HMAC(
            EVP_sha256(),
            key.bytes().as_ptr().cast(),
            32,
            input.as_ptr(),
            input.len(),
            output.as_mut_ptr(),
            &mut length,
        )
    }
    .is_null()
        || length != 32
    {
        return Err(Error::Crypto);
    }
    Ok(output)
}
fn packet(payload: &[u8]) -> Result<Vec<u8>, Error> {
    if payload.is_empty() || payload.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    let mut padding = 16 - (payload.len() + 5) % 16;
    if padding < 4 {
        padding += 16;
    }
    let mut bytes = ((payload.len() + padding + 1) as u32)
        .to_be_bytes()
        .to_vec();
    bytes.push(padding as u8);
    bytes.extend(payload);
    let mut random = vec![0; padding];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| Error::Crypto)?;
    bytes.extend(random);
    Ok(bytes)
}
fn payload(packet: &[u8]) -> Result<Vec<u8>, Error> {
    if packet.len() < 16 || !packet.len().is_multiple_of(16) || packet.len() > 16384 {
        return Err(Error::InvalidResponse);
    }
    let size =
        u32::from_be_bytes(packet[..4].try_into().map_err(|_| Error::InvalidResponse)?) as usize;
    let padding = usize::from(packet[4]);
    if size + 4 != packet.len() || padding < 4 || padding + 1 >= size {
        return Err(Error::InvalidResponse);
    }
    let end = packet.len() - padding;
    if end - 5 > 8192 {
        return Err(Error::ByteLimit);
    }
    Ok(packet[5..end].to_vec())
}
pub(crate) struct Protected<'a> {
    session: Session<'a>,
    send_cipher: Cipher,
    receive_cipher: Cipher,
    send_mac: Secret,
    receive_mac: Secret,
    outgoing: u32,
    incoming: u32,
    received: usize,
    sent: usize,
}
impl<'a> Protected<'a> {
    pub(crate) fn activate(mut exchange: Exchange<'a>) -> Result<Self, Error> {
        let key = |label| native_ssh_crypto::transport_key(&exchange.shared, &exchange.hash, label);
        let send_cipher = Cipher::new(&key(b'C')?, &key(b'A')?)?;
        let receive_cipher = Cipher::new(&key(b'D')?, &key(b'B')?)?;
        let send_mac = key(b'E')?;
        let receive_mac = key(b'F')?;
        native_ssh_hostkey::send(&mut exchange.session, &[21])?;
        if native_ssh_hostkey::receive(&mut exchange.session, 21, &mut exchange.incoming_sequence)?
            != [21]
        {
            return Err(Error::InvalidResponse);
        }
        Ok(Self {
            session: exchange.session,
            send_cipher,
            receive_cipher,
            send_mac,
            receive_mac,
            outgoing: 3,
            incoming: exchange.incoming_sequence,
            received: 0,
            sent: 0,
        })
    }
    pub(crate) fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        // Raised from 8 to support password userauth + session EXEC framing.
        if self.sent == 16 {
            return Err(Error::ByteLimit);
        }
        let plain = packet(payload)?;
        let tag = mac(&self.send_mac, self.outgoing, &plain)?;
        let mut wire = self.send_cipher.apply(&plain)?;
        wire.extend(tag);
        self.session.send(&wire)?;
        self.outgoing = self.outgoing.checked_add(1).ok_or(Error::ByteLimit)?;
        self.sent += 1;
        Ok(())
    }
    pub(crate) fn receive(&mut self) -> Result<Vec<u8>, Error> {
        // Raised from 24 to support CHANNEL_DATA capture during EXEC.
        if self.received == 48 {
            return Err(Error::ByteLimit);
        }
        let mut plain = self.receive_cipher.apply(&self.session.exact(16)?)?;
        let size =
            u32::from_be_bytes(plain[..4].try_into().map_err(|_| Error::InvalidResponse)?) as usize;
        if !(12..=16380).contains(&size) || !(size + 4).is_multiple_of(16) {
            return Err(Error::InvalidResponse);
        }
        plain.extend(
            self.receive_cipher
                .apply(&self.session.exact(size + 4 - 16)?)?,
        );
        let expected = mac(&self.receive_mac, self.incoming, &plain)?;
        let received = self.session.exact(32)?;
        if unsafe { CRYPTO_memcmp(expected.as_ptr().cast(), received.as_ptr().cast(), 32) } != 0 {
            return Err(Error::InvalidResponse);
        }
        self.incoming = self.incoming.checked_add(1).ok_or(Error::ByteLimit)?;
        self.received += 1;
        payload(&plain)
    }
}
#[cfg(test)]
#[path = "native_ssh_protected_tests.rs"]
mod tests;
