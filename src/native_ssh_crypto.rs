// SPDX-License-Identifier: AGPL-3.0-only
//! Narrow OpenSSL X25519/Ed25519 helpers; no custom cryptographic primitives or persistent keys.
use crate::native_wire::Error;
use std::{
    ffi::{c_char, c_int, c_void},
    io::Read,
    ptr,
};
#[link(name = "crypto")]
unsafe extern "C" {
    fn OBJ_sn2nid(name: *const c_char) -> c_int;
    fn EVP_PKEY_new_raw_private_key(
        kind: c_int,
        engine: *mut c_void,
        bytes: *const u8,
        length: usize,
    ) -> *mut c_void;
    fn EVP_PKEY_new_raw_public_key(
        kind: c_int,
        engine: *mut c_void,
        bytes: *const u8,
        length: usize,
    ) -> *mut c_void;
    fn EVP_PKEY_get_raw_public_key(key: *const c_void, bytes: *mut u8, length: *mut usize)
    -> c_int;
    fn EVP_PKEY_free(key: *mut c_void);
    fn EVP_PKEY_CTX_new(key: *mut c_void, engine: *mut c_void) -> *mut c_void;
    fn EVP_PKEY_CTX_free(context: *mut c_void);
    fn EVP_PKEY_derive_init(context: *mut c_void) -> c_int;
    fn EVP_PKEY_derive_set_peer(context: *mut c_void, peer: *mut c_void) -> c_int;
    fn EVP_PKEY_derive(context: *mut c_void, bytes: *mut u8, length: *mut usize) -> c_int;
    fn EVP_MD_CTX_new() -> *mut c_void;
    fn EVP_MD_CTX_free(context: *mut c_void);
    fn EVP_DigestVerifyInit(
        context: *mut c_void,
        key_context: *mut *mut c_void,
        digest: *const c_void,
        engine: *mut c_void,
        key: *mut c_void,
    ) -> c_int;
    fn EVP_DigestVerify(
        context: *mut c_void,
        signature: *const u8,
        signature_length: usize,
        message: *const u8,
        message_length: usize,
    ) -> c_int;
    fn OPENSSL_cleanse(bytes: *mut c_void, length: usize);
}
struct Key(*mut c_void);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe {
            EVP_PKEY_free(self.0);
        }
    }
}
struct Derivation(*mut c_void);
impl Drop for Derivation {
    fn drop(&mut self) {
        unsafe {
            EVP_PKEY_CTX_free(self.0);
        }
    }
}
struct Verification(*mut c_void);
impl Drop for Verification {
    fn drop(&mut self) {
        unsafe {
            EVP_MD_CTX_free(self.0);
        }
    }
}
pub struct Secret([u8; 32]);
impl Secret {
    pub(crate) fn bytes(&self) -> &[u8; 32] {
        &self.0
    }
    #[cfg(test)]
    pub(crate) fn fixture(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}
impl Drop for Secret {
    fn drop(&mut self) {
        unsafe {
            OPENSSL_cleanse(self.0.as_mut_ptr().cast(), self.0.len());
        }
    }
}
struct SecretTranscript(Vec<u8>);
impl Drop for SecretTranscript {
    fn drop(&mut self) {
        unsafe {
            OPENSSL_cleanse(self.0.as_mut_ptr().cast(), self.0.len());
        }
    }
}
pub struct Ephemeral {
    key: Key,
    public: [u8; 32],
}
fn key_kind(name: &std::ffi::CStr) -> Result<c_int, Error> {
    let kind = unsafe { OBJ_sn2nid(name.as_ptr()) };
    if kind == 0 {
        Err(Error::Crypto)
    } else {
        Ok(kind)
    }
}
impl Ephemeral {
    fn from_seed(seed: &Secret) -> Result<Self, Error> {
        let key = Key(unsafe {
            EVP_PKEY_new_raw_private_key(key_kind(c"X25519")?, ptr::null_mut(), seed.0.as_ptr(), 32)
        });
        if key.0.is_null() {
            return Err(Error::Crypto);
        }
        let mut public = [0; 32];
        let mut length = public.len();
        if unsafe { EVP_PKEY_get_raw_public_key(key.0, public.as_mut_ptr(), &mut length) } != 1
            || length != 32
        {
            return Err(Error::Crypto);
        }
        Ok(Self { key, public })
    }
    pub fn generate() -> Result<Self, Error> {
        let mut seed = Secret([0; 32]);
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut seed.0))
            .map_err(|_| Error::Crypto)?;
        Self::from_seed(&seed)
    }
    pub fn public(&self) -> &[u8; 32] {
        &self.public
    }
    pub fn derive(&self, peer: &[u8; 32]) -> Result<Secret, Error> {
        let peer = Key(unsafe {
            EVP_PKEY_new_raw_public_key(key_kind(c"X25519")?, ptr::null_mut(), peer.as_ptr(), 32)
        });
        if peer.0.is_null() {
            return Err(Error::Crypto);
        }
        let context = Derivation(unsafe { EVP_PKEY_CTX_new(self.key.0, ptr::null_mut()) });
        if context.0.is_null() {
            return Err(Error::Crypto);
        }
        if unsafe { EVP_PKEY_derive_init(context.0) } != 1 {
            return Err(Error::Crypto);
        }
        if unsafe { EVP_PKEY_derive_set_peer(context.0, peer.0) } != 1 {
            return Err(Error::InvalidResponse);
        }
        let mut secret = Secret([0; 32]);
        let mut length = secret.0.len();
        if unsafe { EVP_PKEY_derive(context.0, secret.0.as_mut_ptr(), &mut length) } != 1
            || length != 32
            || secret.0.iter().all(|byte| *byte == 0)
        {
            return Err(Error::InvalidResponse);
        }
        Ok(secret)
    }
}
pub fn transcript_hash(parts: &[&[u8]], secret: &Secret) -> Result<[u8; 32], Error> {
    if parts.len() != 7 || parts.iter().map(|part| part.len()).sum::<usize>() > 65536 {
        return Err(Error::ByteLimit);
    }
    let capacity = parts.iter().map(|part| part.len() + 4).sum::<usize>() + 37;
    let mut transcript = SecretTranscript(Vec::with_capacity(capacity));
    for part in parts {
        transcript.0.extend((part.len() as u32).to_be_bytes());
        transcript.0.extend_from_slice(part);
    }
    append_shared(secret, &mut transcript.0)?;
    Ok(crate::digest::sha256(&transcript.0))
}
fn append_shared(secret: &Secret, output: &mut Vec<u8>) -> Result<(), Error> {
    // RFC 8731 reinterprets the X25519 octet string as network-byte-order before mpint encoding.
    let first = secret
        .0
        .iter()
        .position(|byte| *byte != 0)
        .ok_or(Error::InvalidResponse)?;
    let magnitude = &secret.0[first..];
    let prefix = magnitude[0] & 0x80 != 0;
    output.extend(((magnitude.len() + usize::from(prefix)) as u32).to_be_bytes());
    if prefix {
        output.push(0);
    }
    output.extend_from_slice(magnitude);
    Ok(())
}
/// RFC 4253 first-exchange SHA-256 material. This profile needs at most 32 bytes
/// for each IV/cipher/MAC key, so no key-expansion loop is necessary.
pub(crate) fn transport_key(secret: &Secret, hash: &[u8; 32], label: u8) -> Result<Secret, Error> {
    if !(b'A'..=b'F').contains(&label) {
        return Err(Error::InvalidResponse);
    }
    let mut input = SecretTranscript(Vec::with_capacity(102));
    append_shared(secret, &mut input.0)?;
    input.0.extend(hash);
    input.0.push(label);
    input.0.extend(hash);
    Ok(Secret(crate::digest::sha256(&input.0)))
}
pub fn verify(public: &[u8; 32], signature: &[u8; 64], message: &[u8]) -> Result<(), Error> {
    if message.len() > 65536 {
        return Err(Error::ByteLimit);
    }
    let key = Key(unsafe {
        EVP_PKEY_new_raw_public_key(key_kind(c"ED25519")?, ptr::null_mut(), public.as_ptr(), 32)
    });
    if key.0.is_null() {
        return Err(Error::Crypto);
    }
    let context = Verification(unsafe { EVP_MD_CTX_new() });
    if context.0.is_null() {
        return Err(Error::Crypto);
    }
    if unsafe {
        EVP_DigestVerifyInit(
            context.0,
            ptr::null_mut(),
            ptr::null(),
            ptr::null_mut(),
            key.0,
        )
    } != 1
    {
        return Err(Error::Crypto);
    }
    let verified = unsafe {
        EVP_DigestVerify(
            context.0,
            signature.as_ptr(),
            64,
            message.as_ptr(),
            message.len(),
        )
    };
    match verified {
        1 => Ok(()),
        0 => Err(Error::InvalidResponse),
        _ => Err(Error::Crypto),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn hex<const N: usize>(value: &str) -> [u8; N] {
        assert_eq!(value.len(), N * 2);
        std::array::from_fn(|index| {
            u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).unwrap()
        })
    }
    #[test]
    fn x25519_matches_rfc7748_and_rejects_zero_shared_secrets() {
        let seed = Secret(hex(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
        ));
        let alice = Ephemeral::from_seed(&seed).unwrap();
        assert_eq!(
            alice.public,
            hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
        );
        let shared = alice
            .derive(&hex(
                "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
            ))
            .unwrap();
        assert_eq!(
            shared.0,
            hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742")
        );
        assert!(alice.derive(&[0; 32]).is_err());
    }
    #[test]
    fn ed25519_matches_rfc8032_and_rejects_tampering() {
        let public = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        let mut signature = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        );
        verify(&public, &signature, b"").unwrap();
        assert!(verify(&public, &signature, b"tampered").is_err());
        signature[0] ^= 1;
        assert!(verify(&public, &signature, b"").is_err());
    }
    #[test]
    fn ssh_transcript_mpint_adds_a_sign_byte_without_reversing_x25519_octets() {
        let secret = Secret([0x80; 32]);
        let parts: [&[u8]; 7] = [b"a", b"b", b"c", b"d", b"e", b"f", b"g"];
        let mut expected = Vec::new();
        for part in parts {
            expected.extend([0, 0, 0, 1]);
            expected.extend_from_slice(part);
        }
        expected.extend([0, 0, 0, 33, 0]);
        expected.extend([0x80; 32]);
        assert_eq!(
            transcript_hash(&parts, &secret).unwrap(),
            crate::digest::sha256(&expected)
        );
    }
}
