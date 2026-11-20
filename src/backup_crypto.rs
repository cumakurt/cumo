// SPDX-License-Identifier: AGPL-3.0-only
//! Versioned AES-256-GCM envelope using the system OpenSSL provider.
use std::ffi::{c_int, c_void};
const MAGIC: &[u8; 8] = b"CUMOBK01";
pub const MAX_BYTES: usize = 64 * 1024 * 1024;
unsafe extern "C" {
    fn EVP_CIPHER_CTX_new() -> *mut c_void;
    fn EVP_CIPHER_CTX_free(ctx: *mut c_void);
    fn EVP_aes_256_gcm() -> *const c_void;
    fn EVP_sha256() -> *const c_void;
    fn EVP_EncryptInit_ex(
        ctx: *mut c_void,
        cipher: *const c_void,
        engine: *mut c_void,
        key: *const u8,
        iv: *const u8,
    ) -> c_int;
    fn EVP_DecryptInit_ex(
        ctx: *mut c_void,
        cipher: *const c_void,
        engine: *mut c_void,
        key: *const u8,
        iv: *const u8,
    ) -> c_int;
    fn EVP_EncryptUpdate(
        ctx: *mut c_void,
        out: *mut u8,
        len: *mut c_int,
        input: *const u8,
        input_len: c_int,
    ) -> c_int;
    fn EVP_DecryptUpdate(
        ctx: *mut c_void,
        out: *mut u8,
        len: *mut c_int,
        input: *const u8,
        input_len: c_int,
    ) -> c_int;
    fn EVP_EncryptFinal_ex(ctx: *mut c_void, out: *mut u8, len: *mut c_int) -> c_int;
    fn EVP_DecryptFinal_ex(ctx: *mut c_void, out: *mut u8, len: *mut c_int) -> c_int;
    fn EVP_CIPHER_CTX_ctrl(ctx: *mut c_void, kind: c_int, arg: c_int, data: *mut c_void) -> c_int;
    fn PKCS5_PBKDF2_HMAC(
        pass: *const u8,
        pass_len: c_int,
        salt: *const u8,
        salt_len: c_int,
        iterations: c_int,
        md: *const c_void,
        key_len: c_int,
        out: *mut u8,
    ) -> c_int;
    fn RAND_bytes(output: *mut u8, len: c_int) -> c_int;
}
struct Context(*mut c_void);
impl Drop for Context {
    fn drop(&mut self) {
        unsafe { EVP_CIPHER_CTX_free(self.0) }
    }
}
struct Key([u8; 32]);
impl Drop for Key {
    fn drop(&mut self) {
        for b in &mut self.0 {
            unsafe { std::ptr::write_volatile(b, 0) }
        }
    }
}
fn key(pass: &str, salt: &[u8]) -> Result<Key, String> {
    if !(12..=1024).contains(&pass.len()) {
        return Err("Backup passphrase must contain 12–1024 bytes".into());
    }
    let mut key = Key([0; 32]);
    let ok = unsafe {
        PKCS5_PBKDF2_HMAC(
            pass.as_ptr(),
            pass.len() as i32,
            salt.as_ptr(),
            salt.len() as i32,
            600_000,
            EVP_sha256(),
            32,
            key.0.as_mut_ptr(),
        )
    };
    if ok != 1 {
        return Err("Backup key derivation failed".into());
    }
    Ok(key)
}
fn context() -> Result<Context, String> {
    let ptr = unsafe { EVP_CIPHER_CTX_new() };
    if ptr.is_null() {
        Err("Backup cipher allocation failed".into())
    } else {
        Ok(Context(ptr))
    }
}
pub fn encrypt(plain: &[u8], pass: &str) -> Result<Vec<u8>, String> {
    if plain.len() > MAX_BYTES {
        return Err("Backup snapshot exceeds 64 MiB".into());
    }
    let mut header = vec![0u8; 36];
    header[..8].copy_from_slice(MAGIC);
    if unsafe { RAND_bytes(header[8..].as_mut_ptr(), 28) } != 1 {
        return Err("Backup randomness unavailable".into());
    }
    let key = key(pass, &header[8..24])?;
    let ctx = context()?;
    let mut out = vec![0u8; plain.len() + 16];
    let (mut aad, mut written, mut tail) = (0, 0, 0);
    let mut tag = [0u8; 16];
    let ok = unsafe {
        EVP_EncryptInit_ex(
            ctx.0,
            EVP_aes_256_gcm(),
            std::ptr::null_mut(),
            key.0.as_ptr(),
            header[24..].as_ptr(),
        ) == 1
            && EVP_EncryptUpdate(ctx.0, std::ptr::null_mut(), &mut aad, header.as_ptr(), 36) == 1
            && EVP_EncryptUpdate(
                ctx.0,
                out.as_mut_ptr(),
                &mut written,
                plain.as_ptr(),
                plain.len() as i32,
            ) == 1
            && EVP_EncryptFinal_ex(ctx.0, out.as_mut_ptr().add(written as usize), &mut tail) == 1
            && EVP_CIPHER_CTX_ctrl(ctx.0, 0x10, 16, tag.as_mut_ptr().cast()) == 1
    };
    if !ok {
        return Err("Backup encryption failed".into());
    }
    out.truncate((written + tail) as usize);
    header.extend_from_slice(&tag);
    header.extend_from_slice(&out);
    Ok(header)
}
pub fn decrypt(envelope: &[u8], pass: &str) -> Result<Vec<u8>, String> {
    if envelope.len() < 52 || envelope.len() > MAX_BYTES + 52 || &envelope[..8] != MAGIC {
        return Err("Invalid or unsupported encrypted backup".into());
    }
    let key = key(pass, &envelope[8..24])?;
    let ctx = context()?;
    let encrypted = &envelope[52..];
    let mut out = vec![0u8; encrypted.len() + 16];
    let mut tag = envelope[36..52].to_vec();
    let (mut aad, mut written, mut tail) = (0, 0, 0);
    let ok = unsafe {
        EVP_DecryptInit_ex(
            ctx.0,
            EVP_aes_256_gcm(),
            std::ptr::null_mut(),
            key.0.as_ptr(),
            envelope[24..36].as_ptr(),
        ) == 1
            && EVP_DecryptUpdate(ctx.0, std::ptr::null_mut(), &mut aad, envelope.as_ptr(), 36) == 1
            && EVP_DecryptUpdate(
                ctx.0,
                out.as_mut_ptr(),
                &mut written,
                encrypted.as_ptr(),
                encrypted.len() as i32,
            ) == 1
            && EVP_CIPHER_CTX_ctrl(ctx.0, 0x11, 16, tag.as_mut_ptr().cast()) == 1
            && EVP_DecryptFinal_ex(ctx.0, out.as_mut_ptr().add(written as usize), &mut tail) == 1
    };
    if !ok {
        out.fill(0);
        return Err("Wrong passphrase or backup integrity check failed".into());
    }
    out.truncate((written + tail) as usize);
    Ok(out)
}

const EVIDENCE_MAGIC: &[u8; 8] = b"CUMOEV01";
const EVIDENCE_MAX_BYTES: usize = 64 * 1024 * 1024;

/// Seal one evidence blob with a raw 256-bit installation key.
///
/// Backup envelopes derive their key with PBKDF2, which is deliberately slow;
/// evidence files are numerous and small, so they use a random per-installation
/// key with a fresh nonce and the same AES-256-GCM integrity guarantee.
pub fn seal(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>, String> {
    if plain.len() > EVIDENCE_MAX_BYTES {
        return Err("Evidence blob exceeds 64 MiB".into());
    }
    let mut header = vec![0u8; 8 + 12];
    header[..8].copy_from_slice(EVIDENCE_MAGIC);
    if unsafe { RAND_bytes(header[8..].as_mut_ptr(), 12) } != 1 {
        return Err("Evidence randomness unavailable".into());
    }
    let ctx = context()?;
    let mut out = vec![0u8; plain.len() + 16];
    let (mut aad, mut written, mut tail) = (0, 0, 0);
    let mut tag = [0u8; 16];
    let ok = unsafe {
        EVP_EncryptInit_ex(
            ctx.0,
            EVP_aes_256_gcm(),
            std::ptr::null_mut(),
            key.as_ptr(),
            header[8..].as_ptr(),
        ) == 1
            && EVP_EncryptUpdate(ctx.0, std::ptr::null_mut(), &mut aad, header.as_ptr(), 20) == 1
            && EVP_EncryptUpdate(
                ctx.0,
                out.as_mut_ptr(),
                &mut written,
                plain.as_ptr(),
                plain.len() as i32,
            ) == 1
            && EVP_EncryptFinal_ex(ctx.0, out.as_mut_ptr().add(written as usize), &mut tail) == 1
            && EVP_CIPHER_CTX_ctrl(ctx.0, 0x10, 16, tag.as_mut_ptr().cast()) == 1
    };
    if !ok {
        return Err("Evidence encryption failed".into());
    }
    out.truncate((written + tail) as usize);
    header.extend_from_slice(&tag);
    header.extend_from_slice(&out);
    Ok(header)
}

pub fn open(key: &[u8; 32], envelope: &[u8]) -> Result<Vec<u8>, String> {
    if envelope.len() < 36
        || envelope.len() > EVIDENCE_MAX_BYTES + 36
        || &envelope[..8] != EVIDENCE_MAGIC
    {
        return Err("Unreadable evidence envelope".into());
    }
    let body = envelope.len() - 36;
    let mut out = vec![0u8; body + 16];
    let (mut aad, mut written, mut tail) = (0, 0, 0);
    let ctx = context()?;
    let ok = unsafe {
        EVP_DecryptInit_ex(
            ctx.0,
            EVP_aes_256_gcm(),
            std::ptr::null_mut(),
            key.as_ptr(),
            envelope[8..20].as_ptr(),
        ) == 1
            && EVP_DecryptUpdate(ctx.0, std::ptr::null_mut(), &mut aad, envelope.as_ptr(), 20) == 1
            && EVP_CIPHER_CTX_ctrl(ctx.0, 0x11, 16, envelope[20..36].as_ptr() as *mut c_void) == 1
            && EVP_DecryptUpdate(
                ctx.0,
                out.as_mut_ptr(),
                &mut written,
                envelope[36..].as_ptr(),
                body as i32,
            ) == 1
            && EVP_DecryptFinal_ex(ctx.0, out.as_mut_ptr().add(written as usize), &mut tail) == 1
    };
    if !ok {
        out.fill(0);
        return Err("Evidence integrity check failed".into());
    }
    out.truncate((written + tail) as usize);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn authenticated_roundtrip_and_tampering() {
        let p = "fixture-passphrase-only";
        let encrypted = encrypt(b"workspace fixture", p).unwrap();
        assert_eq!(decrypt(&encrypted, p).unwrap(), b"workspace fixture");
        assert_ne!(encrypted, encrypt(b"workspace fixture", p).unwrap());
        assert!(decrypt(&encrypted, "wrong-fixture-passphrase").is_err());
        for index in [8, 24, 36, 52] {
            let mut changed = encrypted.clone();
            changed[index] ^= 1;
            assert!(decrypt(&changed, p).is_err());
        }
        assert!(decrypt(b"invalid", p).is_err());
    }

    #[test]
    fn evidence_key_roundtrip_detects_tampering() {
        let key = [7u8; 32];
        let sealed = seal(&key, b"evidence fixture").unwrap();
        assert_eq!(open(&key, &sealed).unwrap(), b"evidence fixture");
        assert_ne!(sealed, seal(&key, b"evidence fixture").unwrap());
        assert!(open(&[8u8; 32], &sealed).is_err());
        for index in [8, 20, 36] {
            let mut changed = sealed.clone();
            changed[index] ^= 1;
            assert!(open(&key, &changed).is_err());
        }
        assert!(open(&key, b"invalid").is_err());
    }
}
