// SPDX-License-Identifier: AGPL-3.0-only
//! Enumerate the diagnostic cipher universe available in the installed provider.
use super::{Ssl, SslCipher, TlsError};
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct CipherProfile {
    pub version: u16,
    pub name: String,
}
unsafe extern "C" {
    fn SSL_get_ciphers(ssl: *const Ssl) -> *const ();
    fn OPENSSL_sk_num(stack: *const ()) -> i32;
    fn OPENSSL_sk_value(stack: *const (), index: i32) -> *const SslCipher;
    fn SSL_CIPHER_get_version(cipher: *const SslCipher) -> *const i8;
}
pub fn cipher_profiles() -> Result<Vec<CipherProfile>, TlsError> {
    unsafe {
        let ctx = super::SSL_CTX_new(super::TLS_client_method());
        if ctx.is_null() {
            return Err(TlsError::Handshake);
        }
        super::SSL_CTX_set_security_level(ctx, 0);
        if super::SSL_CTX_set_cipher_list(ctx, c"ALL:eNULL:@SECLEVEL=0".as_ptr()) != 1 {
            super::SSL_CTX_free(ctx);
            return Err(TlsError::Handshake);
        }
        let ssl = super::SSL_new(ctx);
        if ssl.is_null() {
            super::SSL_CTX_free(ctx);
            return Err(TlsError::Handshake);
        }
        let stack = SSL_get_ciphers(ssl);
        let result = (|| {
            if stack.is_null() {
                return Err(TlsError::Handshake);
            }
            let count = OPENSSL_sk_num(stack);
            if !(1..=512).contains(&count) {
                return Err(TlsError::Handshake);
            }
            let mut profiles = std::collections::BTreeSet::new();
            for index in 0..count {
                let cipher = OPENSSL_sk_value(stack, index);
                if cipher.is_null() {
                    return Err(TlsError::Handshake);
                }
                let name = super::c_string(super::SSL_CIPHER_get_name(cipher));
                if name.is_empty()
                    || name.len() > 100
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
                {
                    return Err(TlsError::Handshake);
                }
                let minimum = super::c_string(SSL_CIPHER_get_version(cipher));
                let versions: &[u16] = match minimum.as_str() {
                    "TLSv1.3" => &[0x0304],
                    "TLSv1.2" => &[0x0303],
                    "SSLv3" | "TLSv1.0" | "TLSv1" => &[0x0301, 0x0302, 0x0303],
                    _ => continue,
                };
                for version in versions {
                    profiles.insert(CipherProfile {
                        version: *version,
                        name: name.clone(),
                    });
                }
            }
            if profiles.is_empty() || profiles.len() > 1024 {
                return Err(TlsError::Handshake);
            }
            Ok(profiles.into_iter().collect())
        })();
        super::SSL_free(ssl);
        super::SSL_CTX_free(ctx);
        result
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn provider_cipher_catalog_is_unique_bounded_and_covers_both_cipher_apis() {
        let profiles = cipher_profiles().unwrap();
        assert!(profiles.len() <= 1024);
        assert!(profiles.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(profiles.iter().any(|profile| profile.version == 0x0303));
        assert!(
            profiles
                .iter()
                .any(|profile| profile.version == 0x0304 && profile.name.starts_with("TLS_"))
        );
    }
}
