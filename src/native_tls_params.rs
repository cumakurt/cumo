// SPDX-License-Identifier: AGPL-3.0-only
//! Offline ephemeral peer-key metadata from an already completed TLS connection.
use crate::protocol_checks::ResultRow;
use std::ffi::{c_char, c_int, c_void};
unsafe extern "C" {
    fn EVP_PKEY_free(key: *mut c_void);
    fn EVP_PKEY_is_a(key: *const c_void, name: *const c_char) -> c_int;
    fn EVP_PKEY_get_bits(key: *const c_void) -> c_int;
    fn EVP_PKEY_get_group_name(
        key: *const c_void,
        name: *mut c_char,
        size: usize,
        length: *mut usize,
    ) -> c_int;
    fn EVP_PKEY_get_bn_param(
        key: *const c_void,
        name: *const c_char,
        value: *mut *mut c_void,
    ) -> c_int;
    fn BN_num_bits(value: *const c_void) -> c_int;
    fn BN_bn2bin(value: *const c_void, bytes: *mut u8) -> c_int;
    fn BN_free(value: *mut c_void);
    fn ERR_set_mark() -> c_int;
    fn ERR_pop_to_mark() -> c_int;
    fn ERR_clear_error();
}
struct Key(*mut c_void);
impl Drop for Key {
    fn drop(&mut self) {
        unsafe { EVP_PKEY_free(self.0) };
    }
}
struct Number(*mut c_void);
impl Drop for Number {
    fn drop(&mut self) {
        unsafe { BN_free(self.0) };
    }
}
struct ErrorQueue(bool);
impl Drop for ErrorQueue {
    fn drop(&mut self) {
        unsafe {
            if self.0 {
                ERR_pop_to_mark();
            } else {
                ERR_clear_error();
            }
        }
    }
}
#[derive(Debug)]
struct Snapshot {
    kind: &'static str,
    bits: u32,
    group: Option<String>,
    modulus_hash: Option<String>,
    generator_bits: Option<u32>,
    small_generator: Option<u64>,
}
fn number(key: &Key, name: &std::ffi::CStr) -> Option<Vec<u8>> {
    let mut pointer = std::ptr::null_mut();
    let result = unsafe { EVP_PKEY_get_bn_param(key.0, name.as_ptr(), &mut pointer) };
    let number = Number(pointer);
    if result != 1 || number.0.is_null() {
        return None;
    }
    let bits = unsafe { BN_num_bits(number.0) };
    if !(1..=8192).contains(&bits) {
        return None;
    }
    let mut bytes = vec![0; (bits as usize).div_ceil(8)];
    if unsafe { BN_bn2bin(number.0, bytes.as_mut_ptr()) } != bytes.len() as c_int {
        return None;
    }
    Some(bytes)
}
unsafe fn capture(acquire: impl FnOnce() -> (bool, *mut c_void)) -> Option<Snapshot> {
    let _errors = ErrorQueue(unsafe { ERR_set_mark() } == 1);
    let (success, pointer) = acquire();
    let key = Key(pointer);
    if !success || key.0.is_null() {
        return None;
    }
    let kind = [
        (c"DH", "DH"),
        (c"DHX", "DHX"),
        (c"EC", "EC"),
        (c"X25519", "X25519"),
        (c"X448", "X448"),
    ]
    .into_iter()
    .find_map(|(name, label)| {
        (unsafe { EVP_PKEY_is_a(key.0, name.as_ptr()) } == 1).then_some(label)
    })?;
    let bits = unsafe { EVP_PKEY_get_bits(key.0) };
    if !(1..=8192).contains(&bits) {
        return None;
    }
    let group = if matches!(kind, "DH" | "DHX" | "EC") {
        let mut text = [0u8; 128];
        let mut length = 0;
        if unsafe {
            EVP_PKEY_get_group_name(key.0, text.as_mut_ptr().cast(), text.len(), &mut length)
        } == 1
            && length > 0
            && length < text.len()
            && text[length] == 0
            && text[..length]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
        {
            String::from_utf8(text[..length].to_vec()).ok()
        } else {
            None
        }
    } else {
        None
    };
    let mut snapshot = Snapshot {
        kind,
        bits: bits as u32,
        group,
        modulus_hash: None,
        generator_bits: None,
        small_generator: None,
    };
    if matches!(kind, "DH" | "DHX") {
        let modulus = number(&key, c"p")?;
        let generator = number(&key, c"g")?;
        let actual_bits = (modulus.len() - 1) * 8 + (8 - modulus[0].leading_zeros()) as usize;
        if actual_bits != bits as usize {
            return None;
        }
        snapshot.modulus_hash = Some(
            crate::digest::sha256(&modulus)
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        );
        snapshot.generator_bits =
            Some(((generator.len() - 1) * 8 + (8 - generator[0].leading_zeros()) as usize) as u32);
        if generator.len() <= 8 {
            snapshot.small_generator = Some(
                generator
                    .iter()
                    .fold(0u64, |value, byte| (value << 8) | u64::from(*byte)),
            );
        }
    }
    Some(snapshot)
}
fn assess(snapshot: Option<Snapshot>, protocol: &str) -> ResultRow {
    let mut row = crate::native_wire::failed(
        "native-tls-dh-params",
        "Selected TLS key exchange parameters",
        crate::native_wire::Error::InvalidResponse,
    );
    row.evidence = "Offline inspection of the peer temporary key from the already completed selected TLS connection. No additional handshake, offered cipher/group downgrade or application request occurs. Only bounded public algorithm/group metadata is retained; finite-field DH adds modulus bit length, SHA-256 of canonical unsigned big-endian modulus and generator metadata. No ephemeral public/private key or shared secret is retained. Primality, subgroup/public-key validation, generator order, export-grade negotiation, prime-reuse databases, exhaustive server groups/ciphers, effective forward secrecy, certificate trust and CVE applicability remain unassessed. Resumption, static exchanges, unavailable/unsupported keys and non-finite-field algorithms do not prove finite-field DH absence or secure configuration".into();
    row.recommendation = "Review negotiated parameters with current cryptographic policy and independently assess other offered profiles; a single selected handshake is not exhaustive".into();
    if matches!(protocol, "TLSv1" | "TLSv1.1" | "TLSv1.2" | "TLSv1.3") {
        row.details
            .insert("Observed TLS protocol".into(), vec![protocol.into()]);
    }
    let Some(snapshot) = snapshot else {
        return row;
    };
    row.details.insert(
        "Peer temporary key algorithm".into(),
        vec![snapshot.kind.into()],
    );
    row.details.insert(
        "Provider key bit length".into(),
        vec![snapshot.bits.to_string()],
    );
    if let Some(group) = snapshot.group {
        row.details
            .insert("Provider group name".into(), vec![group]);
    }
    if matches!(snapshot.kind, "DH" | "DHX") {
        let Some(hash) = snapshot.modulus_hash else {
            return row;
        };
        row.evidence = format!(
            "Selected {}-bit finite-field {} modulus. {}{}",
            snapshot.bits,
            snapshot.kind,
            if snapshot.bits < 2048 {
                "Below the 2048-bit size review threshold. "
            } else {
                ""
            },
            row.evidence
        );
        row.status = if snapshot.bits < 2048 {
            "risk_indicator"
        } else {
            "observed"
        }
        .into();
        row.severity = if snapshot.bits < 2048 {
            "medium"
        } else {
            "info"
        }
        .into();
        row.details.insert("Modulus SHA-256".into(), vec![hash]);
        if let Some(bits) = snapshot.generator_bits {
            row.details
                .insert("Generator bit length".into(), vec![bits.to_string()]);
        }
        if let Some(generator) = snapshot.small_generator {
            row.details
                .insert("Small generator value".into(), vec![generator.to_string()]);
        }
        row.details.insert("Parameter assessment".into(),vec![if snapshot.bits < 2048 {"Risk indicator: selected finite-field modulus is below the 2048-bit review threshold; no discrete-log attack or CVE proof"} else {"Selected modulus meets the 2048-bit size review threshold only; parameter safety and other offered profiles remain unassessed"}.into()]);
    } else {
        row.details.insert("Finite-field DH assessment".into(),vec!["Not assessed: this connection selected a different temporary key algorithm; provider bit length is not security strength".into()]);
    }
    row
}
/// # Safety
/// The acquisition callback must return an owned OpenSSL peer temporary EVP_PKEY
/// reference or null, with exclusive access to its live SSL connection throughout.
pub(super) unsafe fn inspect(
    acquire: impl FnOnce() -> (bool, *mut c_void),
    protocol: &str,
) -> ResultRow {
    assess(unsafe { capture(acquire) }, protocol)
}
#[cfg(test)]
#[path = "native_tls_params_tests.rs"]
mod tests;
