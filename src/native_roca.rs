// SPDX-License-Identifier: AGPL-3.0-only
//! Offline ROCA subgroup fingerprint with cross-prime exponent consistency, not independent residue masks.
use crate::{native_wire::Error, protocol_checks::ResultRow};
use std::collections::BTreeMap;
const PRIMES: [u32; 39] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131, 137, 139, 149, 151, 157, 163, 167,
];
fn remainder(bytes: &[u8], prime: u32) -> u32 {
    bytes
        .iter()
        .fold(0u32, |value, byte| (value * 256 + u32::from(*byte)) % prime)
}
fn gcd(mut left: u32, mut right: u32) -> u32 {
    while right != 0 {
        (left, right) = (right, left % right);
    }
    left
}
fn bits(modulus: &[u8]) -> Result<usize, Error> {
    if !(64..=2048).contains(&modulus.len())
        || modulus[0] == 0
        || modulus.last().is_none_or(|byte| byte & 1 == 0)
    {
        return Err(Error::InvalidResponse);
    }
    let bits = modulus.len() * 8 - modulus[0].leading_zeros() as usize;
    if bits < 512 {
        return Err(Error::InvalidResponse);
    }
    Ok(bits)
}
fn logarithm(modulus: &[u8], prime: u32) -> Option<(u32, u32)> {
    let target = remainder(modulus, prime);
    let generator = 65537 % prime;
    let mut value = 1;
    let mut order = 0;
    let mut exponent = None;
    loop {
        if value == target {
            exponent = Some(order);
        }
        order += 1;
        value = value * generator % prime;
        if value == 1 {
            break;
        }
        if order >= prime {
            return None;
        }
    }
    exponent.map(|exponent| (exponent, order))
}
fn fingerprint(modulus: &[u8]) -> Result<bool, Error> {
    bits(modulus)?;
    let mut equations = Vec::new();
    for prime in PRIMES {
        let Some((exponent, order)) = logarithm(modulus, prime) else {
            return Ok(false);
        };
        // Generalized CRT compatibility is equivalent to a single exponent modulo every prime.
        for (other_exponent, other_order) in &equations {
            let common = gcd(order, *other_order);
            if exponent % common != other_exponent % common {
                return Ok(false);
            }
        }
        equations.push((exponent, order));
    }
    Ok(true)
}
fn modulus_row(modulus: &[u8], exponent: u64) -> Result<ResultRow, Error> {
    if exponent < 3 || exponent.is_multiple_of(2) {
        return Err(Error::InvalidResponse);
    }
    let bits = bits(modulus)?;
    let matched = fingerprint(modulus)?;
    let hash = crate::digest::base64_encode(&crate::digest::sha256(modulus));
    let hash = hash.trim_end_matches('=');
    let details=BTreeMap::from([("Public modulus size".into(),vec![format!("{bits} bits")]),("Public exponent".into(),vec![exponent.to_string()]),("Public modulus SHA-256".into(),vec![hash.into()]),("Subgroup fingerprint".into(),vec![if matched{"Matched one shared exponent for generator 65537 across all 39 primes through 167"}else{"No match for the selected ROCA subgroup fingerprint; other RSA weaknesses and key trust are not assessed"}.into()])]);
    Ok(ResultRow{id:"native-rsa-roca".into(),title:if matched{"RSA ROCA subgroup fingerprint indicator (CVE-2017-15361)"}else{"RSA public-key ROCA fingerprint assessment"}.into(),status:if matched{"risk_indicator"}else{"observed"}.into(),severity:if matched{"high"}else{"info"}.into(),details,evidence:format!("Already-observed TLS leaf RSA public key: {bits} bits; modulus SHA-256 {hash}. Complete selected DER key framing, bounded positive odd modulus/exponent and all 39 small-prime subgroup logarithms plus cross-prime shared-exponent consistency were checked. {} This inspects the public modulus only: no factorization, private-key recovery/use, key-generation provenance, device/vendor/OS identification, certificate trust/ownership or attack feasibility was established. No new handshake, network lookup or target request was made",if matched{"The full selected subgroup fingerprint matches the key structure associated with CVE-2017-15361; treat this as a public-key risk indicator, not proof of exploitation."}else{"The selected fingerprint did not match; this does not establish secure RSA generation or use."}),recommendation:if matched{"Independently confirm the affected key fingerprint and generation provenance; replace affected key material and certificates using reviewed generation software/hardware, and assess revocation according to the deployment policy"}else{"Review key generation, size, use and trust separately; absence of this one fingerprint is not a complete RSA security assessment"}.into()})
}
pub fn certificate(bytes: &[u8]) -> ResultRow {
    match crate::native_certificate::rsa_key(bytes) {
        Ok(Some((modulus, exponent))) => modulus_row(modulus, exponent).unwrap_or_else(unavailable),
        Ok(None) => {
            let mut row = unavailable(Error::InvalidResponse);
            row.details.insert("Key profile assessment".into(),vec!["The selected RSA-encryption public-key profile was not present; no RSA safety conclusion follows".into()]);
            row
        }
        Err(error) => unavailable(error),
    }
}
fn unavailable(error: Error) -> ResultRow {
    crate::native_wire::failed(
        "native-rsa-roca",
        "RSA public-key ROCA fingerprint assessment",
        error,
    )
}
#[cfg(test)]
#[path = "native_roca_tests.rs"]
mod tests;
