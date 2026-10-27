// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn challenge() -> Vec<u8> {
    let mut p = vec![0u8; 72];
    p[..8].copy_from_slice(b"NTLMSSP\0");
    p[8..12].copy_from_slice(&2u32.to_le_bytes());
    p[20..24].copy_from_slice(&NTLM_FLAGS.to_le_bytes());
    p[24..32].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    p[40..42].copy_from_slice(&16u16.to_le_bytes());
    p[42..44].copy_from_slice(&16u16.to_le_bytes());
    p[44..48].copy_from_slice(&56u32.to_le_bytes());
    p[48..56].copy_from_slice(&NTLM_VERSION);
    p[56..58].copy_from_slice(&7u16.to_le_bytes());
    p[58..60].copy_from_slice(&8u16.to_le_bytes());
    p[60..68].copy_from_slice(&133000000000000000u64.to_le_bytes());
    p
}
fn field(p: &[u8], slot: usize) -> &[u8] {
    let len = u16::from_le_bytes(p[slot..slot + 2].try_into().unwrap()) as usize;
    let at = u32::from_le_bytes(p[slot + 4..slot + 8].try_into().unwrap()) as usize;
    &p[at..at + len]
}
#[test]
fn exported_signing_key_matches_ntlmv2_proof_encrypted_key_and_mic() {
    let type1 = ntlm_type1();
    let type2 = challenge();
    let (type3, key) =
        smb_ntlm_authenticate("fixture-user", "fixture-only", "EXPLICIT", &type1, &type2).unwrap();
    assert_eq!(
        field(&type3, 28),
        "EXPLICIT"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>()
    );
    let nt = field(&type3, 20);
    let hash = digest::md4(
        &"fixture-only"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<_>>(),
    );
    let identity = "FIXTURE-USEREXPLICIT"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect::<Vec<_>>();
    let response_key = digest::hmac_md5(&hash, &identity);
    let mut proof = type2[24..32].to_vec();
    proof.extend_from_slice(&nt[16..]);
    assert_eq!(&nt[..16], &digest::hmac_md5(&response_key, &proof));
    let base = digest::hmac_md5(&response_key, &nt[..16]);
    assert_eq!(rc4(&base, field(&type3, 52)), key);
    assert_eq!(field(&type3, 12), [0; 24]);
    let mut unsigned = type3.clone();
    unsigned[72..88].fill(0);
    let mut transcript = type1;
    transcript.extend_from_slice(&type2);
    transcript.extend_from_slice(&unsigned);
    assert_eq!(&type3[72..88], &digest::hmac_md5(&key, &transcript));
}
#[test]
fn rejects_unsigned_unsupported_truncated_and_ambiguous_type2_before_authentication() {
    for end in [0, 32, 48, 55, 67, 71] {
        assert!(
            smb_ntlm_authenticate("u", "placeholder", "D", &ntlm_type1(), &challenge()[..end])
                .is_err()
        );
    }
    for bit in [0x10, 0x80000, 0x40000000, 0x2000000] {
        let mut token = challenge();
        token[20..24].copy_from_slice(&(NTLM_FLAGS & !bit).to_le_bytes());
        assert!(smb_ntlm_authenticate("u", "placeholder", "D", &ntlm_type1(), &token).is_err());
    }
    let mut bad = challenge();
    bad[42..44].copy_from_slice(&1u16.to_le_bytes());
    assert!(smb_ntlm_authenticate("u", "placeholder", "D", &ntlm_type1(), &bad).is_err());
    let mut bad = challenge();
    bad[68..72].copy_from_slice(&[7, 0, 0, 0]);
    assert!(smb_ntlm_authenticate("u", "placeholder", "D", &ntlm_type1(), &bad).is_err());
}
