// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded offline presentation of the complete observed public certificate.
use super::{Bio, CertificateExtension, CertificateInfo, X509};
use std::ffi::c_void;
unsafe extern "C" {
    fn d2i_X509(out: *mut *mut X509, bytes: *mut *const u8, length: i64) -> *mut X509;
    fn X509_get0_serialNumber(cert: *const X509) -> *const ();
    fn ASN1_STRING_length(value: *const ()) -> i32;
    fn ASN1_STRING_get0_data(value: *const ()) -> *const u8;
    fn X509_get_signature_nid(cert: *const X509) -> i32;
    fn OBJ_nid2sn(nid: i32) -> *const i8;
    fn X509_get0_pubkey(cert: *const X509) -> *mut ();
    fn EVP_PKEY_get0_type_name(key: *const ()) -> *const i8;
    fn EVP_PKEY_get_bits(key: *const c_void) -> i32;
    fn i2d_PUBKEY(key: *const c_void, output: *mut *mut u8) -> i32;
    fn X509_get_ext_count(cert: *const X509) -> i32;
    fn X509_get_ext(cert: *const X509, index: i32) -> *mut ();
    fn X509_EXTENSION_get_object(extension: *const ()) -> *const ();
    fn X509_EXTENSION_get_critical(extension: *const ()) -> i32;
    fn X509_EXTENSION_get_data(extension: *const ()) -> *const ();
    fn OBJ_obj2txt(text: *mut i8, length: i32, object: *const (), numeric: i32) -> i32;
    fn X509V3_EXT_print(bio: *mut Bio, extension: *mut (), flags: u64, indent: i32) -> i32;
}
fn octets(value: *const (), limit: usize) -> Option<Vec<u8>> {
    if value.is_null() {
        return None;
    }
    let length = unsafe { ASN1_STRING_length(value) };
    if length < 0 || length as usize > limit {
        return None;
    }
    let pointer = unsafe { ASN1_STRING_get0_data(value) };
    if length == 0 {
        return Some(Vec::new());
    }
    if pointer.is_null() {
        return None;
    }
    Some(unsafe { std::slice::from_raw_parts(pointer, length as usize) }.to_vec())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
struct Certificate(*mut X509);
impl Drop for Certificate {
    fn drop(&mut self) {
        unsafe { super::X509_free(self.0) };
    }
}
pub(super) fn fill(der: &[u8], info: &mut CertificateInfo) {
    if der.is_empty() || der.len() > 65536 {
        return;
    }
    let mut pointer = der.as_ptr();
    let cert =
        Certificate(unsafe { d2i_X509(std::ptr::null_mut(), &mut pointer, der.len() as i64) });
    if cert.0.is_null() {
        return;
    }
    if pointer != unsafe { der.as_ptr().add(der.len()) } {
        return;
    }
    let Some(serial) = octets(unsafe { X509_get0_serialNumber(cert.0) }, 128) else {
        return;
    };
    let key = unsafe { X509_get0_pubkey(cert.0) };
    if key.is_null() {
        return;
    }
    let bits = unsafe { EVP_PKEY_get_bits(key.cast()) };
    if !(1..=131072).contains(&bits) {
        return;
    }
    // OpenSSL owns the borrowed key. Encode into our bounded caller-owned buffer.
    let key_length = unsafe { i2d_PUBKEY(key.cast(), std::ptr::null_mut()) };
    if (1..=65536).contains(&key_length) {
        let mut encoded = vec![0u8; key_length as usize];
        let mut output = encoded.as_mut_ptr();
        let written = unsafe { i2d_PUBKEY(key.cast(), &mut output) };
        if written == key_length && output == unsafe { encoded.as_mut_ptr().add(encoded.len()) } {
            info.public_key_sha256 = hex(&crate::digest::sha256(&encoded));
        }
    }
    let count = unsafe { X509_get_ext_count(cert.0) };
    if !(0..=128).contains(&count) {
        return;
    }
    let mut extensions = Vec::new();
    let mut total = 0usize;
    let mut rendered = 0usize;
    for index in 0..count {
        let extension = unsafe { X509_get_ext(cert.0, index) };
        if extension.is_null() {
            return;
        }
        let mut oid = [0i8; 256];
        let length = unsafe {
            OBJ_obj2txt(
                oid.as_mut_ptr(),
                oid.len() as i32,
                X509_EXTENSION_get_object(extension),
                1,
            )
        };
        if length <= 0 || length as usize >= oid.len() {
            return;
        }
        let Some(data) = octets(unsafe { X509_EXTENSION_get_data(extension) }, 65536) else {
            return;
        };
        total += data.len();
        if total > 65536 {
            return;
        }
        let mut value = String::new();
        unsafe {
            let bio = super::BIO_new(super::BIO_s_mem());
            if !bio.is_null() {
                if X509V3_EXT_print(bio, extension, 0, 0) == 1 {
                    let pending = super::BIO_ctrl(bio, 10, 0, std::ptr::null_mut());
                    if (1..=65536).contains(&pending) {
                        let mut bytes = vec![0; pending as usize];
                        if super::BIO_read(bio, bytes.as_mut_ptr(), bytes.len() as i32)
                            == bytes.len() as i32
                        {
                            value = String::from_utf8_lossy(&bytes)
                                .chars()
                                .flat_map(|character| {
                                    if character.is_control()
                                        && character != '\n'
                                        && character != '\t'
                                    {
                                        character.escape_default().collect::<Vec<_>>()
                                    } else {
                                        vec![character]
                                    }
                                })
                                .collect();
                        }
                    }
                }
                super::BIO_free(bio);
            }
        }
        if value.is_empty() {
            value =
                "Unrecognized extension; complete public extnValue preserved as DER hexadecimal"
                    .into();
        }
        if rendered + value.len() > 65536 {
            value = "Complete public extnValue preserved as DER hexadecimal; rendered text exceeds presentation budget".into();
            if rendered + value.len() > 65536 {
                value.clear();
            }
        }
        rendered += value.len();
        extensions.push(CertificateExtension {
            oid: super::c_string(oid.as_ptr()),
            critical: unsafe { X509_EXTENSION_get_critical(extension) } != 0,
            value,
            der_hex: hex(&data),
        });
    }
    let signature = unsafe { super::c_string(OBJ_nid2sn(X509_get_signature_nid(cert.0))) };
    let algorithm = unsafe { super::c_string(EVP_PKEY_get0_type_name(key)) };
    if serial.is_empty() || signature.is_empty() || algorithm.is_empty() {
        return;
    }
    info.serial_number_hex = hex(&serial);
    info.signature_algorithm = signature;
    info.public_key_algorithm = algorithm;
    info.public_key_bits = Some(bits as u32);
    info.extensions = extensions;
    info.metadata_complete = true;
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn independent_public_der_fixture_preserves_complete_extensions_and_roundtrips_metadata() {
        let text = include_str!("native_certificate_fixture.hex").trim();
        let der = (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect::<Vec<_>>();
        let mut info = CertificateInfo::default();
        fill(&der, &mut info);
        assert!(info.metadata_complete);
        assert!(info.valid_metadata());
        assert_eq!(
            info.public_key_sha256,
            "a762dd3d043ef331bdbf585991421b986341ed9e1de54f467afb7260e91d1fd4"
        );
        assert!(!info.serial_number_hex.is_empty());
        assert!(!info.signature_algorithm.is_empty());
        assert!(info.public_key_bits.is_some_and(|bits| bits > 0));
        let san = info
            .extensions
            .iter()
            .find(|extension| extension.oid == "2.5.29.17")
            .unwrap();
        assert!(san.value.contains("192.168.1.5"));
        assert!(!san.der_hex.is_empty());
        let restored: CertificateInfo =
            serde_json::from_str(&serde_json::to_string(&info).unwrap()).unwrap();
        assert!(restored.metadata_complete && restored.valid_metadata());
        assert_eq!(restored.extensions.len(), info.extensions.len());
        assert_eq!(
            restored
                .extensions
                .iter()
                .map(|extension| &extension.der_hex)
                .collect::<Vec<_>>(),
            info.extensions
                .iter()
                .map(|extension| &extension.der_hex)
                .collect::<Vec<_>>()
        );
        let mut trailing = der;
        trailing.push(0);
        let mut invalid = CertificateInfo::default();
        fill(&trailing, &mut invalid);
        assert!(!invalid.metadata_complete);
    }
    #[test]
    fn malformed_trailing_or_excessive_der_never_claims_complete_metadata() {
        for bytes in [vec![], vec![0x30, 0], vec![0; 65537]] {
            let mut info = CertificateInfo::default();
            fill(&bytes, &mut info);
            assert!(!info.metadata_complete);
            assert!(info.extensions.is_empty());
        }
        let info: CertificateInfo = serde_json::from_str("{\"sha256\":\"legacy\"}").unwrap();
        assert_eq!(info.sha256, "legacy");
        assert!(!info.metadata_complete);
    }
    #[test]
    #[ignore = "generates a private independent public-certificate fixture with system openssl"]
    fn real_certificate_has_serial_public_key_signature_and_every_extension() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-cert-details"));
        std::fs::create_dir(&directory).unwrap();
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "rsa:2048",
                "-nodes",
                "-days",
                "1",
                "-set_serial",
                "4660",
                "-subj",
                "/CN=certificate-fixture.test",
                "-addext",
                "subjectAltName=DNS:certificate-fixture.test,IP:192.0.2.25",
                "-addext",
                "1.2.3.4=DER:04:03:61:62:63",
                "-keyout",
                "key.pem",
                "-out",
                "cert.der",
                "-outform",
                "DER",
            ])
            .current_dir(&directory)
            .output()
            .unwrap();
        assert!(output.status.success());
        let der = std::fs::read(directory.join("cert.der")).unwrap();
        let mut info = CertificateInfo::default();
        fill(&der, &mut info);
        assert!(info.metadata_complete);
        assert_eq!(info.serial_number_hex, "1234");
        assert_eq!(info.public_key_bits, Some(2048));
        assert_eq!(info.public_key_algorithm, "RSA");
        assert!(
            info.signature_algorithm
                .to_ascii_lowercase()
                .contains("sha256")
        );
        let san = info
            .extensions
            .iter()
            .find(|extension| extension.oid == "2.5.29.17")
            .unwrap();
        assert!(san.value.contains("certificate-fixture.test"));
        assert!(san.value.contains("192.0.2.25"));
        assert_eq!(
            info.extensions
                .iter()
                .find(|extension| extension.oid == "1.2.3.4")
                .unwrap()
                .der_hex,
            "0403616263"
        );
        let output = std::process::Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-key",
                "key.pem",
                "-days",
                "1",
                "-set_serial",
                "4661",
                "-subj",
                "/CN=renewed-fixture.test",
                "-out",
                "renewed.der",
                "-outform",
                "DER",
            ])
            .current_dir(&directory)
            .output()
            .unwrap();
        assert!(output.status.success());
        let renewed = std::fs::read(directory.join("renewed.der")).unwrap();
        let original = super::super::PeerCertificate {
            not_before: None,
            not_after: None,
            name_match: None,
            der: der.clone(),
            subject: String::new(),
            issuer: String::new(),
        }
        .inventory();
        let renewed = super::super::PeerCertificate {
            not_before: None,
            not_after: None,
            name_match: None,
            der: renewed,
            subject: String::new(),
            issuer: String::new(),
        }
        .inventory();
        assert_ne!(original.sha256, renewed.sha256);
        assert_ne!(original.sha1, renewed.sha1);
        assert_eq!(original.public_key_sha256, renewed.public_key_sha256);
        assert_eq!(original.public_key_sha256.len(), 64);
        let row = crate::native_known_keys::assess(
            &renewed,
            &[format!("spki-sha256:{}", original.public_key_sha256)],
        );
        assert_eq!(row.status, "risk_indicator");
        let mut trailing = der;
        trailing.push(0);
        let mut invalid = CertificateInfo::default();
        fill(&trailing, &mut invalid);
        assert!(!invalid.metadata_complete);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
