// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

#[test]
fn zero_written_bytes_is_risk() {
    assert_eq!(classify_written(0), Reply::Risk);
}

#[test]
fn nonzero_written_bytes_is_patched_class() {
    assert_eq!(classify_written(4), Reply::Patched { written: 4 });
}

#[test]
fn open_printer_stub_targets_share_unc() {
    let stub = open_printer_stub(r"\\127.0.0.1\SharedPrinter");
    let needle: Vec<u8> = "SharedPrinter"
        .encode_utf16()
        .flat_map(|u| u.to_le_bytes())
        .collect();
    assert!(stub.windows(needle.len()).any(|w| w == needle));
}

#[test]
fn start_doc_uses_comma_filename_not_system32() {
    let handle = vec![0u8; 20];
    let stub = start_doc_stub(&handle);
    let comma: Vec<u8> = ",".encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
    assert!(stub.windows(comma.len()).any(|w| w == comma));
    assert!(!stub.windows(b"SYSTEM32".len()).any(|w| w == b"SYSTEM32"));
    assert!(!stub.windows(b"system32".len()).any(|w| w == b"system32"));
}

#[test]
fn write_stub_is_benign_aaaa_only() {
    let handle = vec![0u8; 20];
    let stub = write_stub(&handle);
    assert!(stub.windows(4).any(|w| w == b"aaaa"));
    assert!(!stub.windows(4).any(|w| w == b"mz\x90\x00"));
}
