// SPDX-License-Identifier: AGPL-3.0-only
//! Strict passive greetings extend custom-port routing without new identification requests.
use serde::Deserialize;
#[derive(Deserialize)]
struct GpsVersion {
    class: String,
    release: String,
    proto_major: u16,
    proto_minor: u16,
}
fn gpsd(line: &[u8]) -> bool {
    let Ok(version) = serde_json::from_slice::<GpsVersion>(line) else {
        return false;
    };
    version.class == "VERSION"
        && version.proto_major == 3
        && version.proto_minor <= 255
        && !version.release.is_empty()
        && version.release.len() <= 64
        && !version.release.chars().any(char::is_control)
}
pub fn identify(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() > 32768 {
        return None;
    }
    if bytes.starts_with(b"NBDMAGIC") && crate::native_nbd::recognizes(bytes) {
        return Some("NBD");
    }
    if bytes.len() >= 8 && bytes[1] == 0 && crate::native_openflow::recognizes(bytes) {
        return Some("OpenFlow");
    }
    if bytes.len() >= 4 && crate::native_ndmp::recognizes(bytes) {
        return Some("NDMP");
    }
    if (bytes.starts_with(b"<?xml")
        || bytes.starts_with(b"<GANGLIA_XML")
        || bytes.starts_with(b"<!DOCTYPE GANGLIA_XML"))
        && crate::native_ganglia::recognizes(bytes)
    {
        return Some("Ganglia");
    }
    if bytes.first().is_some_and(u8::is_ascii_digit) && crate::native_openlookup::recognizes(bytes)
    {
        return Some("OpenLookup");
    }
    let end = bytes.iter().position(|byte| *byte == b'\n')?;
    if end > 4096 {
        return None;
    }
    let line = &bytes[..end];
    if line.first() == Some(&b'{') && gpsd(line) {
        return Some("GPSD");
    }
    if line.starts_with(b"up.time agent ") && crate::native_uptime::recognizes(line) {
        return Some("Uptime agent");
    }
    let text = std::str::from_utf8(line).ok()?.strip_suffix('\r')?;
    if text.len() > 510 || text.chars().any(char::is_control) {
        return None;
    }
    if (text.starts_with("200 ") || text.starts_with("201 "))
        && text.split_ascii_whitespace().skip(1).any(|word| {
            matches!(
                word.to_ascii_uppercase().as_str(),
                "NNTP" | "NNRP" | "INTERNETNEWS"
            )
        })
    {
        return Some("NNTP");
    }
    if crate::native_irc::recognizes(text) {
        return Some("IRC");
    }
    None
}
#[cfg(test)]
#[path = "native_passive_tests.rs"]
mod tests;
