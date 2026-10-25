// SPDX-License-Identifier: AGPL-3.0-only
//! Pre-authentication NTLM target metadata. Challenge bytes and tokens are never retained.
use crate::native_wire::Error;
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};
type Details = BTreeMap<String, Vec<String>>;
fn integer(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn field(bytes: &[u8], at: usize, header: usize) -> Result<Range<usize>, Error> {
    let descriptor = bytes.get(at..at + 8).ok_or(Error::InvalidResponse)?;
    let length = u16::from_le_bytes(
        descriptor[..2]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ) as usize;
    let maximum = u16::from_le_bytes(
        descriptor[2..4]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ) as usize;
    let offset = integer(descriptor, 4)? as usize;
    if length > maximum || length > 4096 {
        return Err(Error::ByteLimit);
    }
    if length == 0 {
        return Ok(0..0);
    }
    let end = offset.checked_add(length).ok_or(Error::ByteLimit)?;
    if offset < header || end > bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(offset..end)
}
fn text(bytes: &[u8], unicode: bool) -> Result<String, Error> {
    let value = if unicode {
        if !bytes.len().is_multiple_of(2) {
            return Err(Error::InvalidResponse);
        }
        let words: Vec<_> = bytes
            .chunks_exact(2)
            .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
            .collect();
        String::from_utf16(&words).map_err(|_| Error::InvalidResponse)?
    } else {
        std::str::from_utf8(bytes)
            .map_err(|_| Error::InvalidResponse)?
            .into()
    };
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    if value.len() <= 400 {
        return Ok(value);
    }
    let mut end = 400;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    Ok(format!("{} [truncated]", &value[..end]))
}
pub fn parse(bytes: &[u8]) -> Result<Details, Error> {
    if !(32..=8192).contains(&bytes.len())
        || bytes.get(..8) != Some(b"NTLMSSP\0")
        || integer(bytes, 8)? != 2
    {
        return Err(Error::InvalidResponse);
    }
    let flags = integer(bytes, 20)?;
    let header = if flags & 0x02000000 != 0 {
        56
    } else if flags & 0x00800000 != 0 {
        48
    } else {
        32
    };
    if bytes.len() < header {
        return Err(Error::InvalidResponse);
    }
    let name = field(bytes, 12, header)?;
    let mut details = Details::from([(
        "Negotiated flags advertisement".into(),
        vec![format!("0x{flags:08x}")],
    )]);
    if !name.is_empty() {
        details.insert(
            "Target name".into(),
            vec![text(&bytes[name.clone()], flags & 1 != 0)?],
        );
    }
    if flags & 0x02000000 != 0 {
        let version = &bytes[48..56];
        if version[4..7] != [0; 3] || version[7] != 15 {
            return Err(Error::InvalidResponse);
        }
        details.insert(
            "Product version advertisement".into(),
            vec![format!(
                "{}.{}.{}",
                version[0],
                version[1],
                u16::from_le_bytes([version[2], version[3]])
            )],
        );
    }
    if flags & 0x00800000 != 0 {
        let info = field(bytes, 40, header)?;
        if info.is_empty() || (!name.is_empty() && name.start < info.end && info.start < name.end) {
            return Err(Error::InvalidResponse);
        }
        let values = &bytes[info];
        let mut at = 0;
        let mut seen = BTreeSet::new();
        let mut terminated = false;
        while at < values.len() {
            if seen.len() >= 128 {
                return Err(Error::ByteLimit);
            }
            let pair = values.get(at..at + 4).ok_or(Error::InvalidResponse)?;
            let kind = u16::from_le_bytes([pair[0], pair[1]]);
            let length = u16::from_le_bytes([pair[2], pair[3]]) as usize;
            at += 4;
            let value = values.get(at..at + length).ok_or(Error::InvalidResponse)?;
            at += length;
            if kind == 0 {
                if length != 0 || at != values.len() {
                    return Err(Error::InvalidResponse);
                }
                terminated = true;
                break;
            }
            if !seen.insert(kind) {
                return Err(Error::InvalidResponse);
            }
            let name = match kind {
                1 => Some("NetBIOS computer name"),
                2 => Some("NetBIOS domain name"),
                3 => Some("DNS computer name"),
                4 => Some("DNS domain name"),
                5 => Some("DNS tree name"),
                9 => Some("Target SPN advertisement"),
                _ => None,
            };
            if let Some(name) = name {
                let value = text(value, true)?;
                if !value.is_empty() {
                    details.insert(name.into(), vec![value]);
                }
            } else if kind == 6 {
                if length != 4 {
                    return Err(Error::InvalidResponse);
                }
                details.insert(
                    "Target information flags".into(),
                    vec![format!("0x{:08x}", integer(value, 0)?)],
                );
            } else if kind == 7 {
                if length != 8 {
                    return Err(Error::InvalidResponse);
                }
                let raw = u64::from_le_bytes(value.try_into().map_err(|_| Error::InvalidResponse)?);
                let seconds = i128::from(raw / 10000000) - 11644473600_i128;
                if !(-11644473600..=253402300799).contains(&seconds) {
                    return Err(Error::InvalidResponse);
                }
                details.insert(
                    "Server timestamp advertisement UTC".into(),
                    vec![crate::time_format::unix_utc(seconds)],
                );
            } else if (kind == 8 && length != 48) || (kind == 10 && length != 16) {
                return Err(Error::InvalidResponse);
            }
        }
        if !terminated {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(details)
}
pub fn parse_base64(encoded: &str) -> Result<Details, Error> {
    if encoded.len() > 10924 || !encoded.len().is_multiple_of(4) {
        return Err(Error::InvalidResponse);
    }
    let bytes = crate::digest::base64_decode(encoded).ok_or(Error::InvalidResponse)?;
    if crate::digest::base64_encode(&bytes) != encoded {
        return Err(Error::InvalidResponse);
    }
    parse(&bytes)
}
pub fn from_http(fields: &[(String, String)]) -> Result<Option<Details>, Error> {
    let mut result = None;
    for (name, value) in fields {
        if name != "www-authenticate" {
            continue;
        }
        // A challenge token is a standalone scheme/token pair, never quoted parameter text.
        let mut quoted = false;
        let mut escaped = false;
        let mut start = 0;
        let mut parts = Vec::new();
        for (index, byte) in value.bytes().enumerate() {
            if escaped {
                escaped = false;
                continue;
            }
            if quoted && byte == b'\\' {
                escaped = true;
                continue;
            }
            if byte == b'"' {
                quoted = !quoted;
            }
            if byte == b',' && !quoted {
                parts.push(&value[start..index]);
                start = index + 1;
            }
        }
        if quoted || escaped {
            return Err(Error::InvalidResponse);
        }
        parts.push(&value[start..]);
        for part in parts {
            let words: Vec<_> = part.split_whitespace().collect();
            if words
                .first()
                .is_none_or(|word| !word.eq_ignore_ascii_case("NTLM"))
                || words.len() == 1
            {
                continue;
            }
            if words.len() != 2
                || result.is_some()
                || words[1].len() > 10924
                || !words[1].len().is_multiple_of(4)
            {
                return Err(Error::InvalidResponse);
            }
            result = Some(parse_base64(words[1])?);
        }
    }
    Ok(result)
}
#[cfg(test)]
pub(crate) fn fixture() -> Vec<u8> {
    fn utf16(value: &str) -> Vec<u8> {
        value.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }
    let name = utf16("LAB");
    let mut info = Vec::new();
    for (kind, value) in [
        (1_u16, utf16("DC01")),
        (4, utf16("lab.test")),
        (7, 116444736000000000_u64.to_le_bytes().to_vec()),
    ] {
        info.extend(kind.to_le_bytes());
        info.extend((value.len() as u16).to_le_bytes());
        info.extend(value);
    }
    info.extend([0; 4]);
    let mut bytes = vec![0; 56];
    bytes[..8].copy_from_slice(b"NTLMSSP\0");
    bytes[8..12].copy_from_slice(&2_u32.to_le_bytes());
    bytes[12..14].copy_from_slice(&(name.len() as u16).to_le_bytes());
    bytes[14..16].copy_from_slice(&(name.len() as u16).to_le_bytes());
    bytes[16..20].copy_from_slice(&56_u32.to_le_bytes());
    bytes[20..24].copy_from_slice(&0x02800205_u32.to_le_bytes());
    bytes[24..32].copy_from_slice(b"SECRET12");
    bytes[40..42].copy_from_slice(&(info.len() as u16).to_le_bytes());
    bytes[42..44].copy_from_slice(&(info.len() as u16).to_le_bytes());
    bytes[44..48].copy_from_slice(&((56 + name.len()) as u32).to_le_bytes());
    bytes[48..56].copy_from_slice(&[10, 0, 0x7c, 0x4f, 0, 0, 0, 15]);
    bytes.extend(name);
    bytes.extend(info);
    bytes
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ntlm_target_metadata_requires_complete_offsets_utf16_and_terminated_av_pairs() {
        let bytes = fixture();
        let details = parse(&bytes).unwrap();
        assert_eq!(details["Target name"], ["LAB"]);
        assert_eq!(details["DNS domain name"], ["lab.test"]);
        assert_eq!(details["Product version advertisement"], ["10.0.20348"]);
        assert_eq!(
            details["Server timestamp advertisement UTC"],
            ["1970-01-01 00:00:00"]
        );
        assert!(!serde_json::to_string(&details).unwrap().contains("SECRET"));
        for end in 0..bytes.len() {
            assert!(parse(&bytes[..end]).is_err());
        }
        let mut bad = bytes.clone();
        bad[44..48].copy_from_slice(&24_u32.to_le_bytes());
        assert!(parse(&bad).is_err());
        let mut bad = bytes.clone();
        bad[56..58].copy_from_slice(&0xd800_u16.to_le_bytes());
        assert!(parse(&bad).is_err());
        let mut bad = bytes;
        let end = bad.len();
        bad[end - 4..end - 2].copy_from_slice(&1_u16.to_le_bytes());
        assert!(parse(&bad).is_err());
    }
    #[test]
    fn http_ntlm_requires_a_standalone_canonical_challenge_and_never_retains_the_token() {
        let encoded = crate::digest::base64_encode(&fixture());
        let fields = vec![(
            "www-authenticate".into(),
            format!("Negotiate, NTLM {encoded}"),
        )];
        let details = from_http(&fields).unwrap().unwrap();
        assert_eq!(details["NetBIOS computer name"], ["DC01"]);
        assert!(!serde_json::to_string(&details).unwrap().contains(&encoded));
        assert!(
            from_http(&[(
                "www-authenticate".into(),
                format!("Digest realm=\"NTLM {encoded}\"")
            )])
            .unwrap()
            .is_none()
        );
        assert!(
            from_http(&[(
                "www-authenticate".into(),
                format!("NTLM {encoded}, NTLM {encoded}")
            )])
            .is_err()
        );
    }
}
