// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit selected JPEG segment/IFD0 metadata; no image rendering or crawling.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
pub fn selected(path: &str) -> bool {
    let base = path.split('?').next().unwrap_or(path).to_ascii_lowercase();
    base.ends_with(".jpg") || base.ends_with(".jpeg")
}
struct Tiff<'a> {
    bytes: &'a [u8],
    little: bool,
}
impl Tiff<'_> {
    fn word(&self, at: usize) -> Option<u16> {
        let a: [u8; 2] = self.bytes.get(at..at.checked_add(2)?)?.try_into().ok()?;
        Some(if self.little {
            u16::from_le_bytes(a)
        } else {
            u16::from_be_bytes(a)
        })
    }
    fn number(&self, at: usize) -> Option<u32> {
        let a: [u8; 4] = self.bytes.get(at..at.checked_add(4)?)?.try_into().ok()?;
        Some(if self.little {
            u32::from_le_bytes(a)
        } else {
            u32::from_be_bytes(a)
        })
    }
}
fn exif(bytes: &[u8]) -> Option<BTreeMap<String, Vec<String>>> {
    if bytes.len() > 16384 {
        return None;
    }
    let little = match bytes.get(..2)? {
        b"II" => true,
        b"MM" => false,
        _ => return None,
    };
    let tiff = Tiff { bytes, little };
    if tiff.word(2)? != 42 {
        return None;
    }
    let start = tiff.number(4)? as usize;
    if start < 8 || !start.is_multiple_of(2) {
        return None;
    }
    let count = tiff.word(start)? as usize;
    if count > 64 {
        return None;
    }
    let table_end = start.checked_add(2 + 12 * count)?;
    let next = tiff.number(table_end)? as usize;
    if next != 0 && (next < 8 || !next.is_multiple_of(2) || next + 2 > bytes.len()) {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut out = BTreeMap::new();
    for index in 0..count {
        let at = start + 2 + index * 12;
        let tag = tiff.word(at)?;
        if !seen.insert(tag) {
            return None;
        }
        let kind = tiff.word(at + 2)?;
        let length = tiff.number(at + 4)? as usize;
        let name = match tag {
            0x010f => "Equipment make advertisement",
            0x0110 => "Equipment model advertisement",
            0x0131 => "Image software advertisement",
            0x0112 => "Orientation advertisement",
            _ => continue,
        };
        if tag == 0x0112 {
            if kind != 3 || length != 1 {
                return None;
            }
            let value = tiff.word(at + 8)?;
            if !(1..=8).contains(&value) {
                return None;
            }
            out.insert(name.into(), vec![value.to_string()]);
        } else {
            if kind != 2 || length == 0 || length > 128 {
                return None;
            }
            let offset = if length <= 4 {
                at + 8
            } else {
                tiff.number(at + 8)? as usize
            };
            if length > 4 && (offset < table_end + 4 || !offset.is_multiple_of(2)) {
                return None;
            }
            let value = bytes.get(offset..offset.checked_add(length)?)?;
            if value.last() != Some(&0)
                || value[..value.len() - 1]
                    .iter()
                    .any(|b| !(32..=126).contains(b))
            {
                return None;
            }
            let value = std::str::from_utf8(&value[..value.len() - 1]).ok()?.trim();
            if !value.is_empty() {
                out.insert(name.into(), vec![value.into()]);
            }
        }
    }
    out.insert("IFD0 selected tag scope".into(),vec!["Make, model, software and orientation only; personal, GPS, timestamps, serials, maker notes, subdirectories and thumbnails discarded without traversal".into()]);
    Some(out)
}
fn jpeg(bytes: &[u8]) -> Option<BTreeMap<String, Vec<String>>> {
    if bytes.len() > 32768 || bytes.get(..2)? != [0xff, 0xd8] {
        return None;
    }
    let mut at = 2;
    let mut metadata: Option<BTreeMap<String, Vec<String>>> = None;
    let mut dimensions: Option<(u16, u16)> = None;
    let mut scans = 0;
    for _ in 0..256 {
        if *bytes.get(at)? != 0xff {
            return None;
        }
        while bytes.get(at) == Some(&0xff) {
            at += 1;
        }
        let marker = *bytes.get(at)?;
        at += 1;
        if marker == 0xd9 {
            if at != bytes.len() || scans == 0 {
                return None;
            }
            let (width, height) = dimensions?;
            let present = metadata.is_some();
            let mut details = metadata.unwrap_or_default();
            details.insert(
                "JPEG frame dimensions".into(),
                vec![format!(
                    "{width} x {height} pixels (advertised; pixels not decoded)"
                )],
            );
            details.insert("EXIF APP1 block observed".into(), vec![present.to_string()]);
            return Some(details);
        }
        if matches!(marker, 0 | 0x01 | 0xd0..=0xd8) {
            return None;
        }
        let size = u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?) as usize;
        if size < 2 {
            return None;
        }
        let end = at.checked_add(size)?;
        let segment = bytes.get(at + 2..end)?;
        at = end;
        if marker == 0xe1 && segment.starts_with(b"Exif\0\0") {
            if metadata.is_some() {
                return None;
            }
            metadata = Some(exif(&segment[6..])?);
        }
        if matches!(marker, 0xc0..=0xc2) {
            if dimensions.is_some() || segment.len() < 6 || !matches!(segment[0], 8 | 12) {
                return None;
            }
            let height = u16::from_be_bytes([segment[1], segment[2]]);
            let width = u16::from_be_bytes([segment[3], segment[4]]);
            let components = segment[5] as usize;
            if height == 0
                || width == 0
                || !(1..=4).contains(&components)
                || segment.len() != 6 + 3 * components
            {
                return None;
            }
            dimensions = Some((width, height));
        }
        if marker == 0xda {
            let components = *segment.first()? as usize;
            if !(1..=4).contains(&components) || segment.len() != 4 + 2 * components {
                return None;
            }
            scans += 1;
            if scans > 32 {
                return None;
            }
            loop {
                let offset = bytes.get(at..)?.iter().position(|b| *b == 0xff)?;
                at += offset;
                let mut after = at + 1;
                while bytes.get(after) == Some(&0xff) {
                    after += 1;
                }
                let following = *bytes.get(after)?;
                if following == 0 || matches!(following, 0xd0..=0xd7) {
                    at = after + 1;
                } else {
                    break;
                }
            }
        }
    }
    None
}
pub fn assess(path: &str, status: u16, mime: Option<&str>, bytes: &[u8]) -> ResultRow {
    let details = (selected(path)
        && status == 200
        && mime.is_some_and(|m| {
            m.split(';')
                .next()
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("image/jpeg"))
        }))
    .then(|| jpeg(bytes))
    .flatten();
    ResultRow{id:"native-http-selected-image-metadata".into(),title:"Selected JPEG equipment metadata advertisements".into(),status:if details.is_some(){"observed"}else{"not_assessed"}.into(),severity:"info".into(),details:details.unwrap_or_default(),evidence:"Only an explicitly selected .jpg/.jpeg URI is fetched using the existing pinned GET plan, without redirects or returned-image crawling. Complete bounded HTTP and supported JPEG segment/scan boundaries, one EXIF APP1 block at most and bounded little/big-endian TIFF IFD0 framing are required. Equipment make/model, software and orientation are unverified advertisements; no installed product, current device, identity, authorization, pixel validity or vulnerability is proved. GPS, people, comments, timestamps, serials, maker notes, subdirectories, thumbnails and raw image data are not retained in this result. Images over 32 KiB or unsupported/malformed profiles remain unassessed".into(),..Default::default()}
}
#[cfg(test)]
#[path = "native_image_metadata_tests.rs"]
mod tests;
