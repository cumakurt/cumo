// SPDX-License-Identifier: AGPL-3.0-only
//! None-only shared RFB initialization; never requests pixels or sends input.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeSet, time::Duration};

const ID: &str = "native-vnc-title";
const TITLE: &str = "VNC desktop title and initialization metadata";
const MAX_NAME: usize = 4096;

fn number(bytes: &[u8]) -> u32 {
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}
fn short(bytes: &[u8]) -> u16 {
    u16::from_be_bytes([bytes[0], bytes[1]])
}
fn negotiated_version(bytes: &[u8]) -> Result<u16, Error> {
    if bytes.len() != 12
        || &bytes[..8] != b"RFB 003."
        || bytes[11] != b'\n'
        || !bytes[8..11].iter().all(u8::is_ascii_digit)
    {
        return Err(Error::InvalidResponse);
    }
    let minor = u16::from(bytes[8] - b'0') * 100
        + u16::from(bytes[9] - b'0') * 10
        + u16::from(bytes[10] - b'0');
    // RFC 6143 treats unknown 3.x versions as 3.3.
    match minor {
        7 | 8 => Ok(minor),
        3..=999 => Ok(3),
        _ => Err(Error::InvalidResponse),
    }
}
fn discard_reason(session: &mut Session<'_>) -> Result<(), Error> {
    let size = number(&session.exact(4)?) as usize;
    if size > MAX_NAME {
        return Err(Error::ByteLimit);
    }
    session.exact(size)?;
    Ok(())
}
fn safe_title(bytes: &[u8]) -> String {
    let mut title = String::new();
    for ch in String::from_utf8_lossy(bytes).chars() {
        let ch = if ch.is_control()
            || matches!(ch, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        {
            '\u{fffd}'
        } else {
            ch
        };
        if title.len() + ch.len_utf8() > 480 {
            title.push_str(" [truncated]");
            break;
        }
        title.push(ch);
    }
    if title.is_empty() {
        "(empty desktop title)".into()
    } else {
        title
    }
}
fn pixel_format(init: &[u8]) -> Result<String, Error> {
    let (bits, depth, endian, true_color) = (init[4], init[5], init[6], init[7]);
    if ![8, 16, 32].contains(&bits) || depth == 0 || depth > bits || endian > 1 || true_color > 1 {
        return Err(Error::InvalidResponse);
    }
    let mut description = format!(
        "{bits} bits per pixel; depth {depth}; {}; {}",
        if endian == 1 {
            "big endian"
        } else {
            "little endian"
        },
        if true_color == 1 {
            "true color"
        } else {
            "indexed color"
        }
    );
    if true_color == 1 {
        let mut used = 0u64;
        let mut color_depth = 0;
        for index in 0..3 {
            let maximum = u64::from(short(&init[8 + index * 2..]));
            let shift = u32::from(init[14 + index]);
            if maximum == 0 || maximum & (maximum + 1) != 0 || shift >= u32::from(bits) {
                return Err(Error::InvalidResponse);
            }
            let mask = maximum << shift;
            if mask >= (1u64 << bits) || mask & used != 0 {
                return Err(Error::InvalidResponse);
            }
            used |= mask;
            color_depth += maximum.count_ones();
        }
        if color_depth > u32::from(depth) {
            return Err(Error::InvalidResponse);
        }
        description.push_str(&format!(
            "; RGB maxima {}/{}/{}; shifts {}/{}/{}",
            short(&init[8..]),
            short(&init[10..]),
            short(&init[12..]),
            init[14],
            init[15],
            init[16]
        ));
    }
    Ok(description)
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = crate::native_wire::failed(ID, TITLE, Error::InvalidResponse);
    row.evidence = "One pinned bounded RFB 3.3/3.7/3.8 exchange selects only an advertised None security type and sends shared ClientInit. A complete bounded ServerInit and desktop name are required for observed metadata. The title is untrusted server text, sanitized and display-limited; it does not establish product, OS, identity, trust, general authentication policy or vulnerability status. No credentials, authentication challenge response, framebuffer request, clipboard or input is sent; configured outer TLS is preserved without plaintext fallback. Inner TLS/VeNCrypt and authentication profiles remain unassessed".into();
    let result = (|| {
        if !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), &mut active)?;
        let version = negotiated_version(&session.exact(12)?)?;
        row.details.insert(
            "Negotiated RFB version".into(),
            vec![format!("3.{version}")],
        );
        session.send(format!("RFB 003.{version:03}\n").as_bytes())?;
        let types = if version == 3 {
            let kind = number(&session.exact(4)?);
            if kind == 0 {
                discard_reason(&mut session)?;
                return Ok("Server refused initialization; untrusted reason discarded");
            }
            if ![1, 2].contains(&kind) {
                return Err(Error::InvalidResponse);
            }
            vec![kind as u8]
        } else {
            let count = usize::from(session.exact(1)?[0]);
            if count == 0 {
                discard_reason(&mut session)?;
                return Ok("Server refused initialization; untrusted reason discarded");
            }
            if count > 64 {
                return Err(Error::ByteLimit);
            }
            session.exact(count)?
        };
        let mut unique = BTreeSet::new();
        if types.iter().any(|kind| *kind == 0 || !unique.insert(*kind)) {
            return Err(Error::InvalidResponse);
        }
        row.details.insert(
            "Security type advertisements".into(),
            types.iter().map(u8::to_string).collect(),
        );
        if !types.contains(&1) {
            return Ok(
                "Authentication or an unsupported security envelope is required; no selector, credential or ClientInit sent",
            );
        }
        if version != 3 {
            session.send(&[1])?;
            // None in 3.7 has no SecurityResult; 3.8 requires it.
            if version == 8 {
                match number(&session.exact(4)?) {
                    0 => (),
                    1 => {
                        discard_reason(&mut session)?;
                        return Ok("Advertised None was rejected; untrusted reason discarded");
                    }
                    _ => return Err(Error::InvalidResponse),
                }
            }
        }
        session.send(&[1])?; // Shared access preserves existing viewers.
        let init = session.exact(24)?;
        let (width, height) = (short(&init[..2]), short(&init[2..4]));
        if width == 0 || height == 0 {
            return Err(Error::InvalidResponse);
        }
        let format = pixel_format(&init)?;
        let size = number(&init[20..24]) as usize;
        if size > MAX_NAME {
            return Err(Error::ByteLimit);
        }
        let name = session.exact(size)?;
        row.details.insert(
            "Desktop title (untrusted, sanitized)".into(),
            vec![safe_title(&name)],
        );
        row.details.insert(
            "Framebuffer dimensions".into(),
            vec![format!("{width} x {height}")],
        );
        row.details
            .insert("Pixel format advertisement".into(), vec![format]);
        row.details.insert(
            "Desktop title wire size".into(),
            vec![format!("{size} bytes")],
        );
        row.status = "observed".into();
        Ok("Shared ServerInit received using advertised None; no pixels requested")
    })();
    row.details.insert(
        "Assessment".into(),
        vec![match result {
            Ok(message) => message.into(),
            Err(error) => error.reason().into(),
        }],
    );
    vec![row]
}

#[cfg(test)]
#[path = "native_vnc_title_tests.rs"]
mod tests;
