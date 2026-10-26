// SPDX-License-Identifier: AGPL-3.0-only
//! Classic IBM-3278-2 initial display only; no AID, keystroke or read reply.
use crate::{
    native_telnet::{Event, event},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const CELLS: usize = 24 * 80;
fn six(byte: u8) -> Result<usize, Error> {
    if matches!(byte,0x40|0xc1..=0xc9|0x4a..=0x4f|0xd0..=0xd9|0x5a..=0x5f|0xe0..=0xe9|0x6a..=0x6f|0xf0..=0xf9|0x7a..=0x7f)
    {
        Ok(usize::from(byte & 63))
    } else {
        Err(Error::InvalidResponse)
    }
}
fn address(bytes: &[u8]) -> Result<usize, Error> {
    if bytes.len() != 2 {
        return Err(Error::InvalidResponse);
    }
    let value = if bytes[0] & 0xc0 == 0 {
        (usize::from(bytes[0]) << 8) | usize::from(bytes[1])
    } else {
        (six(bytes[0])? << 6) | six(bytes[1])?
    };
    if value < CELLS {
        Ok(value)
    } else {
        Err(Error::InvalidResponse)
    }
}
fn character(byte: u8) -> char {
    // Only the invariant Latin EBCDIC subset is rendered. National/code-page
    // punctuation is replaced rather than claiming an unnegotiated code page.
    match byte {
        0x00 | 0x40 => ' ',
        0x81..=0x89 => char::from(b'a' + (byte - 0x81)),
        0x91..=0x99 => char::from(b'j' + (byte - 0x91)),
        0xa2..=0xa9 => char::from(b's' + (byte - 0xa2)),
        0xc1..=0xc9 => char::from(b'A' + (byte - 0xc1)),
        0xd1..=0xd9 => char::from(b'J' + (byte - 0xd1)),
        0xe2..=0xe9 => char::from(b'S' + (byte - 0xe2)),
        0xf0..=0xf9 => char::from(b'0' + (byte - 0xf0)),
        _ => '?',
    }
}
#[derive(Debug)]
struct Display {
    lines: Vec<String>,
    fields: usize,
    hidden: usize,
    replaced: usize,
}
fn display(bytes: &[u8]) -> Result<Display, Error> {
    if bytes.len() < 2 || bytes.len() > 8192 || !matches!(bytes[0], 0xf5 | 0x7e) {
        return Err(Error::InvalidResponse);
    }
    // WCC/field attributes carry flags, not buffer addresses. Their high bits
    // must not be validated using the separate six-bit address alphabet.
    let mut cells = [0u8; CELLS];
    let mut fields = BTreeMap::new();
    let mut at = 2;
    let mut cursor = 0;
    while at < bytes.len() {
        let byte = bytes[at];
        at += 1;
        match byte {
            0x11 => {
                cursor = address(bytes.get(at..at + 2).ok_or(Error::InvalidResponse)?)?;
                at += 2;
            }
            0x1d => {
                let attribute = *bytes.get(at).ok_or(Error::InvalidResponse)?;
                at += 1;
                fields.insert(cursor, attribute);
                cells[cursor] = 0;
                cursor = (cursor + 1) % CELLS;
            }
            0x13 => {}
            0x3c => {
                let end = address(bytes.get(at..at + 2).ok_or(Error::InvalidResponse)?)?;
                let repeat = *bytes.get(at + 2).ok_or(Error::InvalidResponse)?;
                at += 3;
                if repeat < 0x40 && repeat != 0 {
                    return Err(Error::InvalidResponse);
                }
                // Repeat-to-address excludes its endpoint, and can wrap.
                let count = if end == cursor {
                    CELLS
                } else {
                    (end + CELLS - cursor) % CELLS
                };
                for _ in 0..count {
                    fields.remove(&cursor);
                    cells[cursor] = repeat;
                    cursor = (cursor + 1) % CELLS;
                }
            }
            0 => {
                fields.remove(&cursor);
                cells[cursor] = 0;
                cursor = (cursor + 1) % CELLS;
            }
            0x01..=0x3f => return Err(Error::InvalidResponse),
            _ => {
                fields.remove(&cursor);
                cells[cursor] = byte;
                cursor = (cursor + 1) % CELLS;
            }
        }
    }
    // Field attributes govern until the next attribute, including across buffer
    // wrap. Never render a non-display field, even when its attribute is last.
    let mut hidden = fields
        .last_key_value()
        .is_some_and(|(_, attr)| attr & 12 == 12);
    let mut hidden_count = 0;
    let mut replaced = 0;
    let mut output = vec![' '; CELLS];
    for index in 0..CELLS {
        if let Some(attribute) = fields.get(&index) {
            hidden = attribute & 12 == 12;
            continue;
        }
        if hidden {
            hidden_count += 1;
            continue;
        }
        let c = character(cells[index]);
        if c == '?' {
            replaced += 1;
        }
        output[index] = c;
    }
    let lines = output
        .chunks_exact(80)
        .enumerate()
        .filter_map(|(row, cells)| {
            let text = cells.iter().collect::<String>();
            (!text.trim().is_empty()).then(|| format!("Row {:02}: {}", row + 1, text.trim_end()))
        })
        .collect();
    Ok(Display {
        lines,
        fields: fields.len(),
        hidden: hidden_count,
        replaced,
    })
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&[
        255, 251, 24, 255, 251, 0, 255, 253, 0, 255, 251, 25, 255, 253, 25,
    ])?;
    let mut accepted = BTreeSet::new();
    let mut refused = BTreeSet::new();
    let mut terminal_sent = false;
    let mut bytes = Vec::new();
    let mut negotiations = 0;
    for _ in 0..10000 {
        match event(&mut session)? {
            Event::Negotiation { command, option } => {
                negotiations += 1;
                if negotiations > 64 {
                    return Err(Error::ByteLimit);
                }
                match (command, option) {
                    (253, 0 | 24 | 25) | (251, 0 | 25) => {
                        accepted.insert((command, option));
                    }
                    (252 | 254, 0 | 24 | 25) => return Err(Error::InvalidResponse),
                    (251, _) if refused.insert((command, option)) => {
                        session.send(&[255, 254, option])?
                    }
                    (253, _) if refused.insert((command, option)) => {
                        session.send(&[255, 252, option])?
                    }
                    _ => {}
                }
            }
            Event::Subnegotiation {
                option: 24,
                bytes: request,
            } => {
                if request != [1] || terminal_sent || !accepted.contains(&(253, 24)) {
                    return Err(Error::InvalidResponse);
                }
                session.send(b"\xff\xfa\x18\x00IBM-3278-2\xff\xf0")?;
                terminal_sent = true;
            }
            Event::Subnegotiation { .. } => return Err(Error::InvalidResponse),
            Event::Data(byte) => {
                if !terminal_sent
                    || [(253, 0), (251, 0), (253, 25), (251, 25)]
                        .iter()
                        .any(|key| !accepted.contains(key))
                {
                    return Err(Error::InvalidResponse);
                }
                if bytes.len() == 8192 {
                    return Err(Error::ByteLimit);
                }
                bytes.push(byte);
            }
            Event::EndOfRecord => {
                if !terminal_sent {
                    return Err(Error::InvalidResponse);
                }
                let projection = display(&bytes)?;
                return Ok(ResultRow {id:"native-tn3270-initial-screen".into(),title:"TN3270 initial display projection".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([
                    ("Terminal profile".into(),vec!["IBM-3278-2; 24 rows by 80 columns; classic TN3270".into()]),
                    ("Visible initial screen".into(),projection.lines),
                    ("Projection limits".into(),vec![format!("{} fields; {} non-display cells suppressed; {} visible code-page-dependent characters replaced with ?",projection.fields,projection.hidden,projection.replaced)])
                ]),evidence:"Complete BINARY/END-OF-RECORD negotiation in both directions, terminal-type SEND/IS and one complete initial Erase/Write record. Only classic SBA, SF, IC and RA orders and invariant Latin EBCDIC characters are supported. Non-display fields are suppressed across buffer wrap; unknown orders, partial records and extended profiles remain unassessed. This is a display advertisement, not verified mainframe identity, account access or vulnerability proof. No TN3270E device/LU allocation, terminal keystroke, Enter/PF/AID, login, read-buffer reply, structured-field query, session command or returned-target connection is sent; closing the socket ends this display connection".into(),recommendation:"Review whether the initial unauthenticated display discloses intended information; validate terminal access policy separately".into()});
            }
            Event::Command => {}
        }
    }
    Err(Error::ByteLimit)
}
#[cfg(test)]
#[path = "native_tn3270_tests.rs"]
mod tests;
