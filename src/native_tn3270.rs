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
        0x4d => '(',
        0x5d => ')',
        0x4b => '.',
        0x60 => '-',
        0x6d => '_',
        0x5c => '*',
        0x61 => '/',
        0x7e => '=',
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
pub(crate) struct Display {
    pub(crate) lines: Vec<String>,
    fields: usize,
    hidden: usize,
    replaced: usize,
    pub(crate) writable: Vec<(usize, usize, bool)>,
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
    let positions = fields.keys().copied().collect::<Vec<_>>();
    let writable = positions
        .iter()
        .enumerate()
        .filter_map(|(index, pos)| {
            let attr = fields[pos];
            let next = positions[(index + 1) % positions.len()];
            (attr & 0x20 == 0).then_some((
                (pos + 1) % CELLS,
                (next + CELLS - pos - 1) % CELLS,
                attr & 12 == 12,
            ))
        })
        .collect();
    Ok(Display {
        writable,
        lines,
        fields: fields.len(),
        hidden: hidden_count,
        replaced,
    })
}
pub(crate) fn initial_display(session: &mut Session<'_>) -> Result<Display, Error> {
    session.send(&[
        255, 251, 24, 255, 251, 0, 255, 253, 0, 255, 251, 25, 255, 253, 25,
    ])?;
    let mut accepted = BTreeSet::new();
    let mut refused = BTreeSet::new();
    let mut terminal_sent = false;
    let mut bytes = Vec::new();
    let mut negotiations = 0;
    for _ in 0..10000 {
        match event(session)? {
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
                return Ok(projection);
            }
            Event::Command => {}
        }
    }
    Err(Error::ByteLimit)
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
    let projection = initial_display(&mut session)?;
    Ok(ResultRow {id:"native-tn3270-initial-screen".into(),title:"TN3270 initial display projection".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([
                    ("Terminal profile".into(),vec!["IBM-3278-2; 24 rows by 80 columns; classic TN3270".into()]),
                    ("Visible initial screen".into(),projection.lines),
                    ("Projection limits".into(),vec![format!("{} fields; {} non-display cells suppressed; {} visible code-page-dependent characters replaced with ?",projection.fields,projection.hidden,projection.replaced)])
                ]),evidence:"Complete BINARY/END-OF-RECORD negotiation in both directions, terminal-type SEND/IS and one complete initial Erase/Write record. Only classic SBA, SF, IC and RA orders and invariant Latin EBCDIC characters are supported. Non-display fields are suppressed across buffer wrap; unknown orders, partial records and extended profiles remain unassessed. This is a display advertisement, not verified mainframe identity, account access or vulnerability proof. No TN3270E device/LU allocation, terminal keystroke, Enter/PF/AID, login, read-buffer reply, structured-field query, session command or returned-target connection is sent; closing the socket ends this display connection".into(),recommendation:"Review whether the initial unauthenticated display discloses intended information; validate terminal access policy separately".into()})
}
fn encode(text: &str) -> Result<Vec<u8>, Error> {
    text.bytes()
        .map(|byte| {
            Ok(match byte {
                b' ' => 0x40,
                b'A'..=b'I' => byte - b'A' + 0xc1,
                b'J'..=b'R' => byte - b'J' + 0xd1,
                b'S'..=b'Z' => byte - b'S' + 0xe2,
                b'a'..=b'i' => byte - b'a' + 0x81,
                b'j'..=b'r' => byte - b'j' + 0x91,
                b's'..=b'z' => byte - b's' + 0xa2,
                b'0'..=b'9' => byte - b'0' + 0xf0,
                b'(' => 0x4d,
                b')' => 0x5d,
                b'.' => 0x4b,
                b'-' => 0x60,
                b'_' => 0x6d,
                b'*' => 0x5c,
                b'/' => 0x61,
                b'=' => 0x7e,
                b'@' => 0x7c,
                b'#' => 0x7b,
                b'$' => 0x5b,
                _ => return Err(Error::InvalidResponse),
            })
        })
        .collect()
}
fn record(session: &mut Session<'_>) -> Result<Display, Error> {
    let mut bytes = Vec::new();
    for _ in 0..10000 {
        match event(session)? {
            Event::Data(byte) => {
                if bytes.len() == 8192 {
                    return Err(Error::ByteLimit);
                }
                bytes.push(byte);
            }
            Event::EndOfRecord => return display(&bytes),
            Event::Command => (),
            _ => return Err(Error::InvalidResponse),
        }
    }
    Err(Error::ByteLimit)
}
pub(crate) fn input(session: &mut Session<'_>, values: &[(usize, &str)]) -> Result<Display, Error> {
    let mut bytes = vec![0x7d, 0, 0];
    for (at, text) in values {
        if *at >= CELLS || at + text.len() >= CELLS {
            return Err(Error::InvalidResponse);
        }
        let end = at + text.len();
        bytes[1..3].copy_from_slice(&(end as u16).to_be_bytes());
        bytes.push(0x11);
        bytes.extend((*at as u16).to_be_bytes());
        bytes.extend(encode(text)?);
    }
    // Telnet quote any IAC in data before the EOR command.
    let mut wire = Vec::new();
    for byte in bytes {
        wire.push(byte);
        if byte == 255 {
            wire.push(255);
        }
    }
    wire.extend([255, 239]);
    session.send(&wire)?;
    record(session)
}
fn cleared(session: &mut Session<'_>) -> Result<Display, Error> {
    session.send(&[0x6d, 255, 239])?;
    record(session)
}
/// Opt-in fixed CEMT INQUIRE inventory using the existing strict terminal profile.
pub fn cics_inventory(
    endpoint: Endpoint<'_>,
    credentials: Option<(&str, &str)>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    if let Some((user, password)) = credentials {
        if user.is_empty() || password.is_empty() || user.len() > 8 || password.len() > 64 {
            return Err(Error::InvalidResponse);
        }
        encode(user)?;
        encode(password)?;
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let screen = initial_display(&mut session)?;
    let mut details = BTreeMap::new();
    let mut observed = false;
    let exchange = (|| {
        if !screen.lines.join(" ").to_ascii_uppercase().contains("CICS") {
            let at = screen
                .writable
                .iter()
                .find(|(_, _, hidden)| !hidden)
                .map(|(at, _, _)| *at)
                .ok_or(Error::InvalidResponse)?;
            input(&mut session, &[(at, "CICS")])?;
        }
        if let Some((user, password)) = credentials {
            cleared(&mut session)?;
            let screen = input(&mut session, &[(0, "CESN")])?;
            let user_field = screen
                .writable
                .iter()
                .find(|(_, length, hidden)| !hidden && *length >= user.len())
                .ok_or(Error::InvalidResponse)?;
            let pass_field = screen
                .writable
                .iter()
                .find(|(_, length, hidden)| *hidden && *length >= password.len())
                .ok_or(Error::InvalidResponse)?;
            let signed_in = input(
                &mut session,
                &[(user_field.0, user), (pass_field.0, password)],
            )?;
            if !signed_in.lines.join(" ").contains("DFHCE3549") {
                details.insert(
                    "Authentication".into(),
                    vec![
                        "Explicit sign-on not confirmed; no credential retry or CEMT follows"
                            .into(),
                    ],
                );
                return Ok(());
            }
            details.insert(
                "Authentication".into(),
                vec!["Single explicit CESN sign-on confirmed by DFHCE3549".into()],
            );
        }
        for command in [
            "CEMT INQUIRE SYSTEM",
            "CEMT INQUIRE DSNAME",
            "CEMT INQUIRE LIBRARY",
            "CEMT INQUIRE TASK",
            "CEMT INQUIRE TRANSACTION(*)",
            "CEMT INQUIRE PROGRAM(*)",
        ] {
            // PF3 leaves the preceding inquiry; CLEAR selects a fresh transaction.
            session.send(&[0xf3, 0, 0, 255, 239])?;
            record(&mut session)?;
            cleared(&mut session)?;
            let mut page = input(&mut session, &[(0, command)])?;
            let mut values = Vec::new();
            for index in 0..4 {
                let text = page.lines.join(" ");
                if text.contains("NOT AUTHORIZED") || text.contains("DFHAC2002") {
                    values.push("CEMT access denied".into());
                    break;
                }
                // Display projection suppresses nondisplay fields. Only CEMT
                // named inventory attributes are retained, never a whole panel.
                for name in [
                    "Oslevel",
                    "Cicstslevel",
                    "Dfltuser",
                    "Db2conn",
                    "Mqconn",
                    "SYSID",
                    "APPLID",
                    "Dsn",
                    "Dsname",
                    "Use",
                    "Userid",
                    "Tra",
                    "Pro",
                    "Prog",
                ] {
                    let marker = format!("{name}(");
                    for rest in text.split(&marker).skip(1).take(32) {
                        if let Some((value, _)) = rest.split_once(')')
                            && value.len() <= 128
                            && !value.contains('?')
                        {
                            let mut value = value.trim().to_owned();
                            if let Some((user, password)) = credentials {
                                value = value
                                    .replace(password, "[redacted]")
                                    .replace(user, "[redacted]");
                            }
                            let field = format!("{name}: {value}");
                            if values.len() < 96 && !values.contains(&field) {
                                values.push(field);
                                observed = true;
                            }
                        }
                    }
                }
                if !text.contains('+') {
                    break;
                }
                if index == 3 {
                    values
                        .push("Pagination stopped at four screens; inventory is truncated".into());
                    break;
                }
                session.send(&[0x7b, 0, 0, 255, 239])?;
                page = record(&mut session)?;
            }
            if values.is_empty() {
                values.push("No supported inventory attributes observed".into());
            }
            details.insert(command.into(), values);
        }
        Ok::<(), Error>(())
    })();
    if let Err(error) = exchange {
        details.insert(
            "Remaining inventory".into(),
            vec![format!("Not assessed: {}; session closes", error.reason())],
        );
    }
    Ok(ResultRow { id:"native-cics-inventory".into(), title:"CICS configured CEMT read-only inventory".into(),
        status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"Explicit opt-in classic TN3270 CICS session: fixed CICS/CESN routing when needed, optional one supplied sign-on and only CEMT INQUIRE SYSTEM/DSNAME/LIBRARY/TASK/TRANSACTION(*)/PROGRAM(*) metadata. At most four display pages per inquiry under one deadline; protected/nondisplay fields and credential echoes are suppressed. No CEMT SET/PERFORM, program execution, dataset/file operations, password guesses or returned peers. Advertised region/version/resource metadata is not installed patch or effective access proof".into(),
        recommendation:"Review authorized CICS region and transaction metadata access and verify maintenance independently".into() })
}

#[cfg(test)]
#[path = "native_tn3270_tests.rs"]
mod tests;
