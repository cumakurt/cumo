// SPDX-License-Identifier: AGPL-3.0-only
//! One explicitly gated, credential-free AFP guest root listing; names and types only.
//!
//! The path intentionally stops at the root of a single advertised volume. It
//! never recurses, never opens a fork and never retains identifiers, owners,
//! sizes, timestamps, permissions or paths beyond that volume.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{io::Read, time::Duration};

const ID: &str = "native-afp-ls";
const TITLE: &str = "AFP guest volume-root listing advertisements";
const RECOMMENDATION: &str = "Restrict guest AFP volume access and review directory-name exposure; independently validate authentication and volume authorization. Returned names and types are untrusted advertisements, not proof of file access.";
const SUPPORTED_VERSIONS: [&str; 3] = ["AFP3.3", "AFP3.2", "AFP3.1"];
const GUEST_UAM: &str = "No User Authent";

const DSI_OPEN_SESSION: u8 = 4;
const DSI_COMMAND: u8 = 2;
const DSI_CLOSE_SESSION: u8 = 1;
const AFP_LOGIN: u8 = 18;
const AFP_GET_SERVER_PARMS: u8 = 16;
const AFP_OPEN_VOLUME: u8 = 24;
const AFP_CLOSE_VOLUME: u8 = 2;
const AFP_LOGOUT: u8 = 20;
const AFP_ENUMERATE_EXT2: u8 = 68;

/// `VOLPBIT_VID`: the only volume field requested from FPOpenVol.
const VOLUME_ID_BITMAP: u16 = 1 << 5;
/// `FILPBIT_PDINFO`/`DIRPBIT_PDINFO`: the UTF-8 name block and directory/file
/// parameter type. No size, date, owner, group, permission or node identifier
/// bit is requested.
const NAME_PARAMETER_BITMAP: u16 = 1 << 13;
const ROOT_DIRECTORY_ID: u32 = 2;
const REQUEST_COUNT: u16 = 32;
const MAX_ENTRIES: usize = 32;
const MAX_REPLY: usize = 8192;
const MAX_NAME: usize = 255;
const MAX_VOLUME_NAME: usize = 160;
const PATH_TYPE_UTF8: u8 = 3;
const NAME_HINT: u32 = 0x0800_0103;

const OBSERVED_EVIDENCE: &str = "Explicit caller opt-in gated one pinned DSI session and one No User Authent guest login on the current observed status advertisement. Only the first non-password volume advertisement was opened and only its root was enumerated once, requesting the UTF-8 ProDOS/name parameter and the directory/file type. At most 32 entries are retained as name and type. No file content, data or resource fork, owner, group, volume or node identifier, size, timestamp, permission, extended attribute, alternate path, recursion, subdirectory, write, delete, rename or returned-target connection was requested or retained. Names and types are untrusted server advertisements, not proof of access control, authorization or installed OS; denial, truncation and unsupported encodings remain explicit. Logout is acknowledged when possible and DSI close/transport closure are recorded.";

const GATE_EVIDENCE: &str = "Not assessed: the current selected AFP status advertisement did not establish both a supported AFP version and No User Authent, or the caller did not opt in. No DSI session, guest login, volume open, directory enumeration or file request was attempted; this outcome does not prove guest access is disabled or that the server is secure.";

fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}

fn frame(command: u8, id: u16, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0, command];
    packet.extend(id.to_be_bytes());
    packet.extend([0; 4]);
    packet.extend((body.len() as u32).to_be_bytes());
    packet.extend([0; 4]);
    packet.extend(body);
    packet
}

fn reply(session: &mut Session<'_>, command: u8, id: u16) -> Result<(i32, Vec<u8>), Error> {
    let header = session.exact(16)?;
    if header[..2] != [1, command] || header[2..4] != id.to_be_bytes() || header[12..] != [0; 4] {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_be_bytes(
        header[8..12]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ) as usize;
    if length > MAX_REPLY {
        return Err(Error::ByteLimit);
    }
    Ok((
        i32::from_be_bytes(
            header[4..8]
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ),
        session.exact(length)?,
    ))
}

fn send_step(session: &mut Session<'_>, healthy: &mut bool, bytes: &[u8]) -> Result<(), Error> {
    match session.send(bytes) {
        Ok(()) => Ok(()),
        Err(error) => {
            *healthy = false;
            Err(error)
        }
    }
}

fn reply_step(
    session: &mut Session<'_>,
    healthy: &mut bool,
    command: u8,
    id: u16,
) -> Result<(i32, Vec<u8>), Error> {
    match reply(session, command, id) {
        Ok(value) => Ok(value),
        Err(error) => {
            *healthy = false;
            Err(error)
        }
    }
}

fn open_session(session: &mut Session<'_>, healthy: &mut bool, id: u16) -> Result<(), Error> {
    send_step(
        session,
        healthy,
        &frame(DSI_OPEN_SESSION, id, &[1, 4, 0, 0, 4, 0]),
    )?;
    let (code, options) = reply_step(session, healthy, DSI_OPEN_SESSION, id)?;
    if code != 0 || options.len() != 6 || options[..2] != [0, 4] {
        return Err(Error::InvalidResponse);
    }
    let quantum = u32::from_be_bytes(
        options[2..6]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    if quantum < 1024 {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

struct Volume {
    name: Vec<u8>,
    password_protected: bool,
}

/// FPGetSrvrParms reply: a discarded server timestamp, a volume count and then
/// flag/length/name records. Names are retained as raw bytes so that FPOpenVol
/// receives exactly the advertised encoding.
fn volumes(bytes: &[u8]) -> Result<Vec<Volume>, Error> {
    if bytes.len() < 5 {
        return Err(Error::InvalidResponse);
    }
    let count = bytes[4] as usize;
    if count > 64 {
        return Err(Error::ByteLimit);
    }
    let mut at = 5;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let flags = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        let length = usize::from(*bytes.get(at + 1).ok_or(Error::InvalidResponse)?);
        at += 2;
        if flags & !0x81 != 0 || length == 0 || length > MAX_VOLUME_NAME {
            return Err(Error::InvalidResponse);
        }
        let end = at
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or(Error::InvalidResponse)?;
        let name = bytes[at..end].to_vec();
        if name.contains(&0) {
            return Err(Error::InvalidResponse);
        }
        values.push(Volume {
            name,
            password_protected: flags & 0x80 != 0,
        });
        at = end;
    }
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(values)
}

fn display_name(bytes: &[u8]) -> Result<String, Error> {
    if bytes.is_empty() || bytes.len() > MAX_VOLUME_NAME || bytes.contains(&0) {
        return Err(Error::InvalidResponse);
    }
    let value = match std::str::from_utf8(bytes) {
        Ok(value) if !value.chars().any(char::is_control) => value.to_owned(),
        _ => crate::native_afp::macroman(bytes)?,
    };
    let separator = char::from(92);
    if value.is_empty()
        || value.len() > MAX_VOLUME_NAME
        || value.chars().any(char::is_control)
        || value.contains('/')
        || value.contains(separator)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}

fn entry_name(bytes: &[u8]) -> Result<String, Error> {
    if bytes.is_empty() || bytes.len() > MAX_NAME {
        return Err(Error::InvalidResponse);
    }
    let name = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    let separator = char::from(92);
    if name.chars().any(char::is_control)
        || name.contains('/')
        || name.contains(separator)
        || name == "."
        || name == ".."
    {
        return Err(Error::InvalidResponse);
    }
    Ok(name.to_owned())
}

struct Entry {
    name: String,
    is_directory: bool,
}

/// FPEnumerateExt2 reply: echoed file and directory bitmaps, the returned entry
/// count and records whose four-byte header carries the entry length, type and
/// padding. Only the name block at the documented PDINFO offset is decoded.
fn entries(bytes: &[u8]) -> Result<Vec<Entry>, Error> {
    if bytes.len() < 6 {
        return Err(Error::InvalidResponse);
    }
    if word(bytes, 0)? != NAME_PARAMETER_BITMAP || word(bytes, 2)? != NAME_PARAMETER_BITMAP {
        return Err(Error::InvalidResponse);
    }
    let count = usize::from(word(bytes, 4)?);
    if count > MAX_ENTRIES {
        return Err(Error::ByteLimit);
    }
    let mut at = 6;
    let mut values = Vec::with_capacity(count);
    for _ in 0..count {
        let length = usize::from(word(bytes, at)?);
        if length < 10 || length % 2 != 0 {
            return Err(Error::InvalidResponse);
        }
        let end = at
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or(Error::InvalidResponse)?;
        let entry = &bytes[at..end];
        let flag = entry[2];
        if flag & !0x80 != 0 || entry[3] != 0 {
            return Err(Error::InvalidResponse);
        }
        let parameters = &entry[4..];
        if usize::from(word(parameters, 0)?) != 6 {
            return Err(Error::InvalidResponse);
        }
        let name_length = usize::from(word(parameters, 10)?);
        if name_length == 0 || name_length > MAX_NAME {
            return Err(Error::InvalidResponse);
        }
        let name_end = 12 + name_length;
        if name_end > parameters.len() {
            return Err(Error::InvalidResponse);
        }
        let padded = parameters.len() == name_end + 1 && parameters[name_end] == 0;
        if parameters.len() != name_end && !padded {
            return Err(Error::InvalidResponse);
        }
        values.push(Entry {
            name: entry_name(&parameters[12..name_end])?,
            is_directory: flag == 0x80,
        });
        at = end;
    }
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(values)
}

fn request_id() -> Result<u16, Error> {
    let mut bytes = [0; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Connection)?;
    Ok(u16::from_be_bytes(bytes))
}

/// Best-effort bounded cleanup. Failures are reported, never retried and never
/// converted into a claim that the peer released the session.
fn cleanup(session: &mut Session<'_>, id: &mut u16, opened: Option<u16>, healthy: bool) -> String {
    if !healthy {
        return "Not attempted after incomplete DSI framing; the transport was closed and peer cleanup remains unassessed".into();
    }
    let mut notes = Vec::new();
    if let Some(volume) = opened {
        *id = id.wrapping_add(1);
        let closed = session
            .send(&frame(
                DSI_COMMAND,
                *id,
                &[AFP_CLOSE_VOLUME, 0, (volume >> 8) as u8, volume as u8],
            ))
            .and_then(|()| {
                let (code, body) = reply(session, DSI_COMMAND, *id)?;
                if code != 0 || !body.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                Ok(())
            });
        notes.push(format!(
            "FPCloseVol {}",
            if closed.is_ok() {
                "acknowledged"
            } else {
                "not acknowledged"
            }
        ));
    }
    *id = id.wrapping_add(1);
    let logout = session
        .send(&frame(DSI_COMMAND, *id, &[AFP_LOGOUT]))
        .and_then(|()| {
            let (code, body) = reply(session, DSI_COMMAND, *id)?;
            if code != 0 || !body.is_empty() {
                return Err(Error::InvalidResponse);
            }
            Ok(())
        });
    notes.push(format!(
        "FP logout {}",
        if logout.is_ok() {
            "acknowledged"
        } else {
            "not acknowledged"
        }
    ));
    *id = id.wrapping_add(1);
    let sent = session.send(&frame(DSI_CLOSE_SESSION, *id, &[])).is_ok();
    notes.push(format!("DSI close session sent ({sent})"));
    notes.join("; ")
}

pub fn run(
    endpoint: Endpoint<'_>,
    status: &ResultRow,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row = crate::native_wire::failed(ID, TITLE, Error::InvalidResponse);
    row.recommendation = RECOMMENDATION.into();

    if !active() {
        row.evidence =
            "Not assessed: the scan was cancelled before any DSI session was opened; no network request was sent"
                .into();
        return row;
    }
    let version = SUPPORTED_VERSIONS.iter().copied().find(|version| {
        status
            .details
            .get("AFP version advertisements")
            .is_some_and(|values| values.iter().any(|value| value.as_str() == *version))
    });
    let guest = status
        .details
        .get("User authentication module advertisements")
        .is_some_and(|values| {
            values
                .iter()
                .any(|value| value.eq_ignore_ascii_case(GUEST_UAM))
        });
    let Some(version) = version else {
        row.evidence = GATE_EVIDENCE.into();
        return row;
    };
    if status.id != "native-afp-server-info" || status.status != "observed" || !guest {
        row.evidence = GATE_EVIDENCE.into();
        return row;
    }
    if endpoint.tls || !endpoint.is_unicast() {
        row.evidence = "Not assessed: the selected endpoint requires TLS or is not a unicast address, so no DSI session or guest listing was attempted".into();
        return row;
    }

    let mut id = match request_id() {
        Ok(id) => id,
        Err(error) => {
            row.evidence = format!(
                "AFP guest directory listing not assessed: {}. No network request was sent",
                error.reason()
            );
            return row;
        }
    };
    let mut session = match Session::connect(
        endpoint,
        crate::native_wire::deadline(timeout),
        active,
    ) {
        Ok(session) => session,
        Err(error) => {
            row.evidence = format!(
                "AFP guest directory listing not assessed: {}. No guest login, volume or file request occurred",
                error.reason()
            );
            return row;
        }
    };

    let mut healthy = true;
    let mut opened: Option<u16> = None;
    let metadata = (|| -> Result<(String, Vec<Entry>), Error> {
        if let Err(error) = open_session(&mut session, &mut healthy, id) {
            healthy = false;
            return Err(error);
        }
        id = id.wrapping_add(1);

        let mut login = vec![AFP_LOGIN, version.len() as u8];
        login.extend_from_slice(version.as_bytes());
        login.push(GUEST_UAM.len() as u8);
        login.extend_from_slice(GUEST_UAM.as_bytes());
        send_step(&mut session, &mut healthy, &frame(DSI_COMMAND, id, &login))?;
        let (code, body) = reply_step(&mut session, &mut healthy, DSI_COMMAND, id)?;
        if code != 0 || !body.is_empty() {
            row.details
                .insert("Guest login code".into(), vec![code.to_string()]);
            return Err(Error::InvalidResponse);
        }
        id = id.wrapping_add(1);

        send_step(
            &mut session,
            &mut healthy,
            &frame(DSI_COMMAND, id, &[AFP_GET_SERVER_PARMS]),
        )?;
        let (code, body) = reply_step(&mut session, &mut healthy, DSI_COMMAND, id)?;
        if code != 0 {
            row.details.insert(
                "Server parameter response code".into(),
                vec![code.to_string()],
            );
            return Err(Error::InvalidResponse);
        }
        let advertised = volumes(&body)?;
        let selected = match advertised.iter().find(|volume| !volume.password_protected) {
            Some(volume) => volume,
            None => {
                row.details.insert(
                    "Volume selection".into(),
                    vec!["No non-password volume advertisement was returned".into()],
                );
                return Err(Error::InvalidResponse);
            }
        };
        let display = display_name(&selected.name)?;

        id = id.wrapping_add(1);
        let mut open = vec![AFP_OPEN_VOLUME, 0];
        open.extend(VOLUME_ID_BITMAP.to_be_bytes());
        open.push(selected.name.len() as u8);
        open.extend_from_slice(&selected.name);
        if (selected.name.len() + 1) & 1 == 1 {
            open.push(0);
        }
        send_step(&mut session, &mut healthy, &frame(DSI_COMMAND, id, &open))?;
        let (code, body) = reply_step(&mut session, &mut healthy, DSI_COMMAND, id)?;
        let bitmap = if body.len() == 4 { word(&body, 0)? } else { 0 };
        let volume = if body.len() == 4 { word(&body, 2)? } else { 0 };
        if code != 0 || bitmap != VOLUME_ID_BITMAP || volume == 0 {
            row.details
                .insert("Open volume code".into(), vec![code.to_string()]);
            return Err(Error::InvalidResponse);
        }
        opened = Some(volume);

        id = id.wrapping_add(1);
        let mut enumerate = vec![AFP_ENUMERATE_EXT2, 0];
        enumerate.extend(volume.to_be_bytes());
        enumerate.extend(ROOT_DIRECTORY_ID.to_be_bytes());
        enumerate.extend(NAME_PARAMETER_BITMAP.to_be_bytes());
        enumerate.extend(NAME_PARAMETER_BITMAP.to_be_bytes());
        enumerate.extend(REQUEST_COUNT.to_be_bytes());
        enumerate.extend(1u32.to_be_bytes());
        enumerate.extend((MAX_REPLY as u32).to_be_bytes());
        enumerate.push(PATH_TYPE_UTF8);
        enumerate.extend(NAME_HINT.to_be_bytes());
        enumerate.extend(0u16.to_be_bytes());
        send_step(
            &mut session,
            &mut healthy,
            &frame(DSI_COMMAND, id, &enumerate),
        )?;
        let (code, body) = reply_step(&mut session, &mut healthy, DSI_COMMAND, id)?;
        if code != 0 {
            row.details
                .insert("Directory enumeration code".into(), vec![code.to_string()]);
            return Err(Error::InvalidResponse);
        }
        Ok((display, entries(&body)?))
    })();

    let cleanup = cleanup(&mut session, &mut id, opened, healthy);
    row.details
        .insert("Cleanup assessment".into(), vec![cleanup]);

    match metadata {
        Ok((display, entries)) => {
            row.status = "observed".into();
            row.severity = "info".into();
            row.evidence = OBSERVED_EVIDENCE.into();
            row.details
                .insert("Selected volume advertisement".into(), vec![display]);
            let mut values: Vec<String> = entries
                .iter()
                .map(|entry| {
                    format!(
                        "{} ({})",
                        entry.name,
                        if entry.is_directory {
                            "directory"
                        } else {
                            "file"
                        }
                    )
                })
                .collect();
            if values.is_empty() {
                values.push("No entries were returned in the bounded root listing".into());
            }
            row.details.insert("Directory entries".into(), values);
            row.details.insert(
                "Listing scope".into(),
                vec![
                    "Single selected volume root; one FPEnumerateExt2 request; names and directory/file type only; no recursion, subdirectory, fork, owner, identifier, size or timestamp retention".into(),
                ],
            );
        }
        Err(error) => {
            row.status = "not_assessed".into();
            row.evidence = format!(
                "AFP guest directory listing not assessed: {}. No file content, data or resource fork, owner, identifier, size, timestamp, permission or write operation was requested or retained; names and types from an unsuccessful exchange are discarded",
                error.reason()
            );
        }
    }
    row
}

#[cfg(test)]
#[path = "native_afp_ls_tests.rs"]
mod tests;
