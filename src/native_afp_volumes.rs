// SPDX-License-Identifier: AGPL-3.0-only
//! Explicitly opted-in guest volume-name metadata; no volume or file is opened.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeSet, io::Read, time::Duration};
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
    let length = u32::from_be_bytes(header[8..12].try_into().unwrap()) as usize;
    if header[..2] != [1, command]
        || header[2..4] != id.to_be_bytes()
        || header[12..] != [0; 4]
        || length > 8192
    {
        return Err(Error::InvalidResponse);
    }
    Ok((
        i32::from_be_bytes(header[4..8].try_into().unwrap()),
        session.exact(length)?,
    ))
}
fn volumes(bytes: &[u8]) -> Result<Vec<String>, Error> {
    if bytes.len() < 5 || bytes[4] > 64 {
        return Err(Error::InvalidResponse);
    }
    let mut at = 5;
    let mut names = BTreeSet::new();
    let mut identities = BTreeSet::new();
    for _ in 0..bytes[4] {
        let flags = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        let length = usize::from(*bytes.get(at + 1).ok_or(Error::InvalidResponse)?);
        at += 2;
        if flags & !0x81 != 0 || length == 0 || length > 160 {
            return Err(Error::InvalidResponse);
        }
        let end = at + length;
        let name = crate::native_afp::macroman(bytes.get(at..end).ok_or(Error::InvalidResponse)?)?;
        if !identities.insert(name.clone())
            || !names.insert(format!(
                "{name}: password-protected advertisement {}",
                flags & 0x80 != 0
            ))
        {
            return Err(Error::InvalidResponse);
        }
        at = end;
    }
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(names.into_iter().take(16).collect())
}
pub fn run(
    endpoint: Endpoint<'_>,
    status: &ResultRow,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row = crate::native_wire::failed(
        "native-afp-volumes",
        "Explicit AFP guest volume-name advertisements",
        Error::InvalidResponse,
    );
    let supported = status.status == "observed"
        && status.id == "native-afp-server-info"
        && status
            .details
            .get("User authentication module advertisements")
            .is_some_and(|uams| {
                uams.iter()
                    .any(|s| s.eq_ignore_ascii_case("No User Authent"))
            });
    let version = ["AFP3.3", "AFP3.2", "AFP3.1"].into_iter().find(|v| {
        status
            .details
            .get("AFP version advertisements")
            .is_some_and(|versions| versions.iter().any(|s| s == v))
    });
    if !supported || version.is_none() {
        row.evidence="Not assessed: the current selected status did not advertise both a supported AFP version and No User Authent. No DSI session or anonymous login attempted".into();
        return row;
    }
    let result = (|| {
        let mut random = [0; 2];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut random))
            .map_err(|_| Error::Crypto)?;
        let mut id = u16::from_be_bytes(random);
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&frame(4, id, &[1, 4, 0, 0, 4, 0]))?;
        let (code, options) = reply(&mut session, 4, id)?;
        if code != 0
            || options.len() != 6
            || options[..2] != [0, 4]
            || u32::from_be_bytes(options[2..6].try_into().unwrap()) < 1024
        {
            return Err(Error::InvalidResponse);
        }
        id = id.wrapping_add(1);
        let version = version.unwrap();
        let mut login = vec![18, version.len() as u8];
        login.extend(version.as_bytes());
        // Pascal UAM string: the length is the full 15-byte name, matching the
        // reference FPLogin "Bs1" encoding; a 14-byte prefix is truncated.
        login.push(b"No User Authent".len() as u8);
        login.extend(b"No User Authent");
        session.send(&frame(2, id, &login))?;
        let (code, body) = reply(&mut session, 2, id)?;
        if code != 0 || !body.is_empty() {
            row.details
                .insert("Guest login code".into(), vec![code.to_string()]);
            return Err(Error::InvalidResponse);
        }
        row.details.insert("Guest session assessment".into(),vec!["Explicit opted-in guest login accepted; volume/file authorization remains unassessed".into()]);
        let mut healthy = true;
        id = id.wrapping_add(1);
        let metadata = (|| {
            if let Err(error) = session.send(&frame(2, id, &[16, 0])) {
                healthy = false;
                return Err(error);
            }
            let response = reply(&mut session, 2, id);
            let (code, body) = match response {
                Ok(value) => value,
                Err(error) => {
                    healthy = false;
                    return Err(error);
                }
            };
            if code != 0 {
                return Err(Error::InvalidResponse);
            }
            volumes(&body)
        })();
        match metadata {
            Ok(names) => {
                row.status = "observed".into();
                row.details.insert(
                    "Returned guest-visible volume-name advertisements".into(),
                    names,
                );
            }
            Err(error) => {
                row.details.insert(
                    "Volume-name coverage".into(),
                    vec![format!("Not assessed: {}", error.reason())],
                );
            }
        }
        id = id.wrapping_add(1);
        let logout = if healthy {
            session.send(&frame(2, id, &[20, 0])).and_then(|()| {
                let (code, body) = reply(&mut session, 2, id)?;
                if code != 0 || !body.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                Ok(())
            })
        } else {
            Err(Error::InvalidResponse)
        };
        if logout.is_ok() {
            id = id.wrapping_add(1);
            let closed = session.send(&frame(1, id, &[])).is_ok();
            row.details.insert(
                "Cleanup assessment".into(),
                vec![format!(
                    "AFP logout acknowledged; DSI close {} (no reply is defined); transport closed",
                    if closed { "sent" } else { "not sent" }
                )],
            );
        } else {
            row.details.insert("Cleanup assessment".into(),vec!["Logout unacknowledged or unsafe after incomplete framing; transport closed, peer cleanup remains unassessed".into()]);
        }
        Ok(())
    })();
    row.evidence=match result{Ok(())=>"Explicit scan opt-in and a current supported selected status advertisement gate one pinned DSI session and one No User Authent guest login, without a username/password or stored credential. Only FPGetSrvrParms volume names/flags are requested; server-time and identifiers are discarded. Typed bounded replies require matching command/ID, complete lengths and numeric result codes. At most64 volume advertisements and first16 names are accepted; denial/truncation never becomes an empty or secure result. Logout is acknowledged when possible and DSI close/transport closure are explicit. No volume mount/open, permission query, file/directory access, writes, data fork, returned address or named-user login occurs; names and password flags are not effective access, installed OS or vulnerability proof".into(),Err(error)=>format!("Opted-in AFP guest metadata not assessed: {}; no named-user authentication, volume or file request occurred",error.reason())};
    row
}
#[cfg(test)]
#[path = "native_afp_volumes_tests.rs"]
mod tests;
