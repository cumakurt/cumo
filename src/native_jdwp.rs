// SPDX-License-Identifier: AGPL-3.0-only
//! JDWP version and capability advertisements: no event registration, bytecode, method calls or VM state commands.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const GREETING: &[u8] = b"JDWP-Handshake";
fn integer(bytes: &[u8], cursor: &mut usize) -> Result<u32, Error> {
    let end = cursor
        .checked_add(4)
        .filter(|end| *end <= bytes.len())
        .ok_or(Error::InvalidResponse)?;
    let value = u32::from_be_bytes(
        bytes[*cursor..end]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    *cursor = end;
    Ok(value)
}
fn string(bytes: &[u8], cursor: &mut usize, multiline: bool) -> Result<String, Error> {
    let length = integer(bytes, cursor)? as usize;
    if length == 0 || length > 2048 {
        return Err(Error::ByteLimit);
    }
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .ok_or(Error::InvalidResponse)?;
    let value = std::str::from_utf8(&bytes[*cursor..end]).map_err(|_| Error::InvalidResponse)?;
    if value
        .chars()
        .any(|ch| ch.is_control() && !(multiline && matches!(ch, '\n' | '\r' | '\t')))
    {
        return Err(Error::InvalidResponse);
    }
    *cursor = end;
    Ok(value.into())
}
fn decode(body: &[u8]) -> Result<(BTreeMap<String, Vec<String>>, bool), Error> {
    let mut cursor = 0;
    let description = string(body, &mut cursor, true)?;
    let major = integer(body, &mut cursor)?;
    let minor = integer(body, &mut cursor)?;
    if major == 0 || major > 65535 || minor > 65535 {
        return Err(Error::InvalidResponse);
    }
    let version = string(body, &mut cursor, false)?;
    let name = string(body, &mut cursor, false)?;
    if cursor != body.len() || version.len() > 512 || name.len() > 512 {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::from([
        (
            "JDWP version advertisement".into(),
            vec![format!("{major}.{minor}")],
        ),
        ("VM version advertisement".into(), vec![version]),
        ("VM name advertisement".into(), vec![name]),
    ]);
    // Description may contain arbitrary VM/vendor content; retain only a length.
    details.insert(
        "Description assessment".into(),
        vec![format!(
            "Validated {} UTF-8 bytes; description content discarded",
            description.len()
        )],
    );
    Ok((details, major > 1 || minor >= 4))
}
fn reply(session: &mut Session<'_>, id: u32) -> Result<(u16, Vec<u8>), Error> {
    for _ in 0..9 {
        let header = session.exact(11)?;
        let length = u32::from_be_bytes(header[..4].try_into().map_err(|_| Error::InvalidResponse)?)
            as usize;
        if !(11..=8192).contains(&length) {
            return Err(Error::InvalidResponse);
        }
        let body = session.exact(length - 11)?;
        if header[8] == 0 {
            // A VM may send asynchronous composite events before a metadata reply.
            if header[9..] != [64, 100] || body.len() < 5 || body[0] > 2 {
                return Err(Error::InvalidResponse);
            }
            let events =
                u32::from_be_bytes(body[1..5].try_into().map_err(|_| Error::InvalidResponse)?);
            if events == 0 || events > 256 {
                return Err(Error::InvalidResponse);
            }
            continue;
        }
        if header[8] != 0x80 || header[4..8] != id.to_be_bytes() {
            return Err(Error::InvalidResponse);
        }
        return Ok((u16::from_be_bytes([header[9], header[10]]), body));
    }
    Err(Error::ByteLimit)
}

fn capabilities(session: &mut Session<'_>) -> Result<ResultRow, Error> {
    session.send(&[0, 0, 0, 11, 0, 0, 0, 2, 0, 1, 17])?;
    let (error, body) = reply(session, 2)?;
    let mut row = crate::native_wire::failed(
        "native-jdwp-capabilities",
        "JDWP VM capability advertisements",
        Error::InvalidResponse,
    );
    if error != 0 {
        row.details.insert(
            "Capabilities command error code".into(),
            vec![error.to_string()],
        );
        return Ok(row);
    }
    if body.len() != 32 || body.iter().any(|byte| *byte > 1) {
        return Err(Error::InvalidResponse);
    }
    let names = [
        "watch-field-modification",
        "watch-field-access",
        "get-bytecodes",
        "get-synthetic-attribute",
        "get-owned-monitor-info",
        "get-current-contended-monitor",
        "get-monitor-info",
        "redefine-classes",
        "add-method",
        "unrestrictedly-redefine-classes",
        "pop-frames",
        "use-instance-filters",
        "get-source-debug-extension",
        "request-vm-death-event",
        "set-default-stratum",
        "get-instance-info",
        "request-monitor-events",
        "get-monitor-frame-info",
        "use-source-name-filters",
        "get-constant-pool",
        "force-early-return",
    ];
    let mut yes = Vec::new();
    let mut no = Vec::new();
    for (name, value) in names.iter().zip(&body) {
        if *value == 1 {
            yes.push((*name).into());
        } else {
            no.push((*name).into());
        }
    }
    row.status = "observed".into();
    row.details = BTreeMap::from([
        ("Advertised supported capabilities".into(), yes),
        ("Advertised unsupported capabilities".into(), no),
        (
            "Uninterpreted trailing capability flags".into(),
            vec![format!(
                "11 reserved/future flags validated as booleans; {} set; meanings not inferred",
                body[21..].iter().filter(|value| **value == 1).count()
            )],
        ),
    ]);
    row.details.retain(|_, values| !values.is_empty());
    row.evidence = "One correlated VirtualMachine.CapabilitiesNew request follows the completed Version response on the same pinned JDWP connection and deadline. Exactly 32 boolean bytes are required; 21 defined capability advertisements are named and 11 future/reserved flags remain uninterpreted. Numeric command errors or malformed replies do not erase prior version evidence. No advertised operation is executed: no bytecode, object/thread/classpath access, event registration, class redefinition, method invocation, suspend/resume, exit or dispose command. Capability flags do not prove effective authorization, product/OS, patch state or a CVE. Attaching/detaching may affect the VM debug lifecycle; use intended debugger endpoints only".into();
    row.recommendation = "Restrict debugger access and independently review deployment/debug startup policy; capability advertisements are not an exploitation test".into();
    Ok(row)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    extra: &mut Vec<ResultRow>,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(GREETING)?;
    if session.exact(GREETING.len())? != GREETING {
        return Err(Error::InvalidResponse);
    }
    session.send(&[0, 0, 0, 11, 0, 0, 0, 1, 0, 1, 1])?;
    let (error, body) = reply(&mut session, 1)?;
    if error != 0 {
        let mut row = crate::native_wire::failed(
            "native-jdwp-version",
            "JDWP VM version advertisements",
            Error::InvalidResponse,
        );
        row.details
            .insert("Version command error code".into(), vec![error.to_string()]);
        return Ok(row);
    }
    let (details, supports_new) = decode(&body)?;
    let version = ResultRow{id:"native-jdwp-version".into(),title:"JDWP VM version advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned bounded exact JDWP handshake and correlated VirtualMachine.Version command. Up to eight bounded asynchronous composite event frames may precede the reply; event payloads and VM descriptions are discarded. Complete length-prefixed typed UTF-8 version/name fields are required. Identified TLS is preserved. These are unverified VM/protocol advertisements, not OS, patch-state, authorization or CVE proof. No bytecode/class injection, method invocation, object/thread/classpath inspection, event registration, credentials or explicit suspend/resume/exit/dispose operation was sent. Attaching/detaching a debugger can affect a VM's own startup/debug lifecycle; only assess intended debugger endpoints".into(),recommendation:"Restrict debugger listeners to intended administrators and verify deployment/debug startup policy".into()};
    if !supports_new {
        let mut row = crate::native_wire::failed(
            "native-jdwp-capabilities",
            "JDWP VM capability advertisements",
            Error::InvalidResponse,
        );
        row.details.insert(
            "Applicability".into(),
            vec![
                "Not assessed: advertised JDWP version predates 1.4; CapabilitiesNew was not sent"
                    .into(),
            ],
        );
        extra.push(row);
        return Ok(version);
    }
    extra.push(capabilities(&mut session).unwrap_or_else(|error| {
        crate::native_wire::failed(
            "native-jdwp-capabilities",
            "JDWP VM capability advertisements",
            error,
        )
    }));
    Ok(version)
}
#[cfg(test)]
#[path = "native_jdwp_tests.rs"]
mod tests;
