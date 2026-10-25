// SPDX-License-Identifier: AGPL-3.0-only
//! Direct-TCP SMB2/3 negotiation matrix and optional advertised NTLM pre-authentication metadata.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
const DIALECTS: [(u16, &str); 5] = [
    (0x0202, "2.0.2"),
    (0x0210, "2.1"),
    (0x0300, "3.0"),
    (0x0302, "3.0.2"),
    (0x0311, "3.1.1"),
];
fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn dword(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn qword(bytes: &[u8], at: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        bytes
            .get(at..at + 8)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn body(guid: [u8; 16], dialects: &[u16], capabilities: u32) -> Vec<u8> {
    let mut packet = vec![0; 100];
    packet[..4].copy_from_slice(b"\xfeSMB");
    packet[4..6].copy_from_slice(&64u16.to_le_bytes());
    packet[14..16].copy_from_slice(&1u16.to_le_bytes());
    packet[64..66].copy_from_slice(&36u16.to_le_bytes());
    packet[66..68].copy_from_slice(&(dialects.len() as u16).to_le_bytes());
    packet[68..70].copy_from_slice(&1u16.to_le_bytes());
    packet[72..76].copy_from_slice(&capabilities.to_le_bytes());
    packet[76..92].copy_from_slice(&guid);
    for dialect in dialects {
        packet.extend(dialect.to_le_bytes());
    }
    packet
}
fn frame(packet: Vec<u8>) -> Vec<u8> {
    let mut framed = (packet.len() as u32).to_be_bytes().to_vec();
    framed.extend(packet);
    framed
}
/// Shared four-dialect request for existing DC and safe-scan paths.
pub fn compatibility_request(guid: [u8; 16]) -> Vec<u8> {
    frame(body(guid, &[0x0202, 0x0210, 0x0300, 0x0302], 0))
}
fn request(dialect: u16) -> Result<Vec<u8>, Error> {
    let mut random = [0; 48];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let mut packet = body(std::array::from_fn(|i| random[i]), &[dialect], 0x7f);
    if dialect == 0x0311 {
        packet[92..96].copy_from_slice(&104u32.to_le_bytes());
        packet[96..98].copy_from_slice(&2u16.to_le_bytes());
        packet.resize(104, 0);
        // SHA-512 plus a fresh salt; AES-128-CCM and AES-128-GCM encryption offers.
        packet.extend([1, 0, 38, 0, 0, 0, 0, 0, 1, 0, 32, 0, 1, 0]);
        packet.extend(&random[16..]);
        packet.resize(152, 0);
        packet.extend([2, 0, 6, 0, 0, 0, 0, 0, 2, 0, 1, 0, 2, 0]);
    }
    Ok(frame(packet))
}
struct Negotiated {
    mode: u16,
    capabilities: u32,
    limits: [u32; 3],
    time: u64,
    start: u64,
    contexts: Vec<String>,
    ntlm_advertised: bool,
    security_present: bool,
}
enum Reply {
    Accepted(Negotiated),
    Rejected(u32),
}
fn contexts(packet: &[u8], security_end: usize) -> Result<Vec<String>, Error> {
    let count = word(packet, 70)?;
    let mut offset = dword(packet, 124)? as usize;
    if !(1..=16).contains(&count) || offset < security_end.max(128) || !offset.is_multiple_of(8) {
        return Err(Error::InvalidResponse);
    }
    if packet
        .get(security_end.max(128)..offset)
        .ok_or(Error::InvalidResponse)?
        .iter()
        .any(|b| *b != 0)
    {
        return Err(Error::InvalidResponse);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut values = Vec::new();
    for index in 0..count {
        let kind = word(packet, offset)?;
        let size = usize::from(word(packet, offset + 2)?);
        if !seen.insert(kind) || dword(packet, offset + 4)? != 0 {
            return Err(Error::InvalidResponse);
        }
        offset += 8;
        let body = packet
            .get(offset..offset + size)
            .ok_or(Error::InvalidResponse)?;
        match kind {
            1 => {
                if word(body, 0)? != 1
                    || word(body, 4)? != 1
                    || size != 6 + usize::from(word(body, 2)?)
                    || size > 262
                {
                    return Err(Error::InvalidResponse);
                }
                values.push("Preauthentication integrity: SHA-512".into());
            }
            2 => {
                if size != 4 || word(body, 0)? != 1 || ![1, 2].contains(&word(body, 2)?) {
                    return Err(Error::InvalidResponse);
                }
                values.push(format!(
                    "Selected encryption capability: {} (no encrypted session established)",
                    if word(body, 2)? == 1 {
                        "AES-128-CCM"
                    } else {
                        "AES-128-GCM"
                    }
                ));
            }
            // We offered only these two context types; other responses are unsupported.
            _ => return Err(Error::InvalidResponse),
        }
        offset += size;
        if index + 1 < count {
            let aligned = (offset + 7) & !7;
            if packet
                .get(offset..aligned)
                .ok_or(Error::InvalidResponse)?
                .iter()
                .any(|b| *b != 0)
            {
                return Err(Error::InvalidResponse);
            }
            offset = aligned;
        }
    }
    if !seen.contains(&1) || offset != packet.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(values)
}
fn parse(packet: &[u8], offered: u16) -> Result<Reply, Error> {
    if packet.len() < 72
        || packet.get(..4) != Some(b"\xfeSMB")
        || word(packet, 4)? != 64
        || word(packet, 12)? != 0
        || dword(packet, 16)? != 1
        || dword(packet, 20)? != 0
        || qword(packet, 24)? != 0
        || dword(packet, 36)? != 0
        || qword(packet, 40)? != 0
    {
        return Err(Error::InvalidResponse);
    }
    let status = dword(packet, 8)?;
    if status != 0 {
        let count = dword(packet, 68)? as usize;
        let legacy_padding = count == 0 && packet.len() == 73;
        if word(packet, 64)? != 9
            || packet[66] != 0
            || count > 16384
            || (!legacy_padding && packet.len() != 72 + count)
        {
            return Err(Error::InvalidResponse);
        }
        return Ok(Reply::Rejected(status));
    }
    if packet.len() < 128 || word(packet, 64)? != 65 || word(packet, 68)? != offered {
        return Err(Error::InvalidResponse);
    }
    let mode = word(packet, 66)?;
    if mode & !3 != 0 || mode & 1 == 0 {
        return Err(Error::InvalidResponse);
    }
    let security_offset = usize::from(word(packet, 120)?);
    let security_size = usize::from(word(packet, 122)?);
    let security_end = if security_size == 0 {
        128
    } else {
        security_offset + security_size
    };
    if security_size > 8192
        || (security_size > 0 && security_offset != 128)
        || security_end > packet.len()
    {
        return Err(Error::InvalidResponse);
    }
    // Security blobs, server GUID and salts are deliberately not retained.
    let contexts = if offered == 0x0311 {
        contexts(packet, security_end)?
    } else {
        if security_end != packet.len() {
            return Err(Error::InvalidResponse);
        }
        Vec::new()
    };
    let limits = [dword(packet, 92)?, dword(packet, 96)?, dword(packet, 100)?];
    if limits.contains(&0) {
        return Err(Error::InvalidResponse);
    }
    Ok(Reply::Accepted(Negotiated {
        mode,
        capabilities: dword(packet, 88)?,
        limits,
        time: qword(packet, 104)?,
        start: qword(packet, 112)?,
        contexts,
        ntlm_advertised: security_size > 0
            && crate::native_spnego::advertises_ntlm(&packet[security_offset..security_end])
                .unwrap_or(false),
        security_present: security_size > 0,
    }))
}
fn row(id: &str, title: &str, details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow { id: id.into(), title: title.into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "Five independent endpoint-pinned direct-TCP NEGOTIATE attempts, one offered SMB2/3 dialect per connection, sharing one bounded cancellable deadline. Responses require correlated complete headers, selected dialect, security-buffer bounds and offered SMB 3.1.1 context validation. Failures remain explicit per dialect; they do not prove a dialect is disabled. Capabilities and clocks are server advertisements. A separately reported advertised NTLM metadata attempt may follow once on an accepted socket. No Type-3, credentials, completed authentication, tree connect, share/file access, writes or returned-target connection is attempted".into(),
        recommendation: "Review per-dialect signing and capabilities; independently validate clocks and effective session/share policy. Uptime does not prove patch state or a vulnerability".into() }
}
fn capabilities(bits: u32) -> String {
    let mut names = Vec::new();
    for (bit, name) in [
        (1, "DFS"),
        (2, "Leasing"),
        (4, "Large MTU"),
        (8, "Multichannel"),
        (16, "Persistent handles"),
        (32, "Directory leasing"),
        (64, "Encryption"),
        (128, "Notifications"),
    ] {
        if bits & bit != 0 {
            names.push(name);
        }
    }
    format!(
        "0x{bits:08x}: {}",
        if names.is_empty() {
            "no mapped capability bits".into()
        } else {
            names.join(", ")
        }
    )
}
fn clock(raw: u64) -> Option<i128> {
    if raw == 0 {
        return None;
    }
    let seconds = i128::from(raw / 10_000_000) - 11_644_473_600;
    (-11_644_473_600..=253_402_300_799)
        .contains(&seconds)
        .then_some(seconds)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let deadline = crate::native_wire::deadline(timeout);
    let mut outcomes = Vec::new();
    let mut caps = BTreeMap::new();
    let mut signing = BTreeMap::new();
    let mut clocks = BTreeMap::new();
    let mut accepted = false;
    let mut have_clock = false;
    let mut ntlm_metadata = None;
    let mut have_security = false;
    for (dialect, name) in DIALECTS {
        let result = (|| {
            if endpoint.address.port() == 139 {
                return Err(Error::InvalidResponse);
            }
            let request = request(dialect)?;
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            session.send(&request)?;
            let header = session.exact(4)?;
            if header[0] != 0 {
                return Err(Error::InvalidResponse);
            }
            let size =
                u32::from_be_bytes(header.try_into().map_err(|_| Error::InvalidResponse)?) as usize;
            if !(72..=16384).contains(&size) {
                return Err(Error::ByteLimit);
            }
            let reply = parse(&session.exact(size)?, dialect)?;
            if let Reply::Accepted(value) = &reply {
                have_security |= value.security_present;
                if value.ntlm_advertised && ntlm_metadata.is_none() {
                    ntlm_metadata = Some(crate::native_smb_ntlm::assess(&mut session, dialect));
                }
            }
            Ok(reply)
        })();
        let note = match result {
            Ok(Reply::Rejected(status)) => {
                format!("explicit negotiation status 0x{status:08x}; not negotiated")
            }
            Err(error) => error.reason().into(),
            Ok(Reply::Accepted(value)) => {
                accepted = true;
                let mut values = vec![
                    capabilities(value.capabilities),
                    format!(
                        "Max transact/read/write bytes: {}/{}/{}",
                        value.limits[0], value.limits[1], value.limits[2]
                    ),
                ];
                values.extend(value.contexts);
                caps.insert(format!("SMB {name}"), values);
                signing.insert(format!("SMB {name}"), vec![if value.mode & 2 != 0 { "Signing required in negotiation" } else { "Signing enabled; not required in negotiation (effective session policy untested)" }.into()]);
                let mut times = Vec::new();
                if let Some(time) = clock(value.time) {
                    have_clock = true;
                    times.push(format!(
                        "System time: {} (unverified server clock)",
                        crate::time_format::unix_utc(time)
                    ));
                    if let Some(start) = clock(value.start) {
                        times.push(format!(
                            "Server start: {} (advertised)",
                            crate::time_format::unix_utc(start)
                        ));
                        if time >= start {
                            times.push(format!(
                                "Advertised uptime seconds: {} (no patch/CVE inference)",
                                time - start
                            ));
                        } else {
                            times.push("Uptime unavailable: start is after server time".into());
                        }
                    } else {
                        times.push(
                            "Server start time not supplied or outside supported range".into(),
                        );
                    }
                } else {
                    times.push("System time not supplied or outside supported range".into());
                }
                clocks.insert(format!("SMB {name}"), times);
                "negotiated exactly the offered dialect".into()
            }
        };
        outcomes.push(format!("SMB {name}: {note}"));
    }
    for details in [&mut caps, &mut signing, &mut clocks] {
        details.insert("Dialect assessment".into(), outcomes.clone());
    }
    let mut rows = vec![
        row(
            "native-smb2-capabilities",
            "SMB2/3 per-dialect capabilities",
            caps,
            accepted,
        ),
        row(
            "native-smb2-security-mode",
            "SMB2/3 per-dialect signing",
            signing,
            accepted,
        ),
        row(
            "native-smb2-time",
            "SMB2/3 server clock advertisements",
            clocks,
            have_clock,
        ),
    ];
    if let Some(row) =
        ntlm_metadata.or_else(|| have_security.then(crate::native_smb_ntlm::unavailable))
    {
        rows.push(row);
    }
    rows
}
#[cfg(test)]
#[path = "native_smb_tests.rs"]
mod tests;
