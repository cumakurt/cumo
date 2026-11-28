// SPDX-License-Identifier: AGPL-3.0-only
//! Direct-TCP SMB2/3 negotiation matrix, bounded SMB1 negotiation over the NetBIOS
//! session service on TCP/139, and optional advertised NTLM pre-authentication metadata.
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
/// Fixed SMB1 offer list for the NetBIOS session service. The order defines the
/// dialect indexes that a response may legitimately select.
const SMB1_DIALECTS: [&str; 4] = [
    "NT LM 0.12",
    "LANMAN2.1",
    "LANMAN1.0",
    "PC NETWORK PROGRAM 1.0",
];
const NETBIOS_SESSION_REQUEST: u8 = 0x81;
const NETBIOS_SESSION_CONFIRM: u8 = 0x82;
const NETBIOS_SESSION_NEGATIVE: u8 = 0x83;
const NETBIOS_SESSION_MESSAGE: u8 = 0x00;
const SMB1_PAYLOAD_LIMIT: usize = 16384;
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
fn signing_mode(mode: u16) -> &'static str {
    if mode & 2 != 0 {
        "Signing required in negotiation"
    } else if mode & 1 != 0 {
        "Signing enabled; not required in negotiation (effective session policy untested)"
    } else {
        "Signing disabled in negotiation (effective session policy untested)"
    }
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
    // A clear SIGNING_ENABLED bit is a valid "signing disabled" advertisement.
    if mode & !3 != 0 {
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
/// A dialect index is a position in the fixed offer list, so a response cannot
/// introduce a server-controlled dialect string.
struct Smb1Negotiated {
    dialect: &'static str,
    index: usize,
    mode: u8,
    time: Option<i128>,
}
enum Smb1Reply {
    Accepted(Smb1Negotiated),
    Rejected(&'static str),
}
fn smb1_payload() -> Vec<u8> {
    let mut offered = Vec::new();
    for name in SMB1_DIALECTS {
        offered.push(0x02);
        offered.extend_from_slice(name.as_bytes());
        offered.push(0);
    }
    let mut packet = vec![0; 32];
    packet[..4].copy_from_slice(b"\xffSMB");
    packet[4] = 0x72; // SMB_COM_NEGOTIATE
    packet[9] = 0x18;
    packet[10..12].copy_from_slice(&0x2801u16.to_le_bytes());
    packet[30..32].copy_from_slice(&1u16.to_le_bytes());
    packet.push(0); // WordCount: no parameter words for NEGOTIATE.
    packet.extend((offered.len() as u16).to_le_bytes());
    packet.extend(offered);
    packet
}
/// RFC 1002 session establishment contains two first-level encoded NetBIOS
/// names. SMB packets follow only after the positive session response.
fn netbios_session_request() -> Vec<u8> {
    let mut framed = vec![NETBIOS_SESSION_REQUEST, 0, 0, 68];
    for (name, suffix) in [(b"*SMBSERVER".as_slice(), 0x20), (b"CUMO".as_slice(), 0x00)] {
        let mut raw = [b' '; 16];
        raw[..name.len()].copy_from_slice(name);
        raw[15] = suffix;
        framed.push(32);
        for byte in raw {
            framed.push(b'A' + (byte >> 4));
            framed.push(b'A' + (byte & 15));
        }
        framed.push(0); // Empty NetBIOS scope.
    }
    framed
}
/// Session-service length is 17 bits: bit zero of the flags byte is the high bit.
fn netbios_length(header: &[u8]) -> usize {
    usize::from(header[1] & 0x01) << 16 | usize::from(header[2]) << 8 | usize::from(header[3])
}
fn parse_smb1(packet: &[u8], offered: &[&'static str]) -> Result<Smb1Reply, Error> {
    if packet.len() < 35
        || packet.len() > SMB1_PAYLOAD_LIMIT
        || packet.get(..4) != Some(b"\xffSMB")
        || packet[4] != 0x72
        || packet[5..9] != [0; 4]
        || packet[9] & 0x80 == 0
        || word(packet, 30)? != 1
    {
        return Err(Error::InvalidResponse);
    }
    let index = usize::from(word(packet, 33)?);
    if index == 0xffff {
        if packet[32] != 1 || packet.len() != 37 || word(packet, 35)? != 0 {
            return Err(Error::InvalidResponse);
        }
        return Ok(Smb1Reply::Rejected("No offered dialect supported"));
    }
    if index >= offered.len() {
        return Err(Error::InvalidResponse);
    }
    let words = packet[32] as usize;
    let expected = match offered[index] {
        "NT LM 0.12" => 17,
        "LANMAN2.1" | "LANMAN1.0" => 13,
        "PC NETWORK PROGRAM 1.0" => 1,
        _ => return Err(Error::InvalidResponse),
    };
    if words != expected {
        return Err(Error::InvalidResponse);
    }
    let count_at = 33 + words * 2;
    let size = usize::from(word(packet, count_at)?);
    if count_at + 2 + size != packet.len() {
        return Err(Error::InvalidResponse);
    }
    let mode = if words == 1 { 0 } else { packet[35] };
    if mode & !0x0f != 0 || (mode & 0x08 != 0 && mode & 0x04 == 0) {
        return Err(Error::InvalidResponse);
    }
    Ok(Smb1Reply::Accepted(Smb1Negotiated {
        dialect: offered[index],
        index,
        mode,
        time: if words == 17 {
            clock(qword(packet, 56)?)
        } else {
            None
        },
    }))
}
fn smb1_negotiate(session: &mut Session<'_>) -> Result<Smb1Reply, Error> {
    let payload = smb1_payload();
    session.send(&netbios_session_request())?;
    let header = session.exact(4)?;
    match header[0] {
        NETBIOS_SESSION_CONFIRM => {
            if netbios_length(&header) != 0 {
                return Err(Error::InvalidResponse);
            }
        }
        NETBIOS_SESSION_NEGATIVE => {
            if header[1] != 0
                || netbios_length(&header) != 1
                || !matches!(session.exact(1)?[0], 0x80 | 0x81 | 0x82 | 0x83 | 0x8f)
            {
                return Err(Error::InvalidResponse);
            }
            return Ok(Smb1Reply::Rejected(
                "Negative NetBIOS session response (0x83); the session request was not accepted and SMB1 negotiation remains unassessed",
            ));
        }
        _ => return Err(Error::InvalidResponse),
    }
    session.send(&frame(payload))?;
    let header = session.exact(4)?;
    if header[0] != NETBIOS_SESSION_MESSAGE || header[1] & !1 != 0 {
        return Err(Error::InvalidResponse);
    }
    let size = netbios_length(&header);
    if size > SMB1_PAYLOAD_LIMIT {
        return Err(Error::ByteLimit);
    }
    if size < 35 {
        return Err(Error::InvalidResponse);
    }
    parse_smb1(&session.exact(size)?, &SMB1_DIALECTS)
}
fn smb1_security_mode(mode: u8) -> String {
    let mut flags = Vec::new();
    for (bit, name) in [
        (0x01, "user-level authentication"),
        (0x02, "encrypt passwords"),
        (0x04, "signing enabled"),
        (0x08, "signing required"),
    ] {
        if mode & bit != 0 {
            flags.push(name);
        }
    }
    let names = if flags.is_empty() {
        "no mapped flags".to_string()
    } else {
        flags.join(", ")
    };
    format!(
        "0x{mode:02x}: {names}; security-mode flags are advertisements and do not prove effective session signing"
    )
}
fn smb1_row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow {
        id: "native-smb1-negotiate".into(),
        title: "SMB1 NetBIOS session negotiation".into(),
        status: if observed { "observed" } else { "not_assessed" }.into(),
        severity: "info".into(),
        details,
        evidence: "One NetBIOS session request plus one SMB1 NEGOTIATE on the selected pinned TCP/139 endpoint; a positive session response and a complete bounded SMB1 negotiate response are required. Only the selected dialect from the fixed offer list and the security-mode flags are retained. A selected dialect is an advertisement, not installed-OS proof, patch state, signing enforcement on later sessions or a vulnerability; effective session/share policy is untested. No session setup, credential, NTLM, tree connect, file/pipe, write or returned-target operation is sent. Servers requiring NetBIOS name resolution or rejecting the fixed dialect list remain unassessed.".into(),
        recommendation: "Review SMB1 availability and the advertised signing policy; independently validate effective session, signing and share policy. A dialect advertisement does not prove patch state or a vulnerability.".into(),
    }
}
fn row(id: &str, title: &str, details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow { id: id.into(), title: title.into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "Five independent endpoint-pinned NEGOTIATE attempts over direct TCP or established NetBIOS sessions, one offered SMB2/3 dialect per connection, sharing one bounded cancellable deadline. Responses require correlated complete headers, selected dialect, security-buffer bounds and offered SMB 3.1.1 context validation. Failures remain explicit per dialect; they do not prove a dialect is disabled. Capabilities and clocks are server advertisements. A separately reported advertised NTLM metadata attempt may follow once on an accepted socket. No Type-3, credentials, completed authentication, tree connect, share/file access, writes or returned-target connection is attempted".into(),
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
fn is_netbios_session(endpoint: Endpoint<'_>) -> bool {
    endpoint.address.port() == 139
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    run_transport(endpoint, is_netbios_session(endpoint), timeout, active)
}
fn run_transport(
    endpoint: Endpoint<'_>,
    netbios_session: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    run_transport_profile(endpoint, netbios_session, false, timeout, active)
}
fn run_transport_profile(
    endpoint: Endpoint<'_>,
    netbios_session: bool,
    modern_netbios: bool,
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
    let mut smb1_details = BTreeMap::new();
    let mut smb1_observed = false;
    if netbios_session {
        outcomes.push(if modern_netbios {
            "NetBIOS session service on pinned TCP/139; SMB2/3 singleton negotiations follow independent called/calling-name session establishment".into()
        } else {
            "NetBIOS session service on pinned TCP/139; SMB2/3 negotiation was not attempted and remains unassessed".into()
        });
        let result = (|| {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            smb1_negotiate(&mut session)
        })();
        match result {
            Ok(Smb1Reply::Accepted(value)) => {
                smb1_observed = true;
                let selected = format!(
                    "{} (offered dialect index {}); advertisement only, not installed-OS proof",
                    value.dialect, value.index
                );
                let mode = smb1_security_mode(value.mode);
                outcomes.push(format!(
                    "SMB1 / NetBIOS session: negotiated {}; offering other dialects remains unassessed",
                    value.dialect
                ));
                caps.insert(
                    "SMB1 / NetBIOS session".into(),
                    vec![selected.clone(), mode.clone()],
                );
                signing.insert("SMB1 / NetBIOS session".into(), vec![mode.clone()]);
                smb1_details.insert("Selected dialect".into(), vec![selected]);
                smb1_details.insert("Security mode".into(), vec![mode]);
                if let Some(time) = value.time {
                    smb1_details.insert(
                        "Server time".into(),
                        vec![format!(
                            "{} (unverified server clock advertisement); SMB1 negotiate supplies no server start time, so uptime is unassessed",
                            crate::time_format::unix_utc(time)
                        )],
                    );
                }
            }
            Ok(Smb1Reply::Rejected(reason)) => {
                outcomes.push(format!("SMB1 / NetBIOS session: {reason}"));
                smb1_details.insert("NetBIOS session response".into(), vec![reason.into()]);
            }
            Err(error) => {
                let reason = error.reason();
                outcomes.push(format!("SMB1 / NetBIOS session: {reason}"));
                smb1_details.insert("NetBIOS session response".into(), vec![reason.into()]);
            }
        }
    }
    if !netbios_session || modern_netbios {
        for (dialect, name) in DIALECTS {
            let result = (|| {
                let request = request(dialect)?;
                let mut session = Session::connect(endpoint, deadline, &mut *active)?;
                if netbios_session {
                    session.send(&netbios_session_request())?;
                    let header = session.exact(4)?;
                    if header[0] != 0x82 || netbios_length(&header) != 0 {
                        return Err(Error::InvalidResponse);
                    }
                }
                session.send(&request)?;
                let header = session.exact(4)?;
                if header[0] != 0 {
                    return Err(Error::InvalidResponse);
                }
                let size =
                    u32::from_be_bytes(header.try_into().map_err(|_| Error::InvalidResponse)?)
                        as usize;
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
                    signing.insert(format!("SMB {name}"), vec![signing_mode(value.mode).into()]);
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
    }
    let note_key = if netbios_session {
        "Transport assessment"
    } else {
        "Dialect assessment"
    };
    for details in [&mut caps, &mut signing, &mut clocks] {
        details.insert(note_key.into(), outcomes.clone());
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
    if netbios_session {
        rows.push(smb1_row(smb1_details, smb1_observed));
    }
    if let Some(row) =
        ntlm_metadata.or_else(|| have_security.then(crate::native_smb_ntlm::unavailable))
    {
        rows.push(row);
    }
    rows
}
/// Full protocol matrix on the selected transport, including modern SMB over
/// NetBIOS sessions and legacy SMB over direct TCP.
pub fn complete(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    complete_transport_profile(endpoint, is_netbios_session(endpoint), timeout, active)
}
// Explicit transport selection lets private real-server fixtures use an
// ephemeral NetBIOS port while production still selects it only for TCP/139.
fn complete_transport_profile(
    endpoint: Endpoint<'_>,
    netbios_session: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut rows = run_transport_profile(endpoint, netbios_session, true, timeout, &mut *active);
    if netbios_session == is_netbios_session(endpoint) {
        rows.push(legacy_protocols(endpoint, timeout, &mut *active));
        rows.push(legacy_os(endpoint, timeout, &mut *active));
    } else {
        rows.push(legacy_protocols_profile(
            endpoint,
            netbios_session,
            timeout,
            &mut *active,
        ));
        rows.push(legacy_os_profile(
            endpoint,
            netbios_session,
            timeout,
            &mut *active,
        ));
    }
    rows.push(uptime_assessment(&rows));
    rows
}

/// Each SMB1 dialect is offered alone; accepting a preferred dialect does not
/// hide support for a lower one. Never advance past NEGOTIATE here.
pub fn legacy_protocols(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    legacy_protocols_profile(endpoint, is_netbios_session(endpoint), timeout, active)
}
fn legacy_protocols_profile(
    endpoint: Endpoint<'_>,
    netbios_session: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let deadline = crate::native_wire::deadline(timeout);
    let mut details = BTreeMap::new();
    let mut observed = false;
    for dialect in SMB1_DIALECTS {
        let exchange = (|| {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            if netbios_session {
                session.send(&netbios_session_request())?;
                let header = session.exact(4)?;
                if header[0] != 0x82 || netbios_length(&header) != 0 {
                    return Err(Error::InvalidResponse);
                }
            }
            let mut packet = vec![0; 32];
            packet[..4].copy_from_slice(b"\xffSMB");
            packet[4] = 0x72;
            packet[9] = 0x18;
            packet[10..12].copy_from_slice(&0x2801u16.to_le_bytes());
            packet[30] = 1;
            let mut offer = vec![2];
            offer.extend(dialect.as_bytes());
            offer.push(0);
            packet.push(0);
            packet.extend((offer.len() as u16).to_le_bytes());
            packet.extend(offer);
            session.send(&frame(packet))?;
            let header = session.exact(4)?;
            if header[0] != 0 || header[1] & !1 != 0 {
                return Err(Error::InvalidResponse);
            }
            let length = netbios_length(&header);
            if !(35..=16384).contains(&length) {
                return Err(Error::ByteLimit);
            }
            parse_smb1(&session.exact(length)?, &[dialect])
        })();
        let outcome = match exchange {
            Ok(Smb1Reply::Accepted(value)) => {
                observed = true;
                format!("Negotiated alone; {}", smb1_security_mode(value.mode))
            }
            Ok(Smb1Reply::Rejected(reason)) => reason.into(),
            Err(error) => format!("Not assessed: {}", error.reason()),
        };
        details.insert(dialect.into(), vec![outcome]);
    }
    ResultRow {id:"native-smb1-protocol-matrix".into(),title:"SMB1 individual dialect negotiation".into(),
        status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"Four singleton dialect offers on pinned direct TCP or selected NetBIOS session transport under one deadline. Core, LANMAN 1/2 and NT negotiate layouts are validated against the offered dialect. A timeout/rejection does not prove a dialect is disabled. No session setup, credential, tree/file access or returned peer".into(),
        recommendation:"Retire unsupported legacy SMB dialects and review effective session signing policy".into()}
}
fn legacy_read(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let header = session.exact(4)?;
    if header[0] != 0 || header[1] & !1 != 0 {
        return Err(Error::InvalidResponse);
    }
    let size = netbios_length(&header);
    if !(35..=16384).contains(&size) {
        return Err(Error::ByteLimit);
    }
    session.exact(size)
}
fn legacy_strings(bytes: &[u8], unicode: bool) -> Result<Vec<String>, Error> {
    let mut values = Vec::new();
    let mut at = 0;
    while at < bytes.len() && values.len() < 3 {
        let mut units = Vec::new();
        let mut value = Vec::new();
        if unicode {
            loop {
                let pair = bytes.get(at..at + 2).ok_or(Error::InvalidResponse)?;
                at += 2;
                let unit = u16::from_le_bytes([pair[0], pair[1]]);
                if unit == 0 {
                    break;
                }
                if units.len() >= 200 {
                    return Err(Error::ByteLimit);
                }
                units.push(unit);
            }
            values.push(String::from_utf16(&units).map_err(|_| Error::InvalidResponse)?);
        } else {
            loop {
                let byte = *bytes.get(at).ok_or(Error::InvalidResponse)?;
                at += 1;
                if byte == 0 {
                    break;
                }
                if value.len() >= 400 {
                    return Err(Error::ByteLimit);
                }
                value.push(byte);
            }
            values.push(String::from_utf8(value).map_err(|_| Error::InvalidResponse)?);
        }
    }
    if at != bytes.len()
        || values.len() < 2
        || values
            .iter()
            .any(|value| value.chars().any(char::is_control))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(values)
}
/// SMB1 extended-security Type-1/Type-2 plus native OS/LAN Manager strings.
/// No Type-3 or completed account/anonymous session is attempted.
pub fn legacy_os(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    legacy_os_profile(endpoint, is_netbios_session(endpoint), timeout, active)
}
fn legacy_os_profile(
    endpoint: Endpoint<'_>,
    netbios_session: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut details = BTreeMap::new();
    let mut observed = false;
    let exchange = (|| {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        if netbios_session {
            session.send(&netbios_session_request())?;
            let header = session.exact(4)?;
            if header[0] != 0x82 || netbios_length(&header) != 0 {
                return Err(Error::InvalidResponse);
            }
        }
        let mut negotiate = smb1_payload();
        negotiate[10..12].copy_from_slice(&0xc801u16.to_le_bytes());
        session.send(&frame(negotiate))?;
        let negotiated = legacy_read(&mut session)?;
        match parse_smb1(&negotiated, &SMB1_DIALECTS)? {
            Smb1Reply::Accepted(value) if value.dialect == "NT LM 0.12" => (),
            _ => return Err(Error::InvalidResponse),
        }
        if dword(&negotiated, 52)? & 0x80000000 == 0
            || word(&negotiated, 10)? & 0x0800 == 0
            || negotiated.len() < 85
            || !crate::native_spnego::advertises_ntlm(&negotiated[85..])?
        {
            return Err(Error::InvalidResponse);
        }
        let token = crate::native_spnego::initial_ntlm();
        let mut packet = vec![0; 59];
        packet[..4].copy_from_slice(b"\xffSMB");
        packet[4] = 0x73;
        packet[9] = 0x18;
        packet[10..12].copy_from_slice(&0xc801u16.to_le_bytes());
        packet[30] = 2;
        packet[32] = 12;
        packet[33] = 0xff;
        packet[37..39].copy_from_slice(&16384u16.to_le_bytes());
        packet[39..41].copy_from_slice(&1u16.to_le_bytes());
        packet[41..43].copy_from_slice(&1u16.to_le_bytes());
        packet[43..47].copy_from_slice(&negotiated[48..52]);
        packet[47..49].copy_from_slice(&(token.len() as u16).to_le_bytes());
        packet[53..57].copy_from_slice(&0x80000014u32.to_le_bytes());
        packet.extend(token);
        if !packet.len().is_multiple_of(2) {
            packet.push(0);
        }
        for value in ["Unix", "CUMO"] {
            for unit in value.encode_utf16().chain([0]) {
                packet.extend(unit.to_le_bytes());
            }
        }
        let byte_count = (packet.len() - 59) as u16;
        packet[57..59].copy_from_slice(&byte_count.to_le_bytes());
        session.send(&frame(packet))?;
        let response = legacy_read(&mut session)?;
        if response.get(..4) != Some(b"\xffSMB")
            || response[4] != 0x73
            || dword(&response, 5)? != 0xc0000016
            || response[9] & 0x80 == 0
            || word(&response, 30)? != 2
            || word(&response, 24)? != 0
            || response[32] != 4
            || response[33] != 0xff
            || word(&response, 35)? != 0
        {
            return Err(Error::InvalidResponse);
        }
        let blob_len = usize::from(word(&response, 39)?);
        let count = usize::from(word(&response, 41)?);
        if 43 + count != response.len() || blob_len > count {
            return Err(Error::InvalidResponse);
        }
        let blob = crate::native_spnego::response(&response[43..43 + blob_len])?;
        details.extend(crate::native_ntlm::parse(blob)?);
        let unicode = word(&response, 10)? & 0x8000 != 0;
        let mut start = 43 + blob_len;
        if unicode && start % 2 != 0 {
            if response.get(start) != Some(&0) {
                return Err(Error::InvalidResponse);
            }
            start += 1;
        }
        let names = legacy_strings(&response[start..], unicode)?;
        details.insert("Native OS advertisement".into(), vec![names[0].clone()]);
        details.insert(
            "Native LAN Manager advertisement".into(),
            vec![names[1].clone()],
        );
        if let Some(domain) = names.get(2) {
            details.insert("Native domain advertisement".into(), vec![domain.clone()]);
        }
        observed = true;
        Ok::<(), Error>(())
    })();
    if let Err(error) = exchange {
        details.insert(
            "Assessment".into(),
            vec![format!(
                "Not assessed: {}; no legacy credential fallback",
                error.reason()
            )],
        );
    }
    ResultRow{id:"native-smb1-os-info".into(),title:"SMB1 pre-authentication native OS advertisements".into(),status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"Pinned SMB1 NT LM 0.12 negotiation with advertised extended-security NTLM only, followed by one correlated SPNEGO Type-1/Type-2 session-setup exchange. Complete native OS/LAN Manager/domain strings and target metadata are decoded without retaining challenge/session IDs. No Type-3, password, completed session, tree/share/file operation or returned endpoint. Strings are server advertisements, not installed OS or patch proof".into(),
        recommendation:"Review intended SMB OS/domain disclosure and verify installed inventory with authorized access".into()}
}

/// Distinct patch-age comparison; reboot dates do not prove installed patches.
pub fn uptime_assessment(rows: &[ResultRow]) -> ResultRow {
    let mut details = BTreeMap::new();
    let mut assessed = false;
    if let Some(row) = rows
        .iter()
        .find(|row| row.id == "native-smb2-time" && row.status == "observed")
    {
        for (dialect, values) in &row.details {
            if !dialect.starts_with("SMB ") {
                continue;
            }
            let start = values.iter().find_map(|value| {
                value
                    .strip_prefix("Server start: ")
                    .and_then(|s| s.split_once(" (advertised)"))
                    .map(|(time, _)| time)
            });
            let uptime = values
                .iter()
                .any(|value| value.starts_with("Advertised uptime seconds:"));
            let Some(start) = start.filter(|_| uptime) else {
                continue;
            };
            // Fixed-width UTC timestamps sort chronologically. Dates identify
            // patch-age heuristics only; no affected product is inferred.
            let mut outcomes = Vec::new();
            for (date, bulletin, cve) in [
                ("2017-03-14", "MS17-010", "CVE-2017-0147"),
                ("2014-11-18", "MS14-068", "CVE-2014-6324"),
            ] {
                outcomes.push(format!("{bulletin} / {cve}: {}. Product applicability and installed patch state unverified",if start<date {"advertised boot predates publication; investigate possible missing reboot/patch"}else{"advertised boot does not predate publication; patched status is not established"}));
            }
            details.insert(dialect.clone(), outcomes);
            assessed = true;
        }
    }
    ResultRow {id:"native-smb2-uptime-assessment".into(),title:"SMB advertised boot date and patch-age comparison".into(),
        status:if assessed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"Independent comparison of correlated SMB2 server start/system-time advertisements with MS17-010 (2017-03-14) and MS14-068 (2014-11-18) publication dates. Only ordered valid clocks with computed nonnegative uptime qualify. No extra vulnerability packet or CVE-positive finding is emitted: clocks may be spoofed, reboots may not imply patching, and hotpatches/product applicability are not verified".into(),
        recommendation:"Verify affected Windows roles, installed updates and reboot requirements using authorized patch inventory".into()}
}

#[cfg(test)]
#[path = "native_smb_tests.rs"]
mod tests;

#[cfg(all(test, target_os = "linux"))]
#[path = "native_smb_real_tests.rs"]
mod real_tests;
