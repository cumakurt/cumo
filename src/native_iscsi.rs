// SPDX-License-Identifier: AGPL-3.0-only
//! Restricted iSCSI discovery session and SendTargets; never a normal session or SCSI command.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};
fn short(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn word(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn kv(bytes: &[u8]) -> Result<Vec<(&str, &str)>, Error> {
    if bytes.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    if bytes.last() != Some(&0) {
        return Err(Error::InvalidResponse);
    }
    let mut values = Vec::new();
    for field in bytes[..bytes.len() - 1].split(|byte| *byte == 0) {
        let text = std::str::from_utf8(field).map_err(|_| Error::InvalidResponse)?;
        let (key, value) = text.split_once('=').ok_or(Error::InvalidResponse)?;
        if values.len() >= 128
            || key.is_empty()
            || key.len() > 64
            || !key
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
            || value.len() > 1024
            || value.chars().any(char::is_control)
        {
            return Err(Error::InvalidResponse);
        }
        values.push((key, value));
    }
    Ok(values)
}
fn parameters(bytes: &[u8]) -> Result<BTreeMap<&str, &str>, Error> {
    let mut fields = BTreeMap::new();
    for (key, value) in kv(bytes)? {
        if fields.insert(key, value).is_some() {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(fields)
}
fn pdu(opcode: u8, flags: u8, tag: u32, cmd: u32, stat: u32, data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0; 48];
    bytes[0] = opcode;
    bytes[1] = flags;
    let length = (data.len() as u32).to_be_bytes();
    bytes[5..8].copy_from_slice(&length[1..]);
    bytes[16..20].copy_from_slice(&tag.to_be_bytes());
    bytes[24..28].copy_from_slice(&cmd.to_be_bytes());
    bytes[28..32].copy_from_slice(&stat.to_be_bytes());
    bytes.extend(data);
    bytes.resize((bytes.len() + 3) & !3, 0);
    bytes
}
struct Response {
    header: Vec<u8>,
    body: Vec<u8>,
}
fn read(session: &mut Session<'_>, opcode: u8) -> Result<Response, Error> {
    let header = session.exact(48)?;
    if header[0] != opcode || header[4] != 0 {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_be_bytes([0, header[5], header[6], header[7]]) as usize;
    if length > 8192 {
        return Err(Error::ByteLimit);
    }
    let body = session.exact(length)?;
    let padding = session.exact((4 - length % 4) % 4)?;
    if padding.iter().any(|byte| *byte != 0) {
        return Err(Error::InvalidResponse);
    }
    Ok(Response { header, body })
}
fn window(header: &[u8]) -> Result<(), Error> {
    let expected = word(header, 28)?;
    let maximum = word(header, 32)?;
    if expected != 1
        || (maximum != expected.wrapping_sub(1) && maximum.wrapping_sub(expected) > 0x7fffffff)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
struct State {
    isid: [u8; 6],
    tag: u32,
    stat: Option<u32>,
    version: Option<u8>,
}
impl State {
    fn sequence(&mut self, header: &[u8]) -> Result<(), Error> {
        let stat = word(header, 24)?;
        if self.stat.is_some_and(|expected| stat != expected) {
            return Err(Error::InvalidResponse);
        }
        window(header)?;
        self.stat = Some(stat.wrapping_add(1));
        Ok(())
    }
    fn login(&self, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut bytes = pdu(0x43, flags, self.tag, 1, self.stat.unwrap_or(0), data);
        bytes[8..14].copy_from_slice(&self.isid);
        bytes
    }
    fn login_reply(
        &mut self,
        response: &Response,
        flags: u8,
        final_stage: bool,
    ) -> Result<u16, Error> {
        let h = &response.header;
        if h[8..14] != self.isid
            || word(h, 16)? != self.tag
            || h[20..24] != [0; 4]
            || h[38..48] != [0; 10]
        {
            return Err(Error::InvalidResponse);
        }
        let status = short(h, 36)?;
        if status != 0 {
            if !(1..=3).contains(&h[36]) {
                return Err(Error::InvalidResponse);
            }
            return Ok(status);
        }
        if h[3] != 0 || h[1] != flags || self.version.is_some_and(|version| version != h[2]) {
            return Err(Error::InvalidResponse);
        }
        let handle = short(h, 14)?;
        if (final_stage && handle == 0) || (!final_stage && handle != 0) {
            return Err(Error::InvalidResponse);
        }
        self.sequence(h)?;
        self.version = Some(h[2]);
        Ok(0)
    }
}
// Login continuation text can split a key or value at any byte. Keep it opaque until
// the target clears C, and permit only bounded empty acknowledgements/transition retries.
fn login_stage(
    session: &mut Session<'_>,
    state: &mut State,
    transition: u8,
    initial: &[u8],
    final_stage: bool,
) -> Result<(u16, Vec<u8>), Error> {
    session.send(&state.login(transition, initial))?;
    let stage = transition & 0x0c;
    let mut text = Vec::new();
    for part in 0..8 {
        let response = read(session, 0x23)?;
        let flags = response.header[1];
        let status = short(&response.header, 36)?;
        let transit = flags & 0x80 != 0;
        let continuation = flags & 0x40 != 0;
        if status == 0
            && (flags & 0x30 != 0
                || flags & 0x0c != stage
                || (transit && continuation)
                || (transit && flags != transition)
                || (!transit && flags & 3 != 0))
        {
            return Err(Error::InvalidResponse);
        }
        let status = state.login_reply(&response, flags, final_stage && transit)?;
        if status != 0 {
            return Ok((status, Vec::new()));
        }
        if text.len() + response.body.len() > 32768 {
            return Err(Error::ByteLimit);
        }
        text.extend(response.body);
        if !continuation {
            // Only syntax is checked before transition; values are checked by the
            // stage caller before any next-stage or discovery request is sent.
            parameters(&text)?;
            if transit {
                return Ok((0, text));
            }
        }
        if part == 7 {
            return Err(Error::ByteLimit);
        }
        session.send(&state.login(if continuation { stage } else { transition }, &[]))?;
    }
    Err(Error::ByteLimit)
}
pub(crate) fn valid_name(value: &str) -> bool {
    if value.len() > 223
        || !value.is_ascii()
        || value
            .bytes()
            .any(|byte| byte.is_ascii_uppercase() || byte.is_ascii_control() || byte == b' ')
    {
        return false;
    }
    if let Some(hex) = value.strip_prefix("eui.") {
        return hex.len() == 16 && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    if let Some(hex) = value.strip_prefix("naa.") {
        return matches!(hex.len(), 16 | 32) && hex.bytes().all(|byte| byte.is_ascii_hexdigit());
    }
    let Some(rest) = value.strip_prefix("iqn.") else {
        return false;
    };
    if rest.len() < 9
        || rest.as_bytes().get(4) != Some(&b'-')
        || rest.as_bytes().get(7) != Some(&b'.')
        || !rest.as_bytes()[..4].iter().all(u8::is_ascii_digit)
        || !rest.as_bytes()[5..7].iter().all(u8::is_ascii_digit)
        || !rest[5..7]
            .parse::<u8>()
            .is_ok_and(|month| (1..=12).contains(&month))
    {
        return false;
    }
    let (domain, suffix) = rest[8..].split_once(':').unwrap_or((&rest[8..], ""));
    !domain.is_empty()
        && domain.split('.').all(|part| {
            !part.is_empty()
                && !part.starts_with('-')
                && !part.ends_with('-')
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
        && suffix
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b'\\' | b',' | b'='))
}
fn address(value: &str) -> Result<String, Error> {
    let (endpoint, group) = value.rsplit_once(',').ok_or(Error::InvalidResponse)?;
    if group.is_empty()
        || !group.bytes().all(|b| b.is_ascii_digit())
        || group.parse::<u16>().is_err()
    {
        return Err(Error::InvalidResponse);
    }
    let (host, port) = if let Some(rest) = endpoint.strip_prefix('[') {
        let (host, port) = rest.split_once("]:").ok_or(Error::InvalidResponse)?;
        host.parse::<std::net::Ipv6Addr>()
            .map_err(|_| Error::InvalidResponse)?;
        (host, port)
    } else {
        let (host, port) = endpoint.rsplit_once(':').ok_or(Error::InvalidResponse)?;
        if host.contains(':') {
            return Err(Error::InvalidResponse);
        }
        crate::targets::valid_host(host).map_err(|_| Error::InvalidResponse)?;
        (host, port)
    };
    if port.is_empty()
        || !port.bytes().all(|b| b.is_ascii_digit())
        || !port.parse::<u16>().is_ok_and(|port| port > 0)
        || host.len() > 253
    {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}
fn targets(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut records: Vec<(String, Vec<String>)> = Vec::new();
    let mut seen = BTreeSet::new();
    let mut total = 0;
    for (key, value) in kv(bytes)? {
        match key {
            "TargetName" => {
                if records.len() >= 32 {
                    return Err(Error::ByteLimit);
                }
                if !valid_name(value) || !seen.insert(value) {
                    return Err(Error::InvalidResponse);
                }
                records.push((value.into(), Vec::new()));
            }
            "TargetAddress" => {
                let current = records.last_mut().ok_or(Error::InvalidResponse)?;
                let address = address(value)?;
                if current.1.len() >= 8 || total >= 128 {
                    return Err(Error::ByteLimit);
                }
                if current.1.contains(&address) {
                    return Err(Error::InvalidResponse);
                }
                current.1.push(address);
                total += 1;
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    let mut names = Vec::new();
    let mut addresses = Vec::new();
    for (index, (name, portals)) in records.iter().take(16).enumerate() {
        names.push(format!("#{} {name}", index + 1));
        if portals.is_empty() {
            addresses.push(format!(
                "#{} no address supplied; selected endpoint/default portal not inferred",
                index + 1
            ));
        } else {
            for address in portals {
                addresses.push(format!("#{} {address}", index + 1));
            }
        }
    }
    Ok(BTreeMap::from([("Advertised target count".into(),vec![records.len().to_string()]),("Advertised target names".into(),names),("Advertised target addresses".into(),addresses),("Discovery coverage".into(),vec!["Complete bounded SendTargets exchange (up to eight response PDUs/32 KiB), at most 32 targets/8 addresses each/128 addresses, first 16 targets displayed; discovery may be ACL-filtered, normal target login/authentication and all LUN access remain unassessed; returned endpoints are never contacted".into()])]))
}
fn logout(session: &mut Session<'_>, state: &mut State) -> Result<(), Error> {
    let mut request = pdu(
        0x46,
        0x80,
        state.tag.wrapping_add(2),
        1,
        state.stat.unwrap_or(0),
        &[],
    );
    request[20..22].copy_from_slice(&0u16.to_be_bytes());
    session.send(&request)?;
    let response = read(session, 0x26)?;
    let h = &response.header;
    if h[1] != 0x80
        || h[2] != 0
        || h[3] != 0
        || h[8..16] != [0; 8]
        || word(h, 16)? != state.tag.wrapping_add(2)
        || h[20..24] != [0; 4]
        || !response.body.is_empty()
        || h[36..40] != [0; 4]
        || h[44..48] != [0; 4]
    {
        return Err(Error::InvalidResponse);
    }
    state.sequence(h)
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow{id:"native-iscsi-discovery".into(),title:"iSCSI discovery-session target advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned cancellable discovery-only session uses fresh initiator/ISID/task tags, explicit AuthMethod=None and no digests. At most eight login PDUs per stage and eight SendTargets PDUs assemble partial keys within 32 KiB per exchange. Version/stage, echoed identifiers, sequence/window, lengths, padding and same-task transfer tags are checked. Best-effort discovery logout follows login. Earlier profile observations survive later failure. Names/portals are unverified, possibly ACL-filtered advertisements; returned endpoints are never contacted. Redirects, aliases, handles, private negotiation values and unknown fields are discarded. No normal target login, CHAP/password, SCSI/LUN/disk, read/write, reservation, task management, data transfer or credential fallback occurs. Digests, normal-session authorization, installed OS and vulnerability exposure remain unassessed".into(),recommendation:"Restrict discovery exposure and independently validate target identity, portal reachability, normal-session authentication and LUN authorization".into()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut random = [0; 18];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Crypto)?;
    let mut isid: [u8; 6] = random[..6].try_into().unwrap();
    isid[0] = (isid[0] & 63) | 128;
    let tag = (u32::from_be_bytes(random[6..10].try_into().unwrap()) & 0x7ffffffc) | 1;
    let nonce = random[10..]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let initiator = format!("iqn.2026-10.invalid.cumo:discovery-{nonce}");
    let mut state = State {
        isid,
        tag,
        stat: None,
        version: None,
    };
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut details = BTreeMap::new();
    let mut logged_in = false;
    let exchange: Result<bool, Error> = (|| {
        let security =
            format!("InitiatorName={initiator}\0SessionType=Discovery\0AuthMethod=None\0");
        let (status, security_text) =
            login_stage(&mut session, &mut state, 0x81, security.as_bytes(), false)?;
        if status != 0 {
            details.insert(
                "Security-stage status".into(),
                vec![format!(
                    "0x{status:04x}; no normal login or returned portal attempted"
                )],
            );
            return Ok(false);
        }
        let security_parameters = parameters(&security_text)?;
        if security_parameters.get("AuthMethod") != Some(&"None") {
            return Err(Error::InvalidResponse);
        }
        details.insert("Security profile".into(),vec!["Explicit None selected only for a fresh discovery session; normal target authentication remains unassessed".into()]);
        let (status, operational_text) = login_stage(
            &mut session,
            &mut state,
            0x87,
            b"HeaderDigest=None\0DataDigest=None\0MaxRecvDataSegmentLength=8192\0",
            true,
        )?;
        if status != 0 {
            details.insert(
                "Operational-stage status".into(),
                vec![format!("0x{status:04x}; discovery login not completed")],
            );
            return Ok(false);
        }
        let operational_parameters = parameters(&operational_text)?;
        for key in ["HeaderDigest", "DataDigest", "AuthMethod"] {
            if let Some(value) = operational_parameters.get(key)
                && *value != "None"
            {
                return Err(Error::InvalidResponse);
            }
        }
        logged_in = true;
        details.insert("Discovery login".into(),vec!["Completed supported no-digest discovery profile; no normal I_T nexus or LUN operation requested".into()]);
        let mut request = pdu(
            0x44,
            0x80,
            state.tag.wrapping_add(1),
            1,
            state.stat.unwrap_or(0),
            b"SendTargets=All\0",
        );
        request[20..24].fill(255);
        session.send(&request)?;
        let mut text = Vec::new();
        let mut transfer_tag = None;
        for part in 0..8 {
            let response = read(&mut session, 0x24)?;
            let h = &response.header;
            if h[2..4] != [0; 2]
                || h[8..16] != [0; 8]
                || word(h, 16)? != state.tag.wrapping_add(1)
                || h[36..48] != [0; 12]
                || !matches!(h[1], 0 | 0x40 | 0x80)
            {
                return Err(Error::InvalidResponse);
            }
            state.sequence(h)?;
            if text.len() + response.body.len() > 32768 {
                return Err(Error::ByteLimit);
            }
            text.extend(response.body);
            if h[1] & 0x40 == 0 && !text.is_empty() && text.last() != Some(&0) {
                return Err(Error::InvalidResponse);
            }
            if h[1] == 0x80 {
                details.extend(targets(&text)?);
                return Ok(true);
            }
            let next = word(h, 20)?;
            if next == u32::MAX || transfer_tag.is_some_and(|tag| tag != next) {
                return Err(Error::InvalidResponse);
            }
            transfer_tag = Some(next);
            if part == 7 {
                return Err(Error::ByteLimit);
            }
            let mut continuation = pdu(
                0x44,
                0x80,
                state.tag.wrapping_add(1),
                1,
                state.stat.unwrap_or(0),
                &[],
            );
            continuation[20..24].copy_from_slice(&next.to_be_bytes());
            session.send(&continuation)?;
        }
        Err(Error::ByteLimit)
    })();
    let observed = match exchange {
        Ok(observed) => observed,
        Err(error) => {
            details.insert("Discovery assessment".into(),vec![format!("Not assessed: {}; completed profile observations retained; unsupported stages or exhausted continuation bounds never trigger credential or normal-session fallback",error.reason())]);
            false
        }
    };
    if logged_in {
        let cleanup = match logout(&mut session, &mut state) {
            Ok(()) => "Supported discovery-session logout acknowledged; transport closes".into(),
            Err(error) => format!(
                "Logout not assessed: {}; transport closes without further requests",
                error.reason()
            ),
        };
        details.insert("Cleanup".into(), vec![cleanup]);
    }
    Ok(row(details, observed))
}
#[cfg(test)]
#[path = "native_iscsi_tests.rs"]
mod tests;
