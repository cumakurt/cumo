// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit SIP user-routing comparisons using non-forwarded UDP OPTIONS only.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::SocketAddr,
    time::{Duration, Instant},
};

const MAX_CANDIDATES: usize = 8;
const MAX_REPLIES: usize = 8;
const MAX_BYTES: usize = 65536;
pub fn validate_candidates(candidates: &[String]) -> Result<(), String> {
    let mut unique = BTreeSet::new();
    if candidates.len() > MAX_CANDIDATES
        || candidates.iter().any(|value| {
            value.is_empty()
                || value.len() > 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
                || !unique.insert(value.clone())
        })
    {
        return Err("SIP user candidates require at most eight unique 1–64 character ASCII letters, digits, '.', '_' or '-' atoms".into());
    }
    Ok(())
}
fn nonce() -> Result<String, Error> {
    let mut random = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    Ok(random.iter().map(|b| format!("{b:02x}")).collect())
}
fn authority(endpoint: Endpoint<'_>) -> Result<String, Error> {
    let target =
        crate::targets::Target::parse(endpoint.host).map_err(|_| Error::InvalidResponse)?;
    if target.scheme.is_some()
        || target.host.is_empty()
        || target.host.len() > 253
        || target
            .host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || "<>;?@\"%/\\".contains(c))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(crate::targets::authority(&target.host))
}
struct Transaction {
    id: String,
    branch: String,
    via: String,
    from: String,
    to: String,
}
impl Transaction {
    fn new(endpoint: Endpoint<'_>, user: &str, local: SocketAddr) -> Result<Self, Error> {
        let authority = authority(endpoint)?;
        let nonce = nonce()?;
        let branch = format!("z9hG4bK{nonce}");
        Ok(Self {
            id: format!("{nonce}@cumo.invalid"),
            via: format!(
                "SIP/2.0/UDP {}:{};branch={branch};rport",
                crate::targets::authority(&local.ip().to_string()),
                local.port()
            ),
            branch,
            from: format!("<sip:observer@cumo.invalid>;tag={nonce}"),
            to: format!("<sip:{user}@{authority}:{}>", endpoint.address.port()),
        })
    }
    fn packet(&self) -> Vec<u8> {
        let uri = &self.to[1..self.to.len() - 1];
        format!("OPTIONS {uri} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 0\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 OPTIONS\r\nUser-Agent: Cumo/0.1\r\nContent-Length: 0\r\n\r\n",self.via,self.from,self.to,self.id).into_bytes()
    }
}
fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
fn response(bytes: &[u8], transaction: &Transaction) -> Result<u16, Error> {
    if bytes.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    let end = bytes
        .windows(4)
        .position(|b| b == b"\r\n\r\n")
        .ok_or(Error::InvalidResponse)?;
    let headers = std::str::from_utf8(&bytes[..end]).map_err(|_| Error::InvalidResponse)?;
    let mut lines = headers.split("\r\n");
    let status_line = lines.next().ok_or(Error::InvalidResponse)?;
    let mut status_words = status_line.splitn(3, ' ');
    if status_words.next() != Some("SIP/2.0") {
        return Err(Error::InvalidResponse);
    }
    let code = status_words.next().ok_or(Error::InvalidResponse)?;
    if code.len() != 3
        || !code.bytes().all(|b| b.is_ascii_digit())
        || status_words
            .next()
            .is_none_or(|reason| reason.chars().any(char::is_control))
    {
        return Err(Error::InvalidResponse);
    }
    let status = code.parse::<u16>().map_err(|_| Error::InvalidResponse)?;
    if !(100..=699).contains(&status) {
        return Err(Error::InvalidResponse);
    }
    let mut fields = BTreeMap::<String, &str>::new();
    let mut count = 0;
    for line in lines {
        count += 1;
        if count > 128 || line.len() > 1024 {
            return Err(Error::ByteLimit);
        }
        let (name, value) = line.split_once(':').ok_or(Error::InvalidResponse)?;
        if !token(name) || value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(Error::InvalidResponse);
        }
        let lower = name.to_ascii_lowercase();
        let name = match lower.as_str() {
            "v" => "via",
            "f" => "from",
            "t" => "to",
            "i" => "call-id",
            "l" => "content-length",
            _ => lower.as_str(),
        };
        if ["via", "from", "to", "call-id", "cseq", "content-length"].contains(&name)
            && fields.insert(name.into(), value.trim()).is_some()
        {
            return Err(Error::InvalidResponse);
        }
    }
    let field = |name: &str| fields.get(name).copied().ok_or(Error::InvalidResponse);
    let length = field("content-length")?;
    if length.is_empty() || !length.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    let length = length.parse::<usize>().map_err(|_| Error::ByteLimit)?;
    if length > 4096 || end + 4 + length != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    if field("call-id")? != transaction.id
        || field("from")? != transaction.from
        || field("cseq")?.split_whitespace().collect::<Vec<_>>() != ["1", "OPTIONS"]
    {
        return Err(Error::InvalidResponse);
    }
    let to = field("to")?;
    let mut to_parts = to.split(';');
    if to_parts.next().map(str::trim) != Some(transaction.to.as_str()) {
        return Err(Error::InvalidResponse);
    }
    if let Some(tag) = to_parts.next() {
        let (name, value) = tag.trim().split_once('=').ok_or(Error::InvalidResponse)?;
        if !name.eq_ignore_ascii_case("tag") || !token(value) || to_parts.next().is_some() {
            return Err(Error::InvalidResponse);
        }
    }
    let mut via = field("via")?.split(';');
    if via.next().map(str::trim) != transaction.via.split(';').next() {
        return Err(Error::InvalidResponse);
    }
    let mut branch = None;
    let mut parameter_names = BTreeSet::new();
    for parameter in via {
        let (name, value) = parameter
            .trim()
            .split_once('=')
            .map_or((parameter.trim(), None), |(n, v)| (n, Some(v)));
        if !token(name)
            || !parameter_names.insert(name.to_ascii_lowercase())
            || value.is_some_and(|v| {
                v.is_empty()
                    || v.chars()
                        .any(|c| c.is_whitespace() || c.is_control() || c == ',')
            })
        {
            return Err(Error::InvalidResponse);
        }
        if name.eq_ignore_ascii_case("branch") {
            branch = value;
        }
    }
    if branch != Some(transaction.branch.as_str()) {
        return Err(Error::InvalidResponse);
    }
    Ok(status)
}
fn exchange(
    endpoint: Endpoint<'_>,
    user: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
    remaining: &mut usize,
) -> Result<u16, Error> {
    let mut wire = Datagram::connect(endpoint, deadline, active)?;
    let transaction = Transaction::new(endpoint, user, wire.local_address())?;
    let packet = transaction.packet();
    *remaining = remaining
        .checked_sub(packet.len())
        .ok_or(Error::ByteLimit)?;
    wire.send(&packet)?;
    let mut final_status = None;
    for _ in 0..MAX_REPLIES {
        let bytes = match wire.receive() {
            Ok(bytes) => bytes,
            Err(Error::Deadline) => return final_status.ok_or(Error::Deadline),
            Err(error) => return Err(error),
        };
        *remaining = remaining.checked_sub(bytes.len()).ok_or(Error::ByteLimit)?;
        let status = response(&bytes, &transaction)?;
        if status >= 200 {
            if final_status.is_some_and(|previous| previous != status) {
                return Err(Error::InvalidResponse);
            }
            final_status = Some(status);
        } else if final_status.is_some() {
            return Err(Error::InvalidResponse);
        }
    }
    Err(Error::ByteLimit)
}
fn compare(
    endpoint: Endpoint<'_>,
    candidates: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<(String, u16)>, Error> {
    let controls = [format!("cumo-{}", nonce()?), format!("cumo-{}", nonce()?)];
    if controls[0] == controls[1] || controls.iter().any(|name| candidates.contains(name)) {
        return Err(Error::InvalidResponse);
    }
    let overall = Instant::now() + timeout.min(Duration::from_secs(2));
    let users = std::iter::once(&controls[0])
        .chain(candidates)
        .chain(std::iter::once(&controls[1]));
    let mut statuses = Vec::new();
    let mut remaining_bytes = MAX_BYTES;
    let count = candidates.len() + 2;
    for (index, user) in users.enumerate() {
        let remaining = overall.saturating_duration_since(Instant::now());
        let slice = remaining / (count - index) as u32;
        let deadline = (Instant::now() + slice).min(overall);
        let status = exchange(endpoint, user, deadline, active, &mut remaining_bytes)?;
        if index == 0 || index == count - 1 {
            if status != 404 {
                return Err(Error::InvalidResponse);
            }
        } else {
            statuses.push((user.clone(), status));
        }
    }
    Ok(statuses)
}
pub fn run(
    endpoint: Endpoint<'_>,
    candidates: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = ResultRow { id:"native-sip-enum-users".into(), title:"SIP explicit user-routing comparisons".into(), status:"not_assessed".into(), severity:"info".into(), evidence:"No complete supported SIP user comparison: requires two fresh synthetic OPTIONS controls returning 404 and correlated candidate replies within the selected-peer budget. Missing, denied, catch-all, malformed or interrupted responses do not establish account absence or secure configuration.".into(), ..Default::default() };
    if candidates.is_empty()
        || validate_candidates(candidates).is_err()
        || endpoint.tls
        || !endpoint.is_unicast()
        || authority(endpoint).is_err()
    {
        return vec![row];
    }
    match compare(endpoint, candidates, timeout, active) {
        Ok(statuses) => {
            row.status = "observed".into();
            row.evidence = "One UDP OPTIONS per explicit candidate, bracketed by two independent fresh synthetic usernames returning 404. Call-ID, CSeq, Via branch/sent-by, From, To and exact datagram framing matched; conflicting finals invalidate the comparison. At most eight candidates and ten requests under two seconds; Max-Forwards zero. Status differences advertise user routing or response policy, not verified accounts, credentials, call acceptance or a confirmed vulnerability. No INVITE, REGISTER, authentication, redirect, contact or returned-address follow-up.".into();
            let differentiated = statuses.iter().filter(|(_,status)| [200,401,403,480,486].contains(status)).map(|(name,status)| format!("{name}: OPTIONS {status}; differs from fresh 404 controls; account existence unverified")).collect();
            row.details = BTreeMap::from([
                (
                    "Fresh negative control statuses".into(),
                    vec!["404; 404".into()],
                ),
                (
                    "Candidate OPTIONS statuses".into(),
                    statuses
                        .iter()
                        .map(|(name, status)| format!("{name}: {status}"))
                        .collect(),
                ),
                ("Differentiated routing candidates".into(), differentiated),
            ]);
        }
        Err(error) => {
            row.details
                .insert("Comparison assessment".into(), vec![error.reason().into()]);
        }
    }
    let mut rows = vec![row];
    crate::protocol_checks::bound(&mut rows);
    rows
}
#[cfg(test)]
#[path = "native_sip_users_tests.rs"]
mod tests;
