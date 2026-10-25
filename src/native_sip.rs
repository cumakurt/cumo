// SPDX-License-Identifier: AGPL-3.0-only
//! Endpoint-pinned SIP OPTIONS only. Never places calls, registers or authenticates.
#[cfg(test)]
#[path = "native_sip_tests.rs"]
mod tests;
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, net::SocketAddr, time::Duration};
struct Transaction {
    id: String,
    branch: String,
    from: String,
    to: String,
    via: String,
}
impl Transaction {
    fn new(endpoint: Endpoint<'_>, local: SocketAddr, transport: &str) -> Result<Self, Error> {
        let mut random = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Connection)?;
        let nonce = random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        let target =
            crate::targets::Target::parse(endpoint.host).map_err(|_| Error::InvalidResponse)?;
        if target.scheme.is_some()
            || target
                .host
                .chars()
                .any(|c| c.is_whitespace() || c.is_control() || "<>;?@\"".contains(c))
        {
            return Err(Error::InvalidResponse);
        }
        let authority = crate::targets::authority(&target.host);
        let branch = format!("z9hG4bK{nonce}");
        let from = format!("<sip:cumo@cumo.invalid>;tag={nonce}");
        let to = format!("<sip:{authority}:{}>", endpoint.address.port());
        let via = format!(
            "SIP/2.0/{transport} {}:{};branch={branch};rport",
            crate::targets::authority(&local.ip().to_string()),
            local.port()
        );
        Ok(Self {
            id: format!("{nonce}@cumo.invalid"),
            branch,
            from,
            to,
            via,
        })
    }
    fn packet(&self) -> Vec<u8> {
        let uri = self.to.trim_start_matches('<').trim_end_matches('>');
        format!("OPTIONS {uri} SIP/2.0\r\nVia: {}\r\nMax-Forwards: 0\r\nFrom: {}\r\nTo: {}\r\nCall-ID: {}\r\nCSeq: 1 OPTIONS\r\nUser-Agent: Cumo/0.1\r\nContent-Length: 0\r\n\r\n",self.via,self.from,self.to,self.id).into_bytes()
    }
}
fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
fn body_length(lines: &[String]) -> Result<Option<usize>, Error> {
    let mut length = None;
    for line in lines.iter().skip(1) {
        let Some((name, value)) = line.split_once(':') else {
            return Err(Error::InvalidResponse);
        };
        if !name.trim().eq_ignore_ascii_case("content-length")
            && !name.trim().eq_ignore_ascii_case("l")
        {
            continue;
        }
        let value = value.trim();
        if length.is_some() || value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let value = value.parse::<usize>().map_err(|_| Error::ByteLimit)?;
        if value > 8192 {
            return Err(Error::ByteLimit);
        }
        length = Some(value);
    }
    Ok(length)
}
fn parse(
    lines: &[String],
    transaction: &Transaction,
) -> Result<(u16, BTreeMap<String, Vec<String>>), Error> {
    if lines.is_empty() || lines.len() > 129 || lines.iter().map(String::len).sum::<usize>() > 16384
    {
        return Err(Error::ByteLimit);
    }
    body_length(lines)?;
    let mut words = lines[0].split_whitespace();
    if words.next() != Some("SIP/2.0") {
        return Err(Error::InvalidResponse);
    }
    let status = words.next().ok_or(Error::InvalidResponse)?;
    if status.len() != 3 || !status.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    let status = status.parse::<u16>().map_err(|_| Error::InvalidResponse)?;
    if !(100..=699).contains(&status) {
        return Err(Error::InvalidResponse);
    }
    let mut fields = BTreeMap::<String, Vec<String>>::new();
    for line in &lines[1..] {
        let (name, value) = line.split_once(':').ok_or(Error::InvalidResponse)?;
        let name = name.trim();
        if !token(name) || value.chars().any(|c| c.is_control() && c != '\t') {
            return Err(Error::InvalidResponse);
        }
        let lower = name.to_ascii_lowercase();
        let name = match lower.as_str() {
            "v" => "via",
            "i" => "call-id",
            "f" => "from",
            "t" => "to",
            "l" => "content-length",
            "k" => "supported",
            _ => &lower,
        };
        fields
            .entry(name.into())
            .or_default()
            .push(value.trim().into());
    }
    fn singleton<'a>(
        fields: &'a BTreeMap<String, Vec<String>>,
        name: &str,
    ) -> Result<&'a str, Error> {
        let values = fields.get(name).ok_or(Error::InvalidResponse)?;
        if values.len() != 1 {
            return Err(Error::InvalidResponse);
        }
        Ok(&values[0])
    }
    if singleton(&fields, "call-id")? != transaction.id
        || singleton(&fields, "cseq")?
            .split_whitespace()
            .collect::<Vec<_>>()
            != ["1", "OPTIONS"]
    {
        return Err(Error::InvalidResponse);
    }
    let via = singleton(&fields, "via")?;
    let mut parameters = via.split(';');
    let first = parameters.next().ok_or(Error::InvalidResponse)?;
    if first.trim()
        != transaction
            .via
            .split(';')
            .next()
            .ok_or(Error::InvalidResponse)?
    {
        return Err(Error::InvalidResponse);
    }
    let mut branch = None;
    for value in parameters {
        if let Some((name, value)) = value.split_once('=')
            && name.trim().eq_ignore_ascii_case("branch")
        {
            if branch.is_some() {
                return Err(Error::InvalidResponse);
            }
            branch = Some(value.trim());
        }
    }
    if branch != Some(transaction.branch.as_str()) {
        return Err(Error::InvalidResponse);
    }
    if singleton(&fields, "from")? != transaction.from {
        return Err(Error::InvalidResponse);
    }
    let to = singleton(&fields, "to")?;
    if to.split(';').next().map(str::trim) != Some(transaction.to.as_str()) {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::from([("OPTIONS status".into(), vec![status.to_string()])]);
    for (name, label) in [
        ("allow", "Method advertisements"),
        ("supported", "Extension advertisements"),
        ("accept", "Accepted media advertisements"),
        ("server", "Server advertisements"),
    ] {
        if let Some(values) = fields.get(name) {
            let mut selected = Vec::new();
            for value in values.iter().flat_map(|value| {
                if matches!(name, "server" | "accept") {
                    vec![value.as_str()]
                } else {
                    value.split(',').collect()
                }
            }) {
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                if selected.len() >= 64
                    || value.len() > 512
                    || (matches!(name, "allow" | "supported") && !token(value))
                {
                    return Err(Error::ByteLimit);
                }
                if !selected.iter().any(|item| item == value) {
                    selected.push(value.to_owned());
                }
            }
            details.insert(label.into(), selected);
        }
    }
    if details.values().map(Vec::len).sum::<usize>() > 64 {
        return Err(Error::ByteLimit);
    }
    Ok((status, details))
}
fn row(status: u16, details: BTreeMap<String, Vec<String>>) -> ResultRow {
    ResultRow{id:"native-sip-methods".into(),title:"SIP method advertisements".into(),status:"observed".into(),severity:"info".into(),details,
        evidence:format!("A complete correlated SIP OPTIONS response returned status {status}; Call-ID, CSeq, Via branch, From and To matched. Methods/extensions are advertisements, not authorization proof. Max-Forwards was zero. No INVITE, REGISTER, authentication, redirect or media operation was sent; response bodies and contact addresses were discarded"),
        recommendation:"Review intentional signaling exposure and independently verify authentication and call authorization".into()}
}
fn read_headers(session: &mut Session<'_>) -> Result<Vec<String>, Error> {
    let mut lines = Vec::new();
    let mut total = 0;
    loop {
        let line = session.line()?;
        total += line.len() + 2;
        if line.is_empty() {
            break;
        }
        if lines.len() >= 129 || total > 16384 {
            return Err(Error::ByteLimit);
        }
        lines.push(line);
    }
    Ok(lines)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let transaction = Transaction::new(
        endpoint,
        session.local_address()?,
        if endpoint.tls { "TLS" } else { "TCP" },
    )?;
    session.send(&transaction.packet())?;
    for _ in 0..8 {
        let lines = read_headers(&mut session)?;
        let (status, details) = parse(&lines, &transaction)?;
        session.exact(body_length(&lines)?.unwrap_or(0))?;
        if status >= 200 {
            return Ok(row(status, details));
        }
    }
    Err(Error::InvalidResponse)
}
fn datagram(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if endpoint.tls {
        return Err(Error::InvalidResponse);
    }
    let mut session = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let transaction = Transaction::new(endpoint, session.local_address(), "UDP")?;
    session.send(&transaction.packet())?;
    for _ in 0..8 {
        let bytes = session.receive()?;
        let Some(end) = bytes.windows(4).position(|part| part == b"\r\n\r\n") else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes[..end]) else {
            continue;
        };
        let lines = text.split("\r\n").map(str::to_owned).collect::<Vec<_>>();
        let Ok(length) = body_length(&lines) else {
            continue;
        };
        if length.is_some_and(|length| bytes.len() != end + 4 + length) {
            continue;
        }
        if let Ok((status, details)) = parse(&lines, &transaction)
            && status >= 200
        {
            return Ok(row(status, details));
        }
    }
    Err(Error::InvalidResponse)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    match datagram(endpoint,timeout,active) {
        Ok(row)=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"SIP".into(),records:row.details.into_iter().flat_map(|(name,values)|values.into_iter().map(move|value|Record{kind:"SIP OPTIONS".into(),name:name.clone(),value})).collect(),evidence:row.evidence},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"SIP (unverified)".into(),records:vec![Record{kind:"SIP OPTIONS".into(),name:"assessment".into(),value:error.reason().into()}],evidence:"A complete matching SIP OPTIONS response was not obtained. Missing replies or advertisements do not establish service state or secure configuration".into()},
    }
}
