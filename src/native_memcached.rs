// SPDX-License-Identifier: AGPL-3.0-only
//! Selected ASCII metadata only; no cache keys, values, mutation or credentials.
use crate::{
    native_wire::{Datagram, Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
const LIMIT: usize = 32768;
type Details = BTreeMap<String, Vec<String>>;
#[derive(Debug)]
struct Reply {
    values: Vec<String>,
    error: Option<&'static str>,
}
fn selected(key: &str, value: &str, settings: bool) -> Result<bool, Error> {
    let numeric = if settings {
        matches!(
            key,
            "maxbytes" | "maxconns" | "tcpport" | "udpport" | "num_threads" | "item_size_max"
        )
    } else {
        matches!(
            key,
            "pid"
                | "uptime"
                | "time"
                | "pointer_size"
                | "curr_connections"
                | "total_connections"
                | "curr_items"
                | "bytes"
                | "limit_maxbytes"
        )
    };
    if numeric {
        if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(Error::InvalidResponse);
        }
        let number = value.parse::<u64>().map_err(|_| Error::InvalidResponse)?;
        if (matches!(key, "tcpport" | "udpport") && number > 65535)
            || (key == "pointer_size" && ![32, 64].contains(&number))
        {
            return Err(Error::InvalidResponse);
        }
        return Ok(true);
    }
    if settings
        && matches!(
            key,
            "auth_enabled_sasl" | "shutdown_command" | "ssl_enabled" | "cas_enabled"
        )
    {
        return if matches!(value, "yes" | "no") {
            Ok(true)
        } else {
            Err(Error::InvalidResponse)
        };
    }
    if !settings && key == "version" {
        return if !value.is_empty()
            && value.len() <= 80
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
            && value.bytes().any(|b| b.is_ascii_digit())
        {
            Ok(true)
        } else {
            Err(Error::InvalidResponse)
        };
    }
    if !settings && matches!(key, "rusage_user" | "rusage_system") {
        let Some((whole, fraction)) = value.split_once('.') else {
            return Err(Error::InvalidResponse);
        };
        if whole.is_empty()
            || fraction.is_empty()
            || value.len() > 32
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|b| b.is_ascii_digit())
        {
            return Err(Error::InvalidResponse);
        }
        return Ok(true);
    }
    Ok(false)
}
fn parse(bytes: &[u8], settings: bool) -> Result<Reply, Error> {
    if bytes.len() > LIMIT || !bytes.ends_with(b"\r\n") {
        return Err(Error::InvalidResponse);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    let lines = text[..text.len() - 2].split("\r\n").collect::<Vec<_>>();
    if lines.len() == 1 {
        let error = match lines[0] {
            "ERROR" => Some("Command unsupported"),
            line if line.starts_with("CLIENT_ERROR ") => {
                Some("Server reported a client or access-policy error; raw text discarded")
            }
            line if line.starts_with("SERVER_ERROR ") => {
                Some("Server reported an error; raw text discarded")
            }
            _ => None,
        };
        if let Some(error) = error {
            return Ok(Reply {
                values: vec![],
                error: Some(error),
            });
        }
    }
    if lines.last() != Some(&"END") || lines.len() > 257 {
        return Err(Error::InvalidResponse);
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut values = Vec::new();
    for line in &lines[..lines.len() - 1] {
        if line.len() > 1024 || line.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        let (key, value) = line
            .strip_prefix("STAT ")
            .and_then(|line| line.split_once(' '))
            .ok_or(Error::InvalidResponse)?;
        if key.is_empty()
            || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !seen.insert(key)
        {
            return Err(Error::InvalidResponse);
        }
        if selected(key, value, settings)? {
            values.push(format!("{key}: {value}"));
        }
    }
    if !settings && !seen.contains("version") {
        return Err(Error::InvalidResponse);
    }
    Ok(Reply {
        values,
        error: None,
    })
}
fn tcp_reply(session: &mut Session<'_>, settings: bool) -> Result<Reply, Error> {
    let mut bytes = Vec::new();
    let mut line_start = 0;
    while bytes.len() < LIMIT {
        let scan_start = bytes.len().saturating_sub(1);
        bytes.extend(session.chunk((LIMIT - bytes.len()).min(2048))?);
        for end in scan_start..bytes.len().saturating_sub(1) {
            if &bytes[end..end + 2] != b"\r\n" {
                continue;
            }
            let line = &bytes[line_start..end];
            if line.len() > 1024 {
                return Err(Error::ByteLimit);
            }
            if line == b"END"
                || line == b"ERROR"
                || line.starts_with(b"CLIENT_ERROR ")
                || line.starts_with(b"SERVER_ERROR ")
            {
                if end + 2 != bytes.len() {
                    return Err(Error::InvalidResponse);
                }
                return parse(&bytes, settings);
            }
            line_start = end + 2;
        }
        if bytes.len() - line_start > 1026 {
            return Err(Error::ByteLimit);
        }
    }
    Err(Error::ByteLimit)
}
fn row(stats: Reply, settings: Result<Reply, Error>) -> ResultRow {
    let successful = stats.error.is_none();
    let mut details = Details::new();
    details.insert(
        "Statistics".into(),
        stats
            .error
            .map(|error| vec![error.into()])
            .unwrap_or(stats.values),
    );
    let (key, values) = match settings {
        Ok(reply) => (
            "Settings",
            reply
                .error
                .map(|error| vec![error.into()])
                .unwrap_or_else(|| {
                    if reply.values.is_empty() {
                        vec!["Complete response; no selected settings advertised".into()]
                    } else {
                        reply.values
                    }
                }),
        ),
        Err(error) => ("Settings assessment", vec![error.reason().into()]),
    };
    details.insert(key.into(), values);
    ResultRow {
        id: "native-memcached-metadata".into(), title: "Memcached statistics and security settings".into(),
        status: if successful {"risk_indicator"} else {"not_assessed"}.into(),
        severity: if successful {"low"} else {"info"}.into(), details,
        evidence: "Selected complete ASCII stats and stats settings responses from the pinned peer. Only typed allowlisted metadata is retained; paths and other settings are discarded. A metadata response without supplied credentials does not establish key/value access, effective authentication, TLS policy or CVE applicability. No cache contents, writes, credential attempts or returned-endpoint connections were performed".into(),
        recommendation: "Restrict datastore exposure; review advertised authentication and administrative settings against effective access policy".into(),
    }
}
pub fn tcp(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let result = (|| {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(b"stats\r\n")?;
        let stats = tcp_reply(&mut session, false)?;
        let settings = if stats.error.is_none() {
            session
                .send(b"stats settings\r\n")
                .and_then(|()| tcp_reply(&mut session, true))
        } else {
            Err(Error::InvalidResponse)
        };
        Ok(row(stats, settings))
    })();
    result.unwrap_or_else(|error| {
        crate::native_wire::failed(
            "native-memcached-metadata",
            "Memcached statistics and security settings",
            error,
        )
    })
}
#[derive(Default)]
struct Fragments {
    total: Option<usize>,
    parts: BTreeMap<usize, Vec<u8>>,
    bytes: usize,
}
impl Fragments {
    fn accept(&mut self, id: u16, packet: &[u8]) -> Result<Option<Vec<u8>>, Error> {
        if packet.len() < 8 || packet[..2] != id.to_be_bytes() {
            return Ok(None);
        }
        let sequence = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
        let total = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
        if !(1..=32).contains(&total)
            || sequence >= total
            || packet[6..8] != [0, 0]
            || self.total.is_some_and(|previous| previous != total)
        {
            return Err(Error::InvalidResponse);
        }
        self.total = Some(total);
        let body = &packet[8..];
        if let Some(previous) = self.parts.get(&sequence) {
            if previous != body {
                return Err(Error::InvalidResponse);
            }
            return Ok(None);
        }
        self.bytes += body.len();
        if self.bytes > LIMIT {
            return Err(Error::ByteLimit);
        }
        self.parts.insert(sequence, body.to_vec());
        if self.parts.len() == total {
            Ok(Some(self.parts.values().flatten().copied().collect()))
        } else {
            Ok(None)
        }
    }
}
fn udp_reply(session: &mut Datagram<'_>, id: u16, settings: bool) -> Result<Reply, Error> {
    let mut request = vec![];
    request.extend(id.to_be_bytes());
    request.extend([0, 0, 0, 1, 0, 0]);
    request.extend(if settings {
        b"stats settings\r\n".as_slice()
    } else {
        b"stats\r\n".as_slice()
    });
    session.send(&request)?;
    let mut fragments = Fragments::default();
    for _ in 0..64 {
        if let Some(bytes) = fragments.accept(id, &session.receive()?)? {
            return parse(&bytes, settings);
        }
    }
    Err(Error::ByteLimit)
}
pub fn udp(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> crate::advanced::UdpObservation {
    let result = (|| {
        if endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let mut random = [0; 2];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Connection)?;
        let id = u16::from_be_bytes(random);
        let stats = udp_reply(&mut session, id, false)?;
        let settings = if stats.error.is_none() {
            udp_reply(&mut session, id.wrapping_add(1), true)
        } else {
            Err(Error::InvalidResponse)
        };
        Ok(row(stats, settings))
    })();
    match result {
        Ok(row) => crate::advanced::UdpObservation{port:endpoint.address.port(),protocol:"Memcached".into(),status:"responded".into(),records:row.details.into_iter().flat_map(|(name,values)|values.into_iter().map(move|value|crate::advanced::Record{kind:"Memcached metadata".into(),name:name.clone(),value})).collect(),evidence:row.evidence},
        Err(error) => crate::advanced::UdpObservation{port:endpoint.address.port(),protocol:"Memcached (unverified)".into(),status:"unknown".into(),records:vec![crate::advanced::Record{kind:"Memcached metadata".into(),name:"Assessment".into(),value:error.reason().into()}],evidence:"No complete correlated metadata reply; missing fragments and invalid responses do not establish port state or effective access policy".into()},
    }
}
#[cfg(test)]
#[path = "native_memcached_tests.rs"]
mod tests;
