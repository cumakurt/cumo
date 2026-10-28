// SPDX-License-Identifier: AGPL-3.0-only
//! HH3C/H3C locally-defined user MIB advertisements with mandatory password redaction.
//!
//! After a successful SNMPv2c community context, walks the hh3c-user (and legacy
//! h3c-user) username column. Usernames and privilege levels may be retained;
//! every password OCTET STRING is replaced with `[redacted]` before retention.
use crate::protocol_checks::ResultRow;
use std::{
    collections::BTreeMap,
    io::Read,
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

const ID: &str = "native-snmp-hh3c-logins";
const TITLE: &str = "HH3C SNMP locally-defined login advertisements";
const RECOMMENDATION: &str = "Restrict SNMP write/read community exposure, migrate off cleartext hh3c-user password columns, and rotate any locally-defined device accounts";
const EVIDENCE: &str = "One bounded SNMPv2c GETNEXT walk of the hh3c-user (and legacy h3c-user) username column on a selected UDP/161 peer using a fresh audit community. At most 32 username advertisements are retained with optional level; every password value is replaced with [redacted] before retention. Community strings, plaintext/ciphertext/sha256 password material and raw OIDs never enter result rows. No SET, account mutation or returned-target follow-up.";
const REDACTED: &str = "[redacted]";
const MAX_ADS: usize = 32;
const HH3C_USER_NAME: &[u32] = &[1, 3, 6, 1, 4, 1, 25506, 2, 12, 1, 1, 1, 1];
const HH3C_USER_PASSWORD: &[u32] = &[1, 3, 6, 1, 4, 1, 25506, 2, 12, 1, 1, 1, 2];
const HH3C_USER_LEVEL: &[u32] = &[1, 3, 6, 1, 4, 1, 25506, 2, 12, 1, 1, 1, 4];
const H3C_USER_NAME: &[u32] = &[1, 3, 6, 1, 4, 1, 2011, 10, 2, 12, 1, 1, 1, 1];
const H3C_USER_PASSWORD: &[u32] = &[1, 3, 6, 1, 4, 1, 2011, 10, 2, 12, 1, 1, 1, 2];
const H3C_USER_LEVEL: &[u32] = &[1, 3, 6, 1, 4, 1, 2011, 10, 2, 12, 1, 1, 1, 4];

type Oid = Vec<u32>;

#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Text(String),
    Number(u64),
    End,
    Other,
}

struct Ber<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Ber<'a> {
    fn item(&mut self) -> Option<(u8, &'a [u8])> {
        let tag = *self.bytes.get(self.at)?;
        let first = *self.bytes.get(self.at + 1)?;
        self.at += 2;
        let length = if first < 128 {
            usize::from(first)
        } else {
            let count = usize::from(first & 127);
            if count == 0 || count > 2 {
                return None;
            }
            let mut value = 0usize;
            for _ in 0..count {
                value = value
                    .checked_mul(256)?
                    .checked_add(usize::from(*self.bytes.get(self.at)?))?;
                self.at += 1;
            }
            value
        };
        let end = self.at.checked_add(length)?;
        let bytes = self.bytes.get(self.at..end)?;
        self.at = end;
        Some((tag, bytes))
    }
    fn take(&mut self, tag: u8) -> Option<&'a [u8]> {
        let (actual, bytes) = self.item()?;
        (actual == tag).then_some(bytes)
    }
    fn done(&self) -> Option<()> {
        (self.at == self.bytes.len()).then_some(())
    }
}

fn number(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 9 || bytes[0] & 128 != 0 {
        return None;
    }
    bytes.iter().try_fold(0u64, |value, b| {
        value.checked_mul(256)?.checked_add(u64::from(*b))
    })
}

fn oid(bytes: &[u8]) -> Option<Oid> {
    if bytes.first() != Some(&43) || bytes.len() > 128 {
        return None;
    }
    let mut values = vec![1, 3];
    let mut at = 1;
    while at < bytes.len() {
        let mut value = 0u32;
        let mut count = 0;
        loop {
            let byte = *bytes.get(at)?;
            at += 1;
            count += 1;
            if count > 5 || (count == 1 && byte == 128) {
                return None;
            }
            value = value.checked_mul(128)?.checked_add(u32::from(byte & 127))?;
            if byte & 128 == 0 {
                break;
            }
        }
        values.push(value);
        if values.len() > 64 {
            return None;
        }
    }
    Some(values)
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else if body.len() < 256 {
        out.extend([129, body.len() as u8]);
    } else {
        out.push(130);
        out.extend((body.len() as u16).to_be_bytes());
    }
    out.extend(body);
    out
}

fn integer(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
    let mut value = bytes[start..].to_vec();
    if value[0] & 128 != 0 {
        value.insert(0, 0);
    }
    tlv(2, &value)
}

fn encode_oid(values: &[u32]) -> Vec<u8> {
    let mut body = vec![43];
    for value in &values[2..] {
        let mut v = *value;
        let mut bytes = vec![(v & 127) as u8];
        while v > 127 {
            v >>= 7;
            bytes.push((v & 127) as u8 | 128);
        }
        bytes.reverse();
        body.extend(bytes);
    }
    tlv(6, &body)
}

fn pdu_request(tag: u8, community: &str, id: u32, column: &[u32]) -> Vec<u8> {
    let mut binding = encode_oid(column);
    binding.extend([5, 0]);
    let mut pdu = integer(id);
    pdu.extend(integer(0));
    pdu.extend(integer(0));
    pdu.extend(tlv(48, &tlv(48, &binding)));
    let mut message = integer(1);
    message.extend(tlv(4, community.as_bytes()));
    message.extend(tlv(tag, &pdu));
    tlv(48, &message)
}

fn response(packet: &[u8], community: &str, id: u64) -> Option<(Oid, Value)> {
    if packet.len() > 8192 {
        return None;
    }
    let mut root = Ber {
        bytes: packet,
        at: 0,
    };
    let body = root.take(48)?;
    root.done()?;
    let mut message = Ber { bytes: body, at: 0 };
    if number(message.take(2)?)? != 1 || message.take(4)? != community.as_bytes() {
        return None;
    }
    let pdu = message.take(162)?;
    message.done()?;
    let mut pdu = Ber { bytes: pdu, at: 0 };
    if number(pdu.take(2)?)? != id || number(pdu.take(2)?)? != 0 || number(pdu.take(2)?)? != 0 {
        return None;
    }
    let bindings = pdu.take(48)?;
    pdu.done()?;
    let mut list = Ber {
        bytes: bindings,
        at: 0,
    };
    let mut item = Ber {
        bytes: list.take(48)?,
        at: 0,
    };
    list.done()?;
    let name = oid(item.take(6)?)?;
    let (tag, body) = item.item()?;
    item.done()?;
    let value = match tag {
        4 => match std::str::from_utf8(body) {
            Ok(text)
                if text.len() <= 256
                    && !text.chars().any(char::is_control)
                    && !text.contains(community) =>
            {
                Value::Text(text.into())
            }
            Ok(text) if !text.is_empty() => Value::Other, // secret-shaped / community-bearing
            _ => Value::Other,
        },
        2 | 65 | 66 | 67 => Value::Number(number(body)?),
        5 if body.is_empty() => Value::Other,
        128..=130 if body.is_empty() => Value::End,
        _ => Value::Other,
    };
    Some((name, value))
}

fn under<'a>(prefix: &[u32], oid: &'a [u32]) -> Option<&'a [u32]> {
    oid.strip_prefix(prefix)
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "HH3C SNMP login advertisements were not assessed: {reason}. No password material was retained"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn exchange(
    socket: &UdpSocket,
    community: &str,
    tag: u8,
    oid: &[u32],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Option<(Oid, Value)> {
    let mut random = [0; 4];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut random)
        .ok()?;
    let id = (u32::from_be_bytes(random) & 0x7fffffff).max(1);
    let packet = pdu_request(tag, community, id, oid);
    socket
        .set_read_timeout(Some(Duration::from_millis(80)))
        .ok()?;
    socket
        .set_write_timeout(Some(Duration::from_millis(80)))
        .ok()?;
    socket.send(&packet).ok()?;
    let query_deadline = deadline.min(Instant::now() + Duration::from_millis(250));
    let mut buffer = [0; 8193];
    loop {
        if !active() || Instant::now() >= query_deadline {
            return None;
        }
        match socket.recv(&mut buffer) {
            Ok(size) => return response(&buffer[..size], community, u64::from(id)),
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                ) =>
            {
                continue;
            }
            Err(_) => return None,
        }
    }
}

/// Build a redacted advertisement line for fixtures and live projection.
pub fn redact_login(username: &str, level: Option<u64>) -> String {
    let mut line = format!("username={username}; password={REDACTED}");
    if let Some(level) = level {
        line.push_str(&format!("; level={level}"));
    }
    line
}

fn walk_users(
    socket: &UdpSocket,
    community: &str,
    name_oid: &[u32],
    password_oid: &[u32],
    level_oid: &[u32],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Vec<String> {
    let mut cursor = name_oid.to_vec();
    let mut ads = Vec::new();
    for _ in 0..MAX_ADS {
        if !active() || Instant::now() >= deadline {
            break;
        }
        let Some((oid, value)) = exchange(socket, community, 161, &cursor, deadline, active) else {
            break;
        };
        let Some(index) = under(name_oid, &oid) else {
            break;
        };
        let Value::Text(username) = value else {
            break;
        };
        if username.is_empty() || username.len() > 64 {
            break;
        }
        let mut password_target = password_oid.to_vec();
        password_target.extend_from_slice(index);
        let password_present = exchange(socket, community, 160, &password_target, deadline, active)
            .is_some_and(|(got, value)| {
                under(password_oid, &got).is_some_and(|idx| idx == index)
                    && !matches!(value, Value::End)
                    && value != Value::Text(String::new())
            });
        let mut level_target = level_oid.to_vec();
        level_target.extend_from_slice(index);
        let level = exchange(socket, community, 160, &level_target, deadline, active).and_then(
            |(got, value)| {
                under(level_oid, &got).filter(|idx| *idx == index)?;
                match value {
                    Value::Number(n) if n <= 15 => Some(n),
                    _ => None,
                }
            },
        );
        let mut line = redact_login(&username, level);
        if password_present && level.is_none() {
            line.push_str("; password_column=present");
        }
        ads.push(line);
        cursor = oid;
    }
    ads
}

pub fn run(
    peer: SocketAddr,
    community: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || community.is_empty() || community.len() > 256 || community.contains('\0') {
        return vec![];
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(2));
    let bind = if peer.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let Ok(socket) = UdpSocket::bind(bind) else {
        return vec![unassessed("local UDP socket could not be created")];
    };
    if socket.connect(peer).is_err() {
        return vec![unassessed("selected SNMP peer could not be connected")];
    }
    let mut ads = walk_users(
        &socket,
        community,
        HH3C_USER_NAME,
        HH3C_USER_PASSWORD,
        HH3C_USER_LEVEL,
        deadline,
        active,
    );
    if ads.is_empty() {
        ads = walk_users(
            &socket,
            community,
            H3C_USER_NAME,
            H3C_USER_PASSWORD,
            H3C_USER_LEVEL,
            deadline,
            active,
        );
    }
    if ads.is_empty() {
        return vec![unassessed(
            "no hh3c-user or legacy h3c-user username advertisements were returned",
        )];
    }
    ads.truncate(MAX_ADS);
    let encoded = serde_json::to_string(&ads).unwrap_or_default();
    if encoded.contains(community) {
        return vec![unassessed(
            "community reflection was rejected before retention",
        )];
    }
    let mut details = BTreeMap::new();
    details.insert("Login advertisements".into(), ads);
    details.insert(
        "Redaction".into(),
        vec!["password values replaced with [redacted]; community discarded".into()],
    );
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        details,
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
    }]
}

#[cfg(test)]
#[path = "native_snmp_hh3c_logins_tests.rs"]
mod tests;
