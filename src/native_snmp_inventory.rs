// SPDX-License-Identifier: AGPL-3.0-only
//! Typed metadata only after a fresh successful configured SNMPv2c audit.
use crate::protocol_checks::ResultRow;
use std::{
    collections::BTreeMap,
    io::Read,
    net::UdpSocket,
    time::{Duration, Instant},
};
type Oid = Vec<u32>;
#[derive(Debug, Clone, PartialEq, Eq)]
enum Value {
    Text(String),
    Number(u64),
    End,
    Ignored,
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
            if count == 0 || count > 2 || *self.bytes.get(self.at)? == 0 {
                return None;
            }
            let mut value = 0usize;
            for _ in 0..count {
                value = value
                    .checked_mul(256)?
                    .checked_add(usize::from(*self.bytes.get(self.at)?))?;
                self.at += 1;
            }
            if value < 128 {
                return None;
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
    if bytes.is_empty()
        || bytes.len() > 9
        || bytes[0] & 128 != 0
        || (bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 128 == 0)
    {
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
fn request(community: &str, id: u32, columns: &[Oid]) -> Vec<u8> {
    let mut bindings = Vec::new();
    for column in columns {
        let mut binding = encode_oid(column);
        binding.extend([5, 0]);
        bindings.extend(tlv(48, &binding));
    }
    let mut pdu = integer(id);
    pdu.extend(integer(0));
    pdu.extend(integer(8));
    pdu.extend(tlv(48, &bindings));
    let mut message = integer(1);
    message.extend(tlv(4, community.as_bytes()));
    message.extend(tlv(165, &pdu));
    tlv(48, &message)
}
fn opaque_oid(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 128 {
        return false;
    }
    let mut at = 0;
    while at < bytes.len() {
        let mut count = 0;
        let mut value = 0u64;
        loop {
            let Some(&byte) = bytes.get(at) else {
                return false;
            };
            at += 1;
            count += 1;
            if count > 5 || (count == 1 && byte == 128) {
                return false;
            }
            let Some(next) = value
                .checked_mul(128)
                .and_then(|v| v.checked_add(u64::from(byte & 127)))
            else {
                return false;
            };
            value = next;
            if byte & 128 == 0 {
                break;
            }
        }
    }
    true
}
fn response(packet: &[u8], community: &str, id: u64) -> Option<Vec<(Oid, Value)>> {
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
    let mut values = Vec::new();
    while list.at < list.bytes.len() {
        if values.len() >= 64 {
            return None;
        }
        let mut item = Ber {
            bytes: list.take(48)?,
            at: 0,
        };
        let name = oid(item.take(6)?)?;
        let (tag, body) = item.item()?;
        item.done()?;
        let value = match tag {
            4 => match std::str::from_utf8(body) {
                Ok(text)
                    if text.len() <= 512
                        && !text.chars().any(char::is_control)
                        && (community.is_empty() || !text.contains(community)) =>
                {
                    Value::Text(text.into())
                }
                _ => Value::Ignored,
            },
            5 if body.is_empty() => Value::Ignored,
            6 if opaque_oid(body) => Value::Ignored,
            64 if body.len() == 4 => Value::Ignored,
            68 => Value::Ignored,
            70 => {
                number(body)?;
                Value::Ignored
            }
            2 | 65 | 66 | 67 => Value::Number(number(body)?),
            128..=130 if body.is_empty() => Value::End,
            _ => return None,
        };
        values.push((name, value));
    }
    Some(values)
}
fn base(id: &str, title: &str) -> ResultRow {
    crate::native_wire::failed(id, title, crate::native_wire::Error::InvalidResponse)
}
struct Profile {
    id: &'static str,
    title: &'static str,
    root: &'static [u32],
    columns: &'static [u32],
    names: &'static [&'static str],
    text_column: u32,
}
const PROFILES: [Profile; 7] = [
    Profile {
        id: "native-snmp-interfaces",
        title: "SNMP interface advertisements",
        root: &[1, 3, 6, 1, 2, 1, 2, 2, 1],
        columns: &[2, 3, 7, 8],
        names: &["description", "type", "admin-status", "oper-status"],
        text_column: 2,
    },
    Profile {
        id: "native-snmp-processes",
        title: "SNMP host-resources process advertisements",
        root: &[1, 3, 6, 1, 2, 1, 25, 4, 2, 1],
        columns: &[2, 7],
        names: &["name", "status"],
        text_column: 2,
    },
    Profile {
        id: "native-snmp-software",
        title: "SNMP host-resources software advertisements",
        root: &[1, 3, 6, 1, 2, 1, 25, 6, 3, 1],
        columns: &[2, 4],
        names: &["name", "type"],
        text_column: 2,
    },
    Profile {
        id: "native-snmp-tcp",
        title: "SNMP TCP state and local-port advertisements",
        root: &[1, 3, 6, 1, 2, 1, 6, 13, 1],
        columns: &[1, 3],
        names: &["state", "local-port"],
        text_column: 0,
    },
    Profile {
        id: "native-snmp-lanman-services",
        title: "SNMP LAN Manager service advertisements",
        root: &[1, 3, 6, 1, 4, 1, 77, 1, 2, 3, 1],
        columns: &[1, 2, 3],
        names: &["name", "installation-state", "operating-state"],
        text_column: 1,
    },
    Profile {
        id: "native-snmp-lanman-shares",
        title: "SNMP LAN Manager share-name advertisements",
        root: &[1, 3, 6, 1, 4, 1, 77, 1, 2, 27, 1],
        columns: &[1],
        names: &["name"],
        text_column: 1,
    },
    Profile {
        id: "native-snmp-lanman-users",
        title: "SNMP LAN Manager account-name advertisements",
        root: &[1, 3, 6, 1, 4, 1, 77, 1, 2, 25, 1],
        columns: &[1],
        names: &["name"],
        text_column: 1,
    },
];
fn project(profile: &Profile, values: Vec<(Oid, Value)>) -> Option<ResultRow> {
    let mut records = BTreeMap::<Vec<u32>, BTreeMap<&str, Value>>::new();
    let mut outside = 0;
    for (oid, value) in values {
        if value == Value::End {
            outside += 1;
            continue;
        }
        let Some(suffix) = oid.strip_prefix(profile.root) else {
            outside += 1;
            continue;
        };
        let (&column, index) = suffix.split_first()?;
        let Some(position) = profile.columns.iter().position(|c| *c == column) else {
            outside += 1;
            continue;
        };
        let lanman = profile.root.starts_with(&[1, 3, 6, 1, 4, 1, 77]);
        let valid_index = if lanman {
            // SMIv1 DisplayString INDEX carries a length prefix, not an integer ID.
            let maximum = match profile.id {
                "native-snmp-lanman-services" => 15,
                "native-snmp-lanman-shares" => 12,
                _ => 20,
            };
            index.first().is_some_and(|length| {
                *length > 0
                    && *length <= maximum
                    && index.len() == *length as usize + 1
                    && index[1..].iter().all(|part| (32..=126).contains(part))
            })
        } else {
            index.len() == 1
        };
        if (profile.text_column == 0
            && (index.len() != 10
                || index[..4].iter().chain(&index[5..9]).any(|v| *v > 255)
                || index[4] > 65535
                || index[9] > 65535))
            || (profile.text_column != 0 && !valid_index)
        {
            return None;
        }
        if value == Value::Ignored {
            return None;
        }
        if (column == profile.text_column) != matches!(value, Value::Text(_)) {
            return None;
        }
        if lanman {
            match &value {
                Value::Text(text)
                    if text
                        .as_bytes()
                        .iter()
                        .copied()
                        .map(u32::from)
                        .eq(index[1..].iter().copied()) => {}
                Value::Number(number) if (1..=4).contains(number) => {}
                _ => return None,
            }
        }
        let fields = records.entry(index.to_vec()).or_default();
        if let Some(previous) = fields.insert(profile.names[position], value.clone())
            && previous != value
        {
            return None;
        }
        if records.len() > 32 {
            return None;
        }
    }
    let count = records.len();
    let mut displayed = Vec::new();
    let mut omitted = 0;
    for (index, fields) in records.into_values().take(16).enumerate() {
        let mut entry = serde_json::Map::new();
        entry.insert("record".into(), serde_json::json!(index + 1));
        for (name, value) in fields {
            entry.insert(
                name.into(),
                match value {
                    Value::Text(v) => serde_json::json!(v),
                    Value::Number(v) => serde_json::json!(v),
                    Value::End | Value::Ignored => return None,
                },
            );
        }
        let entry = serde_json::Value::Object(entry).to_string();
        if entry.len() <= 512 {
            displayed.push(entry);
        } else {
            omitted += 1;
        }
    }
    let mut row = base(profile.id, profile.title);
    row.status = if count > 0 {
        "observed"
    } else {
        "not_assessed"
    }
    .into();
    row.details = BTreeMap::from([
        ("Returned metadata advertisements".into(), displayed),
        (
            "Scope and limits".into(),
            vec![format!(
                "{count} distinct returned row indexes; first 16 displayed; {omitted} oversized rows omitted; {outside} outside/end-of-view values discarded; one GETBULK with 8 repetitions, no complete-table claim"
            )],
        ),
    ]);
    row.details.retain(|_, v| !v.is_empty());
    row.evidence="One bounded SNMPv2c GETBULK uses only the already connected selected peer and fresh successful configured audit context. Message version, community, request ID, error status, complete canonical BER, OID column/index shape and value types are checked. At most eight repetitions of fixed metadata columns are requested; only returned fragments are summarized, not complete tables. Community, raw OIDs/address-bearing indexes, command lines, paths and unrelated values are discarded. Software/process/interface/state names and numbers are advertisements, not Windows/OS identity, effective file/network access, current availability, patch state or a vulnerability. No SET, process action, traffic capture, returned-address connection, target expansion or stored credential replay occurs".into();
    row.recommendation="Review authorized management metadata exposure and compare returned fragments with trusted administration inventory".into();
    Some(row)
}
pub fn run(
    socket: &UdpSocket,
    community: &str,
    initial: &[u8],
    initial_id: u64,
    original_deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let deadline = original_deadline.min(Instant::now() + Duration::from_secs(2));
    let mut rows = Vec::new();
    let mut system = base(
        "native-snmp-sysdescr",
        "SNMP system description advertisement",
    );
    if let Some(values) = response(initial, community, initial_id)
        && let [(oid, Value::Text(text))] = values.as_slice()
        && oid == &[1, 3, 6, 1, 2, 1, 1, 1, 0]
        && !text.is_empty()
    {
        system.status = "observed".into();
        system.details.insert(
            "System description advertisement".into(),
            vec![text.clone()],
        );
        system.evidence="Typed system-description text from the already accepted fresh selected SNMPv2c audit GET, without a repeated query or credential replay. Complete message/community/request/OID/type framing is validated; the community is not retained. Text is an unverified system advertisement, not OS, build, patch, effective authorization or CVE proof. Further bounded fixed-column metadata requests are reported separately; no SET or returned-target access occurs".into();
    }
    rows.push(system);
    for profile in &PROFILES {
        let result = (|| {
            if !active() || Instant::now() >= deadline {
                return None;
            }
            let mut random = [0; 4];
            std::fs::File::open("/dev/urandom")
                .ok()?
                .read_exact(&mut random)
                .ok()?;
            let id = (u32::from_be_bytes(random) & 0x7fffffff).max(1);
            let columns = profile
                .columns
                .iter()
                .map(|column| {
                    let mut oid = profile.root.to_vec();
                    oid.push(*column);
                    oid
                })
                .collect::<Vec<_>>();
            let request = request(community, id, &columns);
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .ok()?;
            socket
                .set_write_timeout(Some(Duration::from_millis(50)))
                .ok()?;
            socket.send(&request).ok()?;
            let query_deadline = deadline.min(Instant::now() + Duration::from_millis(250));
            let mut buffer = [0; 8193];
            loop {
                if !active() || Instant::now() >= query_deadline {
                    return None;
                }
                match socket.recv(&mut buffer) {
                    Ok(size) => {
                        return project(
                            profile,
                            response(&buffer[..size], community, u64::from(id))?,
                        );
                    }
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
        })();
        rows.push(result.unwrap_or_else(|| base(profile.id, profile.title)));
    }
    rows
}
pub fn udp_records(
    rows: &[ResultRow],
    summary: [usize; 3],
    capacity: usize,
) -> Vec<crate::advanced::Record> {
    let capacity = capacity.min(64);
    if capacity == 0 {
        return vec![];
    }
    let mut records = vec![crate::advanced::Record {
        kind: "SNMP audit".into(),
        name: "fresh_attempt_summary".into(),
        value: format!(
            "{} configured attempts; {} accepted attempt records; {} errors; no credential values or usernames retained",
            summary[0], summary[1], summary[2]
        ),
    }];
    let mut omitted = 0;
    let limit = capacity.saturating_sub(1).max(1);
    if crate::protocol_checks::validate(rows) {
        for row in rows {
            if records.len() < limit {
                records.push(crate::advanced::Record {
                    kind: "SNMP inventory".into(),
                    name: format!("{}/status", row.id),
                    value: row.status.clone(),
                });
            } else {
                omitted += 1;
            }
            for (key, values) in &row.details {
                omitted += values.len().saturating_sub(8);
                for value in values.iter().take(8) {
                    if records.len() < limit {
                        records.push(crate::advanced::Record {
                            kind: "SNMP inventory".into(),
                            name: format!("{}/{key}", row.id),
                            value: value.clone(),
                        });
                    } else {
                        omitted += 1;
                    }
                }
            }
        }
    } else {
        omitted += rows.len();
    }
    if omitted > 0 && records.len() < capacity {
        records.push(crate::advanced::Record {kind:"SNMP inventory".into(),name:"projection_limits".into(),value:format!("{omitted} metadata values/statuses omitted; UDP projection displays at most 8 values per field within the shared 64-record cap; this is not a complete inventory")});
    }
    records
}

#[cfg(test)]
#[path = "native_snmp_inventory_tests.rs"]
mod tests;
