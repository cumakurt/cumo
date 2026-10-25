// SPDX-License-Identifier: AGPL-3.0-only
//! One DSI GetStatus metadata exchange; never opens an AFP session, volume or file.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};
fn word(bytes: &[u8], at: usize) -> Result<usize, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ) as usize)
}
pub(crate) fn macroman(bytes: &[u8]) -> Result<String, Error> {
    let value: String = bytes
        .iter()
        .map(|byte| {
            if *byte < 128 {
                char::from(*byte)
            } else {
                MAC_ROMAN[(*byte - 128) as usize]
            }
        })
        .collect();
    if value.chars().any(char::is_control) || value.len() > 512 {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn pascal(bytes: &[u8], cursor: &mut usize) -> Result<String, Error> {
    let length = *bytes.get(*cursor).ok_or(Error::InvalidResponse)? as usize;
    *cursor += 1;
    let end = cursor
        .checked_add(length)
        .filter(|end| *end <= bytes.len())
        .ok_or(Error::InvalidResponse)?;
    let value = macroman(&bytes[*cursor..end])?;
    *cursor = end;
    if value.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
struct Ranges {
    header: usize,
    values: Vec<(usize, usize)>,
}
impl Ranges {
    fn add(&mut self, start: usize, end: usize, total: usize) -> Result<(), Error> {
        if start < self.header
            || start >= end
            || end > total
            || self
                .values
                .iter()
                .any(|(other_start, other_end)| start < *other_end && end > *other_start)
        {
            return Err(Error::InvalidResponse);
        }
        self.values.push((start, end));
        Ok(())
    }
}
fn list(
    bytes: &[u8],
    start: usize,
    limit: usize,
    ranges: &mut Ranges,
) -> Result<Vec<String>, Error> {
    let count = *bytes.get(start).ok_or(Error::InvalidResponse)? as usize;
    if count > limit {
        return Err(Error::ByteLimit);
    }
    let mut cursor = start + 1;
    let mut values = Vec::new();
    let mut seen = BTreeSet::new();
    for _ in 0..count {
        let value = pascal(bytes, &mut cursor)?;
        if !seen.insert(value.to_ascii_lowercase()) {
            return Err(Error::InvalidResponse);
        }
        values.push(value);
    }
    ranges.add(start, cursor, bytes.len())?;
    Ok(values)
}
fn addresses(
    bytes: &[u8],
    start: usize,
    ranges: &mut Ranges,
) -> Result<(Vec<String>, usize), Error> {
    let count = *bytes.get(start).ok_or(Error::InvalidResponse)? as usize;
    if count > 16 {
        return Err(Error::ByteLimit);
    }
    let mut cursor = start + 1;
    let mut values = Vec::new();
    let mut unknown = 0;
    for _ in 0..count {
        let length = *bytes.get(cursor).ok_or(Error::InvalidResponse)? as usize;
        if length < 2 {
            return Err(Error::InvalidResponse);
        }
        let end = cursor
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or(Error::InvalidResponse)?;
        let kind = bytes[cursor + 1];
        let value = &bytes[cursor + 2..end];
        cursor = end;
        let rendered = match kind {
            1 if value.len() == 4 => {
                std::net::Ipv4Addr::new(value[0], value[1], value[2], value[3]).to_string()
            }
            2 if value.len() == 6 => {
                let ip = std::net::Ipv4Addr::new(value[0], value[1], value[2], value[3]);
                let port = u16::from_be_bytes([value[4], value[5]]);
                if port == 0 {
                    return Err(Error::InvalidResponse);
                }
                format!("{ip}:{port}")
            }
            3 if value.len() == 4 => format!(
                "AppleTalk network={}; node={}; socket={}",
                u16::from_be_bytes([value[0], value[1]]),
                value[2],
                value[3]
            ),
            4 => {
                let name = std::str::from_utf8(value).map_err(|_| Error::InvalidResponse)?;
                format!(
                    "DNS name: {}",
                    crate::targets::valid_host(name).map_err(|_| Error::InvalidResponse)?
                )
            }
            5 => {
                if let Ok(name) = std::str::from_utf8(value)
                    .map_err(|_| Error::InvalidResponse)
                    .and_then(|name| {
                        crate::targets::valid_host(name).map_err(|_| Error::InvalidResponse)
                    })
                {
                    format!("SSH tunnel name: {name}")
                } else if value.len() == 6 {
                    let ip = std::net::Ipv4Addr::new(value[0], value[1], value[2], value[3]);
                    let port = u16::from_be_bytes([value[4], value[5]]);
                    if port == 0 {
                        return Err(Error::InvalidResponse);
                    }
                    format!("SSH tunnel endpoint: {ip}:{port}")
                } else {
                    return Err(Error::InvalidResponse);
                }
            }
            6 if value.len() == 16 => std::net::Ipv6Addr::from(
                <[u8; 16]>::try_from(value).map_err(|_| Error::InvalidResponse)?,
            )
            .to_string(),
            7 if value.len() == 18 => {
                let ip = std::net::Ipv6Addr::from(
                    <[u8; 16]>::try_from(&value[..16]).map_err(|_| Error::InvalidResponse)?,
                );
                let port = u16::from_be_bytes([value[16], value[17]]);
                if port == 0 {
                    return Err(Error::InvalidResponse);
                }
                format!("[{ip}]:{port}")
            }
            1 | 2 | 3 | 6 | 7 => return Err(Error::InvalidResponse),
            _ => {
                unknown += 1;
                continue;
            }
        };
        values.push(rendered);
    }
    ranges.add(start, cursor, bytes.len())?;
    Ok((values, unknown))
}
fn parse(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if bytes.len() < 20 || bytes.len() > 8192 {
        return Err(Error::InvalidResponse);
    }
    let flags = word(bytes, 8)?;
    let mut cursor = 10;
    let server = pascal(bytes, &mut cursor)?;
    if bytes[10] > 31 {
        return Err(Error::InvalidResponse);
    }
    cursor = cursor.div_ceil(2) * 2;
    let signature = word(bytes, cursor)?;
    let network = word(bytes, cursor + 2)?;
    let directories = word(bytes, cursor + 4)?;
    let utf8 = word(bytes, cursor + 6)?;
    let mut ranges = Ranges {
        header: cursor + 8,
        values: Vec::new(),
    };
    let machine_start = word(bytes, 0)?;
    let mut machine_end = machine_start;
    let machine = pascal(bytes, &mut machine_end)?;
    ranges.add(machine_start, machine_end, bytes.len())?;
    let versions = list(bytes, word(bytes, 2)?, 32, &mut ranges)?;
    if versions.is_empty() {
        return Err(Error::InvalidResponse);
    }
    let uams = list(bytes, word(bytes, 4)?, 32, &mut ranges)?;
    let icon = word(bytes, 6)?;
    if icon != 0 {
        ranges.add(icon, icon + 256, bytes.len())?;
    }
    if signature != 0 {
        ranges.add(signature, signature + 16, bytes.len())?;
    } else if flags & 0x10 != 0 {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::from([
        ("Short server name advertisement".into(), vec![server]),
        ("Machine type advertisement".into(), vec![machine]),
        ("AFP version advertisements".into(), versions),
        ("User authentication module advertisements".into(), uams),
        (
            "Server flag advertisements".into(),
            vec![format!(
                "0x{flags:04x}; advertised feature bits, not authorization or enforcement proof"
            )],
        ),
    ]);
    if network != 0 {
        let (values, unknown) = addresses(bytes, network, &mut ranges)?;
        details.insert("Network endpoint advertisements".into(), values);
        if unknown > 0 {
            details.insert(
                "Unsupported network address records".into(),
                vec![format!("{unknown}; payloads discarded")],
            );
        }
    } else if flags & 0x20 != 0 {
        return Err(Error::InvalidResponse);
    }
    if directories != 0 {
        let values = list(bytes, directories, 16, &mut ranges)?;
        details.insert("Directory-service name advertisements".into(), values);
    }
    if utf8 != 0 {
        let length = word(bytes, utf8)?;
        if length == 0 || length > 512 {
            return Err(Error::ByteLimit);
        }
        let end = utf8 + 2 + length;
        let value = std::str::from_utf8(bytes.get(utf8 + 2..end).ok_or(Error::InvalidResponse)?)
            .map_err(|_| Error::InvalidResponse)?;
        if value.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        ranges.add(utf8, end, bytes.len())?;
        details.insert("UTF-8 server name advertisement".into(), vec![value.into()]);
    } else if flags & 0x200 != 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(details)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut id = [0; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut id))
        .map_err(|_| Error::Connection)?;
    let mut request = vec![0, 3, id[0], id[1], 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0];
    request.extend([15, 0]);
    session.send(&request)?;
    let header = session.exact(16)?;
    if header[..2] != [1, 3] || header[2..4] != id {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_be_bytes(
        header[8..12]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ) as usize;
    if length > 8192 {
        return Err(Error::ByteLimit);
    }
    let body = session.exact(length)?;
    let code = i32::from_be_bytes(
        header[4..8]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    if code != 0 {
        let mut row = crate::native_wire::failed(
            "native-afp-server-info",
            "AFP server status advertisements",
            Error::InvalidResponse,
        );
        row.details
            .insert("DSI status error code".into(), vec![code.to_string()]);
        return Ok(row);
    }
    Ok(ResultRow{id:"native-afp-server-info".into(),title:"AFP server status advertisements".into(),status:"observed".into(),severity:"info".into(),details:parse(&body)?,evidence:"One pinned DSI GetStatus carrying only AFP GetSrvrInfo, with fresh request-ID and exact supported reply framing. A bounded modern status profile validates required offset tables, nonoverlapping selected segments, Pascal/MacRoman and UTF-8 strings, unique bounded AFP/UAM lists and selected typed network advertisements. Signatures, icons, unknown address payloads and unrelated bytes are discarded. Names, flags, UAMs and endpoints remain advertisements, not successful authentication, enabled service enforcement, verified machine/OS/product, reachable interfaces or CVE proof. Older status layouts remain unassessed. No DSI open session, login, volume/share/file listing, read/write, returned-name resolution or returned-target request is sent. Known TLS is preserved".into(),recommendation:"Restrict intended AFP metadata exposure and independently validate accepted authentication, transport and actual volume/file authorization".into()})
}
// Standard MacRoman character mapping; metadata is never treated as executable content.
const MAC_ROMAN: [char; 128] = [
    '\u{c4}', '\u{c5}', '\u{c7}', '\u{c9}', '\u{d1}', '\u{d6}', '\u{dc}', '\u{e1}', '\u{e0}',
    '\u{e2}', '\u{e4}', '\u{e3}', '\u{e5}', '\u{e7}', '\u{e9}', '\u{e8}', '\u{ea}', '\u{eb}',
    '\u{ed}', '\u{ec}', '\u{ee}', '\u{ef}', '\u{f1}', '\u{f3}', '\u{f2}', '\u{f4}', '\u{f6}',
    '\u{f5}', '\u{fa}', '\u{f9}', '\u{fb}', '\u{fc}', '\u{2020}', '\u{b0}', '\u{a2}', '\u{a3}',
    '\u{a7}', '\u{2022}', '\u{b6}', '\u{df}', '\u{ae}', '\u{a9}', '\u{2122}', '\u{b4}', '\u{a8}',
    '\u{2260}', '\u{c6}', '\u{d8}', '\u{221e}', '\u{b1}', '\u{2264}', '\u{2265}', '\u{a5}',
    '\u{b5}', '\u{2202}', '\u{2211}', '\u{220f}', '\u{3c0}', '\u{222b}', '\u{aa}', '\u{ba}',
    '\u{3a9}', '\u{e6}', '\u{f8}', '\u{bf}', '\u{a1}', '\u{ac}', '\u{221a}', '\u{192}', '\u{2248}',
    '\u{2206}', '\u{ab}', '\u{bb}', '\u{2026}', '\u{a0}', '\u{c0}', '\u{c3}', '\u{d5}', '\u{152}',
    '\u{153}', '\u{2013}', '\u{2014}', '\u{201c}', '\u{201d}', '\u{2018}', '\u{2019}', '\u{f7}',
    '\u{25ca}', '\u{ff}', '\u{178}', '\u{2044}', '\u{20ac}', '\u{2039}', '\u{203a}', '\u{fb01}',
    '\u{fb02}', '\u{2021}', '\u{b7}', '\u{201a}', '\u{201e}', '\u{2030}', '\u{c2}', '\u{ca}',
    '\u{c1}', '\u{cb}', '\u{c8}', '\u{cd}', '\u{ce}', '\u{cf}', '\u{cc}', '\u{d3}', '\u{d4}',
    '\u{f8ff}', '\u{d2}', '\u{da}', '\u{db}', '\u{d9}', '\u{131}', '\u{2c6}', '\u{2dc}', '\u{af}',
    '\u{2d8}', '\u{2d9}', '\u{2da}', '\u{b8}', '\u{2dd}', '\u{2db}', '\u{2c7}',
];
#[cfg(test)]
#[path = "native_afp_tests.rs"]
mod tests;
