// SPDX-License-Identifier: AGPL-3.0-only
//! DRDA EXCSAT attributes only; no security negotiation, database or SQL operations.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
// Standard CP037 character mapping, independent of any server implementation.
const CP037: [char; 256] = [
    '\u{0}', '\u{1}', '\u{2}', '\u{3}', '\u{9c}', '\u{9}', '\u{86}', '\u{7f}', '\u{97}', '\u{8d}',
    '\u{8e}', '\u{b}', '\u{c}', '\u{d}', '\u{e}', '\u{f}', '\u{10}', '\u{11}', '\u{12}', '\u{13}',
    '\u{9d}', '\u{85}', '\u{8}', '\u{87}', '\u{18}', '\u{19}', '\u{92}', '\u{8f}', '\u{1c}',
    '\u{1d}', '\u{1e}', '\u{1f}', '\u{80}', '\u{81}', '\u{82}', '\u{83}', '\u{84}', '\u{a}',
    '\u{17}', '\u{1b}', '\u{88}', '\u{89}', '\u{8a}', '\u{8b}', '\u{8c}', '\u{5}', '\u{6}',
    '\u{7}', '\u{90}', '\u{91}', '\u{16}', '\u{93}', '\u{94}', '\u{95}', '\u{96}', '\u{4}',
    '\u{98}', '\u{99}', '\u{9a}', '\u{9b}', '\u{14}', '\u{15}', '\u{9e}', '\u{1a}', '\u{20}',
    '\u{a0}', '\u{e2}', '\u{e4}', '\u{e0}', '\u{e1}', '\u{e3}', '\u{e5}', '\u{e7}', '\u{f1}',
    '\u{a2}', '\u{2e}', '\u{3c}', '\u{28}', '\u{2b}', '\u{7c}', '\u{26}', '\u{e9}', '\u{ea}',
    '\u{eb}', '\u{e8}', '\u{ed}', '\u{ee}', '\u{ef}', '\u{ec}', '\u{df}', '\u{21}', '\u{24}',
    '\u{2a}', '\u{29}', '\u{3b}', '\u{ac}', '\u{2d}', '\u{2f}', '\u{c2}', '\u{c4}', '\u{c0}',
    '\u{c1}', '\u{c3}', '\u{c5}', '\u{c7}', '\u{d1}', '\u{a6}', '\u{2c}', '\u{25}', '\u{5f}',
    '\u{3e}', '\u{3f}', '\u{f8}', '\u{c9}', '\u{ca}', '\u{cb}', '\u{c8}', '\u{cd}', '\u{ce}',
    '\u{cf}', '\u{cc}', '\u{60}', '\u{3a}', '\u{23}', '\u{40}', '\u{27}', '\u{3d}', '\u{22}',
    '\u{d8}', '\u{61}', '\u{62}', '\u{63}', '\u{64}', '\u{65}', '\u{66}', '\u{67}', '\u{68}',
    '\u{69}', '\u{ab}', '\u{bb}', '\u{f0}', '\u{fd}', '\u{fe}', '\u{b1}', '\u{b0}', '\u{6a}',
    '\u{6b}', '\u{6c}', '\u{6d}', '\u{6e}', '\u{6f}', '\u{70}', '\u{71}', '\u{72}', '\u{aa}',
    '\u{ba}', '\u{e6}', '\u{b8}', '\u{c6}', '\u{a4}', '\u{b5}', '\u{7e}', '\u{73}', '\u{74}',
    '\u{75}', '\u{76}', '\u{77}', '\u{78}', '\u{79}', '\u{7a}', '\u{a1}', '\u{bf}', '\u{d0}',
    '\u{dd}', '\u{de}', '\u{ae}', '\u{5e}', '\u{a3}', '\u{a5}', '\u{b7}', '\u{a9}', '\u{a7}',
    '\u{b6}', '\u{bc}', '\u{bd}', '\u{be}', '\u{5b}', '\u{5d}', '\u{af}', '\u{a8}', '\u{b4}',
    '\u{d7}', '\u{7b}', '\u{41}', '\u{42}', '\u{43}', '\u{44}', '\u{45}', '\u{46}', '\u{47}',
    '\u{48}', '\u{49}', '\u{ad}', '\u{f4}', '\u{f6}', '\u{f2}', '\u{f3}', '\u{f5}', '\u{7d}',
    '\u{4a}', '\u{4b}', '\u{4c}', '\u{4d}', '\u{4e}', '\u{4f}', '\u{50}', '\u{51}', '\u{52}',
    '\u{b9}', '\u{fb}', '\u{fc}', '\u{f9}', '\u{fa}', '\u{ff}', '\u{5c}', '\u{f7}', '\u{53}',
    '\u{54}', '\u{55}', '\u{56}', '\u{57}', '\u{58}', '\u{59}', '\u{5a}', '\u{b2}', '\u{d4}',
    '\u{d6}', '\u{d2}', '\u{d3}', '\u{d5}', '\u{30}', '\u{31}', '\u{32}', '\u{33}', '\u{34}',
    '\u{35}', '\u{36}', '\u{37}', '\u{38}', '\u{39}', '\u{b3}', '\u{db}', '\u{dc}', '\u{d9}',
    '\u{da}', '\u{9f}',
];
fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() > 256 {
        return Err(Error::ByteLimit);
    }
    let value: String = bytes.iter().map(|b| CP037[usize::from(*b)]).collect();
    let value = value.trim_end_matches(' ');
    if value.is_empty() || value.len() > 380 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}
fn request() -> Vec<u8> {
    let mut body = vec![0, 0, 0x10, 0x41];
    body.extend([0, 12, 0x14, 0x04, 0x14, 0x03, 0, 7, 0x24, 0x07, 0, 7]);
    let length = body.len() as u16;
    body[..2].copy_from_slice(&length.to_be_bytes());
    let mut wire = (length + 6).to_be_bytes().to_vec();
    wire.extend([0xd0, 1, 0, 1]);
    wire.extend(body);
    wire
}
fn parse(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if bytes.len() < 4 || usize::from(word(bytes, 0)?) != bytes.len() || word(bytes, 2)? != 0x1443 {
        return Err(Error::InvalidResponse);
    }
    let mut at = 4;
    let mut seen = BTreeSet::new();
    let mut details = BTreeMap::new();
    while at < bytes.len() {
        let size = usize::from(word(bytes, at)?);
        let key = word(bytes, at + 2)?;
        if size < 4 || seen.len() >= 64 || !seen.insert(key) {
            return Err(Error::InvalidResponse);
        }
        let value = bytes.get(at + 4..at + size).ok_or(Error::InvalidResponse)?;
        at += size;
        match key {
            0x115e | 0x1147 | 0x116d | 0x115a => {
                let label = match key {
                    0x115e => "External name advertisement",
                    0x1147 => "Server class advertisement",
                    0x116d => "Server name advertisement",
                    _ => "Server release level advertisement",
                };
                details.insert(label.into(), vec![text(value)?]);
            }
            0x1404 => {
                if !value.len().is_multiple_of(4) || value.len() > 128 {
                    return Err(Error::InvalidResponse);
                }
                let mut managers = Vec::new();
                let mut ids = BTreeSet::new();
                for item in value.chunks_exact(4) {
                    let id = word(item, 0)?;
                    let level = word(item, 2)?;
                    if !ids.insert(id) {
                        return Err(Error::InvalidResponse);
                    }
                    managers.push(format!("0x{id:04x}: level {level}"));
                }
                details.insert("Manager level advertisements".into(), managers);
            }
            _ => (),
        }
    }
    if !details.contains_key("Server class advertisement")
        || !details.contains_key("Server release level advertisement")
    {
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
    session.send(&request())?;
    let header = session.exact(6)?;
    let length = usize::from(word(&header, 0)?);
    if !(10..=16384).contains(&length)
        || header[2] != 0xd0
        || header[3] != 2
        || word(&header, 4)? != 1
    {
        return Err(Error::InvalidResponse);
    }
    let details = parse(&session.exact(length - 6)?)?;
    Ok(ResultRow{id:"native-drda-info".into(),title:"DRDA server attribute advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned unchained DRDA EXCSAT request with AGENT/SQLAM manager offers, requiring a complete correlated DSS reply and EXCSATRD attribute lengths, unique codepoints and CP037 text. Class/release are required; release strings remain unmodified server advertisements rather than inferred database product versions or CVE proof. Chained/continued DSS, other code pages and unsupported reply flows remain unassessed. No ACCSEC, SECCHK, database selection, SQL, credentials, writes or returned-target request was attempted".into(),recommendation:"Review intended pre-authentication attribute disclosure and independently validate product identity, release applicability and access policy".into()})
}
#[cfg(test)]
#[path = "native_drda_tests.rs"]
mod tests;
