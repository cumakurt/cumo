// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed RPCAP null-profile interface metadata only; never capture, credentials or data channels.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
const AUTH: &[u8] = &[0, 8, 0, 0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0];
const INTERFACES: &[u8] = &[0, 2, 0, 0, 0, 0, 0, 0];
struct Cursor<'a> {
    bytes: &'a [u8],
}
impl<'a> Cursor<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let bytes = self.bytes.get(..len).ok_or(Error::InvalidResponse)?;
        self.bytes = &self.bytes[len..];
        Ok(bytes)
    }
    fn word(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }
    fn dword(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
}
struct Frame {
    kind: u8,
    value: u16,
    body: Vec<u8>,
}
fn read(session: &mut Session<'_>, expected: u8) -> Result<Frame, Error> {
    let header = session.exact(8)?;
    if header[0] != 0 || !(header[1] == expected || header[1] == 1) {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_be_bytes(header[4..8].try_into().unwrap()) as usize;
    let limit = if header[1] == 1 || expected == 0x88 {
        1024
    } else {
        32768
    };
    if length > limit {
        return Err(Error::ByteLimit);
    }
    Ok(Frame {
        kind: header[1],
        value: u16::from_be_bytes(header[2..4].try_into().unwrap()),
        body: session.exact(length)?,
    })
}
fn auth(bytes: &[u8]) -> Result<&'static str, Error> {
    match bytes {
        [] => Ok("Legacy protocol 0 reply"),
        [0, _] => Ok("Protocol 0 included in advertised range"),
        [0, _, 0, 0, a, b, c, d]
            if matches!(
                [*a, *b, *c, *d],
                [0xa1, 0xb2, 0xc3, 0xd4] | [0xd4, 0xc3, 0xb2, 0xa1]
            ) =>
        {
            Ok(
                "Protocol 0 included in advertised range; byte-order marker validated, capture decoding not attempted",
            )
        }
        _ => Err(Error::InvalidResponse),
    }
}
fn address(bytes: &[u8]) -> Result<(Option<IpAddr>, bool), Error> {
    if bytes.len() != 128 {
        return Err(Error::InvalidResponse);
    }
    match u16::from_be_bytes([bytes[0], bytes[1]]) {
        0 => {
            if bytes[2..].iter().any(|b| *b != 0) {
                return Err(Error::InvalidResponse);
            }
            Ok((None, false))
        }
        2 => {
            if bytes[8..].iter().any(|b| *b != 0) {
                return Err(Error::InvalidResponse);
            }
            Ok((
                Some(IpAddr::V4(Ipv4Addr::from(
                    <[u8; 4]>::try_from(&bytes[4..8]).unwrap(),
                ))),
                false,
            ))
        }
        23 => {
            if bytes[28..].iter().any(|b| *b != 0) {
                return Err(Error::InvalidResponse);
            }
            Ok((
                Some(IpAddr::V6(Ipv6Addr::from(
                    <[u8; 16]>::try_from(&bytes[8..24]).unwrap(),
                ))),
                false,
            ))
        }
        _ => Ok((None, true)),
    }
}
fn prefix(ip: IpAddr, mask: IpAddr) -> Option<u32> {
    match (ip, mask) {
        (IpAddr::V4(_), IpAddr::V4(mask)) => {
            let mask = u32::from_be_bytes(mask.octets());
            let inverse = !mask;
            (inverse & inverse.wrapping_add(1) == 0).then(|| mask.leading_ones())
        }
        (IpAddr::V6(_), IpAddr::V6(mask)) => {
            let mask = u128::from_be_bytes(mask.octets());
            let inverse = !mask;
            (inverse & inverse.wrapping_add(1) == 0).then(|| mask.leading_ones())
        }
        _ => None,
    }
}
fn display(bytes: &[u8], limit: usize) -> Result<String, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    if text.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    if text.len() <= limit {
        return Ok(text.into());
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    Ok(format!("{} [truncated]", &text[..end]))
}
fn interfaces(count: u16, body: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if count > 64 || body.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let mut cursor = Cursor { bytes: body };
    let mut seen = BTreeSet::new();
    let mut descriptions = Vec::new();
    let mut addresses = Vec::new();
    let mut total_addresses = 0usize;
    let mut unknown = 0usize;
    let mut masks = 0usize;
    for index in 0..count {
        let name_length = usize::from(cursor.word()?);
        let description_length = usize::from(cursor.word()?);
        let flags = cursor.dword()?;
        let address_count = usize::from(cursor.word()?);
        if cursor.word()? != 0
            || !(1..=256).contains(&name_length)
            || description_length > 1024
            || address_count > 16
        {
            return Err(Error::InvalidResponse);
        }
        total_addresses += address_count;
        if total_addresses > 64 {
            return Err(Error::ByteLimit);
        }
        let name = cursor.take(name_length)?;
        if !seen.insert(name) {
            return Err(Error::InvalidResponse);
        }
        let name = if name.starts_with(b"\\Device\\NPF_") {
            "Windows capture interface; stable identifier omitted".into()
        } else {
            display(name, 96)?
        };
        let description = display(cursor.take(description_length)?, 160)?;
        if descriptions.len() < 16 {
            descriptions.push(format!(
                "#{} name={name}; description={description}; advertised flags=0x{flags:08x}",
                index + 1
            ));
        }
        for item in 0..address_count {
            let (ip, unsupported) = address(cursor.take(128)?)?;
            unknown += usize::from(unsupported);
            let (mask, unsupported) = address(cursor.take(128)?)?;
            unknown += usize::from(unsupported);
            for _ in 0..2 {
                let (_, unsupported) = address(cursor.take(128)?)?;
                unknown += usize::from(unsupported);
            }
            if let Some(ip) = ip {
                let suffix = match mask {
                    Some(mask) => match prefix(ip, mask) {
                        Some(prefix) => format!("/{prefix}"),
                        None => {
                            masks += 1;
                            " (netmask unassessed)".into()
                        }
                    },
                    None => " (netmask not supplied)".into(),
                };
                if index < 16 && item < 8 {
                    addresses.push(format!("#{} address #{} {ip}{suffix}", index + 1, item + 1));
                }
            }
        }
    }
    if !cursor.bytes.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(BTreeMap::from([("Advertised interface count".into(),vec![count.to_string()]),("Advertised interface metadata".into(),descriptions),("Advertised interface IP addresses".into(),addresses),("Advertised address-record count".into(),vec![total_addresses.to_string()]),("Unsupported address-family field count".into(),vec![unknown.to_string()]),("Unassessed supplied netmask count".into(),vec![masks.to_string()]),("Coverage".into(),vec!["Complete bounded interface list: up to 64 interfaces/64 address records, first 16 interfaces and 8 IPs per interface displayed; metadata is not capture permission or complete host inventory, interface IDs/scopes/broadcast/point-to-point addresses discarded".into()])]))
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow{id:"native-rpcap-info".into(),title:"RPCAP selected interface metadata".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned cancellable RPCAP protocol-0 connection, one explicit null-profile request with empty credential fields, then FINDALLIF only after a complete supported successful authentication reply. Complete typed headers, reserved fields, lengths, unique interface records and fixed 128-byte address-field framing are required. IPv4/IPv6 and contiguous same-family masks are interpreted; unknown families and unassessed masks remain explicit. Names, descriptions, flags and addresses are unverified advertisements. Stable capture IDs, IPv6 scopes, broadcast/point-to-point addresses and raw errors are discarded. No user/password fallback, brute force, device OPEN, STARTCAP, filter, packet, statistics, data channel, callback, active-mode listener or returned-address request is sent. Transport closes without capture. Metadata does not establish host/OS/vendor identity, usable capture permissions, effective authorization or vulnerability exposure".into(),recommendation:"Restrict remote capture management reachability and review intended interface metadata exposure and authentication policy".into()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(AUTH)?;
    let reply = read(&mut session, 0x88)?;
    let mut details = BTreeMap::new();
    if reply.kind == 1 {
        details.insert(
            "Null-profile error code".into(),
            vec![reply.value.to_string()],
        );
        return Ok(row(details, false));
    }
    if reply.value != 0 {
        return Err(Error::InvalidResponse);
    }
    let profile = auth(&reply.body)?;
    details.insert("Protocol profile".into(), vec![profile.into()]);
    details.insert("Null profile".into(),vec!["Accepted explicit empty credential profile; no capture permission or authorization bypass inferred".into()]);
    let listed: Result<bool, Error> = (|| {
        session.send(INTERFACES)?;
        let reply = read(&mut session, 0x82)?;
        if reply.kind == 1 {
            details.insert(
                "Interface-list error code".into(),
                vec![reply.value.to_string()],
            );
            return Ok(false);
        }
        details.extend(interfaces(reply.value, &reply.body)?);
        Ok(true)
    })();
    let observed = match listed {
        Ok(observed) => observed,
        Err(error) => {
            details.insert("Interface-list assessment".into(),vec![format!("Not assessed: {}; accepted protocol profile retained, no credential or capture fallback",error.reason())]);
            false
        }
    };
    Ok(row(details, observed))
}
#[cfg(test)]
#[path = "native_rpcap_tests.rs"]
mod tests;
