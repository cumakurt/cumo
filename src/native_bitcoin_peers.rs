// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded Bitcoin getaddr after version/verack; returned peers are data, never targets.
use crate::{
    native_bitcoin::{Network, checksum},
    native_wire::{Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};
fn packet(network: Network, command: &str, body: &[u8]) -> Vec<u8> {
    let mut bytes = network.magic().to_vec();
    let mut name = [0; 12];
    name[..command.len()].copy_from_slice(command.as_bytes());
    bytes.extend(name);
    bytes.extend((body.len() as u32).to_le_bytes());
    bytes.extend(checksum(body));
    bytes.extend(body);
    bytes
}
fn read(
    session: &mut Session<'_>,
    network: Network,
    version: i32,
    ack: bool,
) -> Result<(&'static str, Vec<u8>), Error> {
    let header = session.exact(24)?;
    if header[..4] != network.magic() {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    let command = match &header[4..16] {
        b"verack\0\0\0\0\0\0" if ack && length == 0 => "verack",
        b"addr\0\0\0\0\0\0\0\0" if !ack && (1..=30003).contains(&length) => "addr",
        b"sendheaders\0" if !ack && version >= 70012 && length == 0 => "sendheaders",
        b"sendcmpct\0\0\0" if !ack && version >= 70014 && length == 9 => "sendcmpct",
        b"feefilter\0\0\0" if !ack && version >= 70013 && length == 8 => "feefilter",
        b"ping\0\0\0\0\0\0\0\0"
            if !ack && ((version >= 60001 && length == 8) || (version < 60001 && length == 0)) =>
        {
            "ping"
        }
        _ => return Err(Error::InvalidResponse),
    };
    let body = session.exact(length)?;
    if header[20..24] != checksum(&body) {
        return Err(Error::InvalidResponse);
    }
    Ok((command, body))
}
fn addresses(bytes: &[u8], version: i32) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let (count, prefix) = match bytes.first().ok_or(Error::InvalidResponse)? {
        0..=252 => (usize::from(bytes[0]), 1),
        253 => {
            let count = u16::from_le_bytes(
                bytes
                    .get(1..3)
                    .ok_or(Error::InvalidResponse)?
                    .try_into()
                    .unwrap(),
            );
            if count < 253 {
                return Err(Error::InvalidResponse);
            }
            (usize::from(count), 3)
        }
        _ => return Err(Error::InvalidResponse),
    };
    let width = if version >= 31402 { 30 } else { 26 };
    if count > 1000 {
        return Err(Error::ByteLimit);
    }
    if bytes.len() != prefix + count * width {
        return Err(Error::InvalidResponse);
    }
    let mut values = Vec::new();
    for (index, record) in bytes[prefix..].chunks_exact(width).enumerate() {
        let (time, offset) = if version >= 31402 {
            (
                u32::from_le_bytes(record[..4].try_into().unwrap()).to_string(),
                4,
            )
        } else {
            ("Not supplied by this protocol version".into(), 0)
        };
        let services = u64::from_le_bytes(record[offset..offset + 8].try_into().unwrap());
        let ip = Ipv6Addr::from(<[u8; 16]>::try_from(&record[offset + 8..offset + 24]).unwrap());
        let address = SocketAddr::new(
            ip.to_ipv4_mapped()
                .map(IpAddr::V4)
                .unwrap_or(IpAddr::V6(ip)),
            u16::from_be_bytes(record[offset + 24..offset + 26].try_into().unwrap()),
        );
        if values.len() < 32 {
            values.push(format!(
                "#{} {address}; advertised timestamp={time}; service bits=0x{services:016x}",
                index + 1
            ));
        }
    }
    Ok(BTreeMap::from([("Advertised peer record count".into(),vec![count.to_string()]),("Advertised peer records".into(),values),("Coverage".into(),vec!["One complete bounded ADDR observed after getaddr, at most 1000 records decoded and 32 displayed; unsolicited advertisements cannot be distinguished, this is not exhaustive inventory or reachability proof".into()])]))
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow{id:"native-bitcoin-getaddr".into(),title:"Bitcoin peer address advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"After a complete selected-network version response, exchange verack on the same pinned socket and send one getaddr. Accept one complete checksum-validated v1 ADDR with canonical CompactSize count up to 1000 and version-dependent typed records; at most 32 are displayed. Up to eight bounded version-gated control records may intervene; only an exact eight-byte ping nonce may produce pong. Unknown commands stop before body allocation. No addrv2/encrypted-v2 claim or network fallback is made. Addresses, ports, service flags and timestamps remain unverified advertisements; ADDR has no request ID and may be unsolicited. No returned peer is contacted or queued, and no reachability, clock, inventory completeness, software/OS, authorization or CVE inference follows. Transaction relay was disabled in version; no blocks, headers, inventory, transactions, mempool, wallet, RPC, authentication or user data request is sent. Later failure preserves completed version metadata".into(),recommendation:"Review intentional peer-address disclosure and independently validate inventory and access policy".into()}
}
pub fn unavailable() -> ResultRow {
    row(BTreeMap::from([("Assessment".into(),vec!["Not assessed: no complete supported version metadata; peer discovery was not attempted".into()])]),false)
}
pub fn assess(session: &mut Session<'_>, network: Network, version: i32) -> ResultRow {
    let version = version.min(70015);
    let exchange = (|| {
        session.send(&packet(network, "verack", &[]))?;
        let _ = read(session, network, version, true)?;
        session.send(&packet(network, "getaddr", &[]))?;
        for index in 0..9 {
            let (command, body) = read(session, network, version, false)?;
            if index == 8 && command != "addr" {
                return Err(Error::ByteLimit);
            }
            match command {
                "addr" => return addresses(&body, version),
                "ping" if version >= 60001 => session.send(&packet(network, "pong", &body))?,
                "sendcmpct" => {
                    if body[0] > 1
                        || !matches!(u64::from_le_bytes(body[1..].try_into().unwrap()), 1 | 2)
                    {
                        return Err(Error::InvalidResponse);
                    }
                }
                _ => {}
            }
        }
        Err(Error::ByteLimit)
    })();
    match exchange {
        Ok(details) => row(details, true),
        Err(error) => row(
            BTreeMap::from([(
                "Assessment".into(),
                vec![format!(
                    "Not assessed: {}; completed version metadata retained; no alternate connection or returned target",
                    error.reason()
                )],
            )]),
            false,
        ),
    }
}
#[cfg(test)]
#[path = "native_bitcoin_peers_tests.rs"]
pub(crate) mod tests;
