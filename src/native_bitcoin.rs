// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Bitcoin v1 version and peer advertisements; never blockchain or transaction requests.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Read,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
#[derive(Clone, Copy)]
pub enum Network {
    Main,
    Test3,
    Regtest,
}
impl Network {
    pub(crate) fn magic(self) -> [u8; 4] {
        match self {
            Self::Main => [0xf9, 0xbe, 0xb4, 0xd9],
            Self::Test3 => [0x0b, 0x11, 0x09, 0x07],
            Self::Regtest => [0xfa, 0xbf, 0xb5, 0xda],
        }
    }
    fn label(self) -> &'static str {
        match self {
            Self::Main => "Mainnet",
            Self::Test3 => "Testnet3",
            Self::Regtest => "Regtest",
        }
    }
}
pub(crate) fn checksum(payload: &[u8]) -> [u8; 4] {
    crate::digest::sha256(&crate::digest::sha256(payload))[..4]
        .try_into()
        .unwrap()
}
fn packet(network: Network, payload: &[u8]) -> Vec<u8> {
    let mut bytes = network.magic().to_vec();
    bytes.extend(b"version\0\0\0\0\0");
    bytes.extend((payload.len() as u32).to_le_bytes());
    bytes.extend(checksum(payload));
    bytes.extend(payload);
    bytes
}
fn hello(endpoint: Endpoint<'_>, nonce: [u8; 8]) -> Result<Vec<u8>, Error> {
    let timestamp = i64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::Crypto)?
            .as_secs(),
    )
    .map_err(|_| Error::Crypto)?;
    let mut payload = 70015i32.to_le_bytes().to_vec();
    payload.extend(0u64.to_le_bytes());
    payload.extend(timestamp.to_le_bytes());
    payload.extend(0u64.to_le_bytes());
    let address = match endpoint.address.ip() {
        std::net::IpAddr::V4(address) => address.to_ipv6_mapped().octets(),
        std::net::IpAddr::V6(address) => address.octets(),
    };
    payload.extend(address);
    payload.extend(endpoint.address.port().to_be_bytes());
    payload.extend([0; 26]);
    payload.extend(nonce);
    let agent = b"/CUMO:0.1/";
    payload.push(agent.len() as u8);
    payload.extend(agent);
    payload.extend(0i32.to_le_bytes());
    payload.push(0);
    Ok(payload)
}
fn response(payload: &[u8], nonce: [u8; 8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if payload.len() < 85 || payload.len() > 344 {
        return Err(Error::InvalidResponse);
    }
    let version = i32::from_le_bytes(payload[..4].try_into().unwrap());
    if version < 209 || payload[72..80] == nonce {
        return Err(Error::InvalidResponse);
    }
    let services = u64::from_le_bytes(payload[4..12].try_into().unwrap());
    let timestamp = i64::from_le_bytes(payload[12..20].try_into().unwrap());
    let (length, start) = match payload[80] {
        0..=252 => (usize::from(payload[80]), 81),
        253 => {
            let length = u16::from_le_bytes(
                payload
                    .get(81..83)
                    .ok_or(Error::InvalidResponse)?
                    .try_into()
                    .unwrap(),
            );
            if length < 253 {
                return Err(Error::InvalidResponse);
            }
            (usize::from(length), 83)
        }
        _ => return Err(Error::InvalidResponse),
    };
    if length > 256 {
        return Err(Error::ByteLimit);
    }
    let agent = std::str::from_utf8(
        payload
            .get(start..start + length)
            .ok_or(Error::InvalidResponse)?,
    )
    .map_err(|_| Error::InvalidResponse)?;
    if !agent
        .bytes()
        .all(|byte| byte.is_ascii_graphic() || byte == b' ')
    {
        return Err(Error::InvalidResponse);
    }
    let height = i32::from_le_bytes(
        payload
            .get(start + length..start + length + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    );
    if height < -1 {
        return Err(Error::InvalidResponse);
    }
    let end = start + length + 4;
    let relay = if payload.len() == end {
        "Not advertised"
    } else if version >= 70001 && payload.len() == end + 1 {
        match payload[end] {
            0 => "Disabled advertisement",
            1 => "Enabled advertisement",
            _ => return Err(Error::InvalidResponse),
        }
    } else {
        return Err(Error::InvalidResponse);
    };
    Ok(BTreeMap::from([
        (
            "Advertised protocol version".into(),
            vec![version.to_string()],
        ),
        (
            "Advertised service bits".into(),
            vec![format!("0x{services:016x}")],
        ),
        (
            "Advertised timestamp (Unix seconds)".into(),
            vec![timestamp.to_string()],
        ),
        (
            "Advertised user agent".into(),
            vec![if agent.is_empty() {
                "Empty advertisement".into()
            } else {
                agent.into()
            }],
        ),
        (
            "Advertised starting height".into(),
            vec![height.to_string()],
        ),
        ("Advertised transaction relay".into(), vec![relay.into()]),
    ]))
}
fn version(
    endpoint: Endpoint<'_>,
    network: Network,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    peers: &mut Option<ResultRow>,
) -> Result<ResultRow, Error> {
    let mut nonce = [0; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(|_| Error::Crypto)?;
    if nonce == [0; 8] {
        return Err(Error::Crypto);
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&packet(network, &hello(endpoint, nonce)?))?;
    let header = session.exact(24)?;
    if header[..4] != network.magic() || &header[4..16] != b"version\0\0\0\0\0" {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_le_bytes(header[16..20].try_into().unwrap()) as usize;
    if !(85..=344).contains(&length) {
        return Err(Error::ByteLimit);
    }
    let payload = session.exact(length)?;
    if header[20..24] != checksum(&payload) {
        return Err(Error::InvalidResponse);
    }
    let mut details = response(&payload, nonce)?;
    details.insert(
        "Selected network framing".into(),
        vec![network.label().into()],
    );
    *peers = Some(crate::native_bitcoin_peers::assess(
        &mut session,
        network,
        i32::from_le_bytes(payload[..4].try_into().unwrap()),
    ));
    Ok(ResultRow{id:"native-bitcoin-info".into(),title:"Bitcoin version advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned cancellable Bitcoin v1 transport version exchange for the selected network, with fresh nonzero nonce, zero service claims, no local address advertisement and relay disabled in the request. Complete matching network/command/length and double-SHA256 checksum are required. Supported response versions begin at 209, with canonical bounded CompactSize user agent, typed height and optional version-gated relay flag. Peer nonce and returned addresses are discarded. Protocol version, service bits, timestamp, user agent and height are unverified advertisements; no software/OS identity, chain correctness, clock-skew or vulnerability claim follows. Version metadata is retained before a separately reported same-socket verack/getaddr stage; no encrypted-v2 negotiation, blocks, headers, inventory, transactions, mempool, RPC or wallet operation is requested. No network fallback or returned target is attempted".into(),recommendation:"Review intended peer-service exposure and verify advertised software and chain state independently".into()})
}
pub fn run(
    endpoint: Endpoint<'_>,
    network: Network,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut peers = None;
    let information =
        version(endpoint, network, timeout, active, &mut peers).unwrap_or_else(|error| {
            crate::native_wire::failed(
                "native-bitcoin-info",
                "Bitcoin version advertisements",
                error,
            )
        });
    vec![
        information,
        peers.unwrap_or_else(crate::native_bitcoin_peers::unavailable),
    ]
}
#[cfg(test)]
#[path = "native_bitcoin_tests.rs"]
mod tests;
