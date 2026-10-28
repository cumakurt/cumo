// SPDX-License-Identifier: AGPL-3.0-only
//! Conficker.C+ P2P presence detection only; never infects or spreads.
//!
//! Derives the week-seeded TCP/UDP ports for the selected IPv4 peer, sends one
//! minimal obfuscated P2P probe per UDP candidate, and accepts only checksum-
//! validated replies. No infection payload, shell, SMB exploit or credential use.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const ID: &str = "native-p2p-conficker";
const TITLE: &str = "Conficker P2P check";
const MAGIC: u64 = 0x015A4E35;
const RECOMMENDATION: &str = "If Conficker P2P signalling is observed, isolate the host and independently verify remediation; this check never infects";

const BLACKLIST: [u32; 64] = [
    0xFFFFFFFF, 0xFFFFFFFF, 0xF0F6BFBB, 0xBB5A5FF3, 0xF3977011, 0xEB67BFBF, 0x5F9BFAC8, 0x34D88091,
    0x1E2282DF, 0x573402C4, 0xC0000084, 0x03000209, 0x01600002, 0x00005000, 0x801000C0, 0x00500040,
    0x000000A1, 0x01000000, 0x01000000, 0x00022A20, 0x00000080, 0x04000000, 0x40020000, 0x88000000,
    0x00000180, 0x00081000, 0x08801900, 0x00800B81, 0x00000280, 0x080002C0, 0x00A80000, 0x00008000,
    0x00100040, 0x00100000, 0x00000000, 0x00000000, 0x10000008, 0x00000000, 0x00000000, 0x00000004,
    0x00000002, 0x00000000, 0x00040000, 0x00000000, 0x00000000, 0x00000000, 0x00410000, 0x82000000,
    0x00000000, 0x00000000, 0x00000001, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000,
    0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000008, 0x80000000,
];

fn mul64(u: u32, v: u32) -> (u32, u32) {
    let product = u64::from(u) * u64::from(v);
    (product as u32, (product >> 32) as u32)
}

fn blacklisted(port: u16) -> bool {
    let r = u32::from(port) >> 5;
    let bit = 1u32 << (r & 0x1f);
    let word = r >> 5;
    BLACKLIST
        .get(word as usize)
        .is_some_and(|mask| mask & bit != 0)
}

/// Week seed used by Conficker.C+: floor((unix_time - 345600) / 604800).
pub fn week_seed(unix_seconds: u64) -> u32 {
    ((unix_seconds.saturating_sub(345_600)) / 604_800) as u32
}

/// Derive the four Conficker.C+ ports for an IPv4 address and week seed.
/// Order: tcp0, udp0, tcp1, udp1. Address octets are interpreted little-endian
/// to match the public Conficker.C research implementation.
pub fn generate_ports(ip: Ipv4Addr, seed: u32) -> [u16; 4] {
    let mut ports = [0u16; 4];
    let address = u32::from_le_bytes(ip.octets());
    let mut v1 = address.wrapping_add(1).wrapping_neg();
    loop {
        for i in 0..10u32 {
            let (low, mut high) = mul64(v1, MAGIC as u32);
            let (next, carry) = low.overflowing_add(1);
            v1 = next;
            if carry {
                high = high.wrapping_add(1);
            }
            let shifted = high >> i;
            let idx = (i % 2) as usize;
            ports[idx] ^= (shifted & 0xffff) as u16;
        }
        if !blacklisted(ports[0]) && !blacklisted(ports[1]) && ports[0] != ports[1] {
            break;
        }
    }
    v1 ^= seed;
    loop {
        for i in 0..10u32 {
            let (low, mut high) = mul64(v1, MAGIC as u32);
            let (next, carry) = low.overflowing_add(1);
            v1 = next;
            if carry {
                high = high.wrapping_add(1);
            }
            let shifted = high >> i;
            let idx = (i % 2) as usize + 2;
            ports[idx] ^= (shifted & 0xffff) as u16;
        }
        if !blacklisted(ports[2]) && !blacklisted(ports[3]) && ports[2] != ports[3] {
            break;
        }
    }
    ports
}

pub fn p2p_checksum(data: &[u8]) -> u32 {
    let mut hash = data.len() as u32;
    for byte in data {
        let h = hash ^ u32::from(*byte);
        hash = h.wrapping_add(h) | (h >> 31);
    }
    hash
}

fn rot64(h: u32, l: u32) -> (u32, u32) {
    let carry = h & 0x8000_0000;
    let nh = (h << 1) | (l >> 31);
    let mut nl = l << 1;
    if carry != 0 {
        nl |= 1;
    }
    (nh, nl)
}

pub fn p2p_cipher(packet: &[u8], mut key1: u32, mut key2: u32) -> Vec<u8> {
    let mut out = Vec::with_capacity(packet.len());
    for byte in packet {
        let (nh, nl) = rot64(key2, key1);
        key2 = nh;
        key1 = nl;
        let k = (key1 & 0xff) as u8;
        out.push(byte ^ k);
        let (n1, carry) = key1.overflowing_add(u32::from(k));
        key1 = n1;
        if carry {
            key2 = key2.wrapping_add(1);
        }
    }
    out
}

/// Build a minimal detection-only P2P UDP datagram (no sysinfo/infection data).
pub fn build_probe(key1: u32, key2: u32) -> Vec<u8> {
    // flags: FLAG_MODE | FLAG_ENCODED (bit0 + bit15)
    let mut plain = Vec::new();
    plain.extend((1u16 | (1u16 << 15)).to_le_bytes());
    plain.extend(0u32.to_le_bytes()); // local ack placeholder
    let checksum = p2p_checksum(&plain);
    plain.extend(checksum.to_le_bytes());
    let mut packet = Vec::with_capacity(8 + plain.len());
    packet.extend(key1.to_le_bytes());
    packet.extend(key2.to_le_bytes());
    packet.extend(p2p_cipher(&plain, key1, key2));
    packet
}

/// Validate a Conficker-like P2P reply: key, decrypt, checksum match.
pub fn parse_reply(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() < 16 || bytes.len() > 512 {
        return Err(Error::InvalidResponse);
    }
    let key1 = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
    let key2 = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
    let plain = p2p_cipher(&bytes[8..], key1, key2);
    if plain.len() < 10 {
        return Err(Error::InvalidResponse);
    }
    let flags = u16::from_le_bytes(plain[0..2].try_into().unwrap());
    if flags & (1 << 15) == 0 {
        return Err(Error::InvalidResponse);
    }
    let body = &plain[..plain.len() - 4];
    let claimed = u32::from_le_bytes(plain[plain.len() - 4..].try_into().unwrap());
    if p2p_checksum(body) != claimed {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Conficker P2P presence was not assessed: {reason}. No infection payload, SMB exploit, shell or credential was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn clean(ports: [u16; 4]) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([(
            "Derived P2P ports".into(),
            vec![format!(
                "tcp={}/{}; udp={}/{}",
                ports[0], ports[2], ports[1], ports[3]
            )],
        )]),
        evidence: "Week-seeded Conficker.C+ UDP P2P candidates for the selected IPv4 peer were probed with one minimal checksum-bearing detection datagram each. No valid Conficker P2P reply was accepted. Absence of a reply does not prove the host is clean on other weeks, NATed addressing or blocked ports. No infection payload was sent.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn infected(port: u16) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        details: BTreeMap::from([(
            "Validated Conficker P2P UDP port".into(),
            vec![port.to_string()],
        )]),
        evidence: "A week-seeded Conficker.C+ UDP candidate on the selected IPv4 peer returned a checksum-validated, FLAG_ENCODED P2P reply to one minimal detection datagram. This is a qualified infection-presence risk indicator for Conficker.C or higher, not proof of every Conficker variant or successful remediation. No infection payload, SMB exploit, shell or credential was sent.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn current_seed() -> u32 {
    week_seed(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0),
    )
}

fn probe_udp(
    ip: Ipv4Addr,
    port: u16,
    interface: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<bool, Error> {
    let host = ip.to_string();
    let endpoint = Endpoint {
        address: SocketAddr::new(IpAddr::V4(ip), port),
        host: &host,
        interface,
        tls: false,
    };
    let mut transport = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    transport.send(&build_probe(0xC011_F1DE, 0x0B5C_0DED))?;
    let reply = transport.receive()?;
    Ok(parse_reply(&reply).is_ok())
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed("TLS endpoints are outside Conficker P2P checks")];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    let IpAddr::V4(ip) = endpoint.address.ip() else {
        return vec![unassessed(
            "Conficker.C+ P2P port derivation is defined for IPv4 peers only",
        )];
    };
    let ports = generate_ports(ip, current_seed());
    let candidates = match endpoint.address.port() {
        0 => vec![ports[1], ports[3]],
        port if port == ports[1] || port == ports[3] => vec![port],
        port if port == ports[0] || port == ports[2] => {
            return vec![unassessed(
                "selected TCP Conficker candidate ports are not probed by this UDP-only detection path",
            )];
        }
        _ => {
            return vec![unassessed(
                "selected port is outside this week's derived Conficker.C+ P2P candidates",
            )];
        }
    };
    for port in candidates {
        if !active() {
            return Vec::new();
        }
        match probe_udp(ip, port, endpoint.interface, timeout, active) {
            Ok(true) => return vec![infected(port)],
            Ok(false)
            | Err(Error::InvalidResponse)
            | Err(Error::Connection)
            | Err(Error::Deadline) => {}
            Err(Error::Cancelled) => return Vec::new(),
            Err(Error::ByteLimit) | Err(Error::Crypto) => {}
        }
    }
    vec![clean(ports)]
}

#[cfg(test)]
#[path = "native_conficker_tests.rs"]
mod tests;
