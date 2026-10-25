// SPDX-License-Identifier: AGPL-3.0-only
//! Native time and STUN inventories. Returned addresses are observations, never targets.
use crate::advanced::{Record, UdpObservation};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];
pub fn query(port: u16, nonce: [u8; 8]) -> Option<Vec<u8>> {
    match port {
        13 => Some(b"cumo\r\n".to_vec()),
        37 => Some(vec![0]),
        3478 | 3479 => {
            let mut bytes = vec![0, 1, 0, 0];
            bytes.extend(COOKIE);
            bytes.extend(nonce);
            bytes.extend(&crate::digest::sha256(&nonce)[..4]);
            Some(bytes)
        }
        _ => None,
    }
}
fn record(kind: &str, name: &str, value: String) -> Record {
    Record {
        kind: kind.into(),
        name: name.into(),
        value,
    }
}
pub fn time_records(bytes: &[u8]) -> Option<Vec<Record>> {
    let raw = match bytes.len() {
        4 => u64::from(u32::from_be_bytes(bytes.try_into().ok()?)),
        8 => u64::from_be_bytes(bytes.try_into().ok()?),
        _ => return None,
    };
    let seconds = i64::try_from(raw).ok()?.checked_sub(2208988800)?;
    if !(-2208988800..=253402300799).contains(&seconds) {
        return None;
    }
    Some(vec![
        record(
            "Time",
            "Reported UTC",
            crate::time_format::unix_utc(seconds),
        ),
        record("Time", "Wire width bits", (bytes.len() * 8).to_string()),
    ])
}
fn mapped(bytes: &[u8], xor: bool, transaction: &[u8]) -> Option<String> {
    if bytes.len() < 4 || bytes[0] != 0 {
        return None;
    }
    let mut port = u16::from_be_bytes(bytes[2..4].try_into().ok()?);
    if xor {
        port ^= u16::from_be_bytes(COOKIE[..2].try_into().ok()?);
    }
    let ip = match (bytes[1], bytes.len()) {
        (1, 8) => {
            let mut ip: [u8; 4] = bytes[4..8].try_into().ok()?;
            if xor {
                for (byte, mask) in ip.iter_mut().zip(COOKIE) {
                    *byte ^= mask;
                }
            }
            IpAddr::V4(Ipv4Addr::from(ip))
        }
        (2, 20) => {
            let mut ip: [u8; 16] = bytes[4..20].try_into().ok()?;
            if xor {
                for (byte, mask) in ip.iter_mut().zip(transaction.iter()) {
                    *byte ^= *mask;
                }
            }
            IpAddr::V6(Ipv6Addr::from(ip))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port).to_string())
}
fn stun(request: &[u8], reply: &[u8]) -> Option<Vec<Record>> {
    if request.len() < 20
        || reply.len() < 20
        || reply.len() > 8192
        || reply[0..2] != [1, 1]
        || request[4..20] != reply[4..20]
    {
        return None;
    }
    let length = usize::from(u16::from_be_bytes(reply[2..4].try_into().ok()?));
    if !length.is_multiple_of(4) || length + 20 != reply.len() {
        return None;
    }
    let mut at = 20;
    let mut records = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    while at < reply.len() {
        let kind = u16::from_be_bytes(reply.get(at..at + 2)?.try_into().ok()?);
        let length = usize::from(u16::from_be_bytes(
            reply.get(at + 2..at + 4)?.try_into().ok()?,
        ));
        let body = reply.get(at + 4..at + 4 + length)?;
        at = at.checked_add(4 + length.div_ceil(4) * 4)?;
        if at > reply.len() {
            return None;
        }
        if matches!(kind, 1 | 0x20 | 0x8020 | 0x8022) && !seen.insert(kind) {
            return None;
        }
        match kind {
            1 => records.push(record(
                "STUN",
                "Mapped address",
                mapped(body, false, &reply[4..20])?,
            )),
            0x20 | 0x8020 => records.push(record(
                "STUN",
                "XOR mapped address",
                mapped(body, true, &reply[4..20])?,
            )),
            0x8022 => {
                let software = std::str::from_utf8(body).ok()?;
                if software.len() > 256 || software.chars().any(char::is_control) {
                    return None;
                }
                records.push(record("STUN", "Software advertisement", software.into()));
            }
            _ => {}
        }
        if records.len() > 16 {
            return None;
        }
    }
    if records.is_empty() {
        return None;
    }
    Some(records)
}
pub fn classify(port: u16, request: &[u8], reply: &[u8]) -> Option<UdpObservation> {
    let (protocol, records) = match port {
        37 => ("RFC868 Time", time_records(reply)?),
        13 => {
            let text = std::str::from_utf8(reply).ok()?.lines().next()?.trim();
            if text.is_empty() || text.len() > 512 || text.chars().any(char::is_control) {
                return None;
            }
            (
                "Daytime",
                vec![record("Daytime", "Reported text", text.into())],
            )
        }
        3478 | 3479 => ("STUN", stun(request, reply)?),
        _ => return None,
    };
    Some(UdpObservation {port,status:"responded".into(),protocol:protocol.into(),evidence:if protocol=="STUN" {"Correlated STUN binding reply; mapped addresses and software are server advertisements and are not followed as targets"}else{"Bounded time-service response; the advertised clock is not independently verified and 32-bit era rollover remains ambiguous"}.into(),records})
}
#[cfg(test)]
mod tests {
    use super::*;
    fn attribute(bytes: &mut Vec<u8>, kind: u16, body: &[u8]) {
        bytes.extend(kind.to_be_bytes());
        bytes.extend((body.len() as u16).to_be_bytes());
        bytes.extend(body);
        while !bytes.len().is_multiple_of(4) {
            bytes.push(0);
        }
    }
    #[test]
    fn time_supports_standard_and_wide_replies_without_native_endian_assumptions() {
        let seconds = 2208988800u64 + 2000000000;
        assert_eq!(
            time_records(&(seconds as u32).to_be_bytes()).unwrap()[0].value,
            "2033-05-18 03:33:20"
        );
        assert_eq!(
            time_records(&seconds.to_be_bytes()).unwrap()[0].value,
            "2033-05-18 03:33:20"
        );
        assert!(time_records(&[0; 3]).is_none());
        assert!(time_records(&u64::MAX.to_be_bytes()).is_none());
    }
    #[test]
    fn stun_requires_transaction_and_fully_bounded_attributes() {
        let query = query(3478, [7; 8]).unwrap();
        let mut reply = vec![1, 1, 0, 0];
        reply.extend(&query[4..20]);
        attribute(&mut reply, 1, &[0, 1, 0x0d, 0x96, 192, 0, 2, 1]);
        attribute(&mut reply, 0x8022, b"Cumo fixture");
        let length = (reply.len() - 20) as u16;
        reply[2..4].copy_from_slice(&length.to_be_bytes());
        let result = classify(3478, &query, &reply).unwrap();
        assert_eq!(result.records[0].value, "192.0.2.1:3478");
        assert_eq!(result.records[1].value, "Cumo fixture");
        for n in 0..reply.len() {
            assert!(classify(3478, &query, &reply[..n]).is_none());
        }
        reply[19] ^= 1;
        assert!(classify(3478, &query, &reply).is_none());
    }
    #[test]
    fn ipv6_xor_mapping_uses_cookie_and_the_complete_transaction() {
        let query = query(3478, [4; 8]).unwrap();
        let ip = "2001:db8::5".parse::<Ipv6Addr>().unwrap();
        let mut body = vec![0, 2];
        body.extend((3478u16 ^ 0x2112).to_be_bytes());
        body.extend(
            ip.octets()
                .iter()
                .zip(query[4..20].iter())
                .map(|(a, b)| a ^ b),
        );
        assert_eq!(
            mapped(&body, true, &query[4..20]).unwrap(),
            "[2001:db8::5]:3478"
        );
    }
}
