// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit-target neighbor resolution. Cached rows and ARP REACHABLE
//! transitions alone never confirm liveness.
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, time::Duration};
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Observation {
    pub status: String,
    pub address: String,
    pub interface_index: u32,
    pub mac: Option<String>,
    pub evidence: String,
}
/// Echo correlation confirms the neighbor. A REACHABLE transition without an
/// echo reply is on-link ARP evidence only and must not be reported as confirmed.
pub(crate) fn classify(
    echo_responded: bool,
    fresh_reachable: bool,
    has_entry: bool,
) -> (&'static str, &'static str) {
    if echo_responded && has_entry {
        (
            "confirmed",
            "Correlated ICMP echo and matching on-link neighbor observed",
        )
    } else if fresh_reachable {
        (
            "unknown",
            "Kernel neighbor resolution transitioned to REACHABLE after a directed ICMP probe; ARP reachability alone does not confirm host liveness",
        )
    } else if has_entry {
        (
            "cached",
            "A cached neighbor exists; no fresh resolution or echo reply confirmed liveness",
        )
    } else {
        ("unknown", "No on-link neighbor entry was observed")
    }
}

pub fn valid(o: &Observation) -> bool {
    ["confirmed", "cached", "unknown", "unavailable"].contains(&o.status.as_str())
        && o.address.parse::<IpAddr>().is_ok()
        && o.evidence.len() <= 500
        && o.mac
            .as_ref()
            .is_none_or(|m| m.len() <= 80 && m.bytes().all(|b| b.is_ascii_hexdigit() || b == b':'))
}
pub fn probe(
    ip: IpAddr,
    timeout: Duration,
    interface: &str,
    active: impl FnMut() -> bool,
) -> Observation {
    let mut o = Observation {
        address: ip.to_string(),
        status: "unavailable".into(),
        ..Default::default()
    };
    #[cfg(target_os = "linux")]
    if let Err(reason) = linux::probe(ip, timeout, interface, active, &mut o) {
        o.evidence = reason.chars().take(500).collect();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (timeout, interface, active);
        o.evidence = "Native neighbor discovery requires Linux".into();
    }
    o
}
#[cfg(target_os = "linux")]
pub(crate) fn on_link_interface(ip: IpAddr, interface: &str) -> Result<u32, String> {
    linux::route(ip, interface)
}
#[cfg(target_os = "linux")]
pub(crate) fn interface_mac(index: u32) -> Result<[u8; 6], String> {
    linux::hardware(index)
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        ffi::c_void,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
        time::Instant,
    };
    #[repr(C)]
    struct Address {
        family: u16,
        pad: u16,
        pid: u32,
        groups: u32,
    }
    #[repr(C)]
    struct Poll {
        fd: i32,
        events: i16,
        revents: i16,
    }
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn sendto(
            fd: i32,
            buf: *const u8,
            len: usize,
            flags: i32,
            addr: *const c_void,
            addrlen: u32,
        ) -> isize;
        fn recvfrom(
            fd: i32,
            buf: *mut u8,
            len: usize,
            flags: i32,
            addr: *mut c_void,
            addrlen: *mut u32,
        ) -> isize;
        fn poll(fd: *mut Poll, n: usize, timeout: i32) -> i32;
        fn if_nametoindex(name: *const i8) -> u32;
    }
    fn align(n: usize) -> usize {
        (n + 3) & !3
    }
    fn attrs(mut bytes: &[u8]) -> Option<Vec<(u16, &[u8])>> {
        let mut values = Vec::new();
        while bytes.len() >= 4 {
            let n = u16::from_ne_bytes(bytes[..2].try_into().ok()?) as usize;
            let kind = u16::from_ne_bytes(bytes[2..4].try_into().ok()?);
            if n < 4 || n > bytes.len() {
                return None;
            }
            values.push((kind, &bytes[4..n]));
            if align(n) > bytes.len() {
                if n == bytes.len() {
                    break;
                }
                return None;
            }
            bytes = &bytes[align(n)..];
        }
        Some(values)
    }
    fn attr(packet: &mut Vec<u8>, kind: u16, value: &[u8]) {
        packet.extend(((4 + value.len()) as u16).to_ne_bytes());
        packet.extend(kind.to_ne_bytes());
        packet.extend(value);
        packet.resize(align(packet.len()), 0);
    }
    fn exchange(kind: u16, flags: u16, body: &[u8]) -> Result<Vec<(u16, Vec<u8>)>, String> {
        let fd = unsafe { socket(16, 3 | 0x80000, 0) };
        if fd < 0 {
            return Err("Route netlink socket unavailable".into());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };
        let sequence: u32 = 0x43554d4f;
        let mut packet = Vec::new();
        packet.extend(((16 + body.len()) as u32).to_ne_bytes());
        packet.extend(kind.to_ne_bytes());
        packet.extend(flags.to_ne_bytes());
        packet.extend(sequence.to_ne_bytes());
        packet.extend([0; 4]);
        packet.extend(body);
        let address = Address {
            family: 16,
            pad: 0,
            pid: 0,
            groups: 0,
        };
        if unsafe {
            sendto(
                fd.as_raw_fd(),
                packet.as_ptr(),
                packet.len(),
                0,
                (&address as *const Address).cast(),
                12,
            )
        } != packet.len() as isize
        {
            return Err("Netlink query failed".into());
        }
        let deadline = Instant::now() + Duration::from_millis(250);
        let mut output = Vec::new();
        let mut total = 0;
        loop {
            let mut ready = Poll {
                fd: fd.as_raw_fd(),
                events: 1,
                revents: 0,
            };
            if Instant::now() >= deadline || unsafe { poll(&mut ready, 1, 20) } <= 0 {
                if Instant::now() >= deadline {
                    return Err("Netlink response timeout".into());
                }
                continue;
            }
            let mut bytes = [0u8; 32768];
            let mut peer = Address {
                family: 0,
                pad: 0,
                pid: 0,
                groups: 0,
            };
            let mut peer_len = 12;
            let n = unsafe {
                recvfrom(
                    fd.as_raw_fd(),
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    0x40,
                    (&mut peer as *mut Address).cast(),
                    &mut peer_len,
                )
            };
            if n <= 0 || peer.pid != 0 {
                continue;
            }
            total += n as usize;
            if total > 4 * 1024 * 1024 {
                return Err("Neighbor table exceeds query budget".into());
            }
            let mut offset = 0;
            while offset + 16 <= n as usize {
                let size =
                    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap()) as usize;
                if size < 16 || offset + size > n as usize {
                    return Err("Malformed route response".into());
                }
                let kind = u16::from_ne_bytes(bytes[offset + 4..offset + 6].try_into().unwrap());
                let seq = u32::from_ne_bytes(bytes[offset + 8..offset + 12].try_into().unwrap());
                if seq == sequence {
                    if kind == 3 {
                        return Ok(output);
                    }
                    if kind == 2 {
                        return Err("Kernel route query rejected".into());
                    }
                    output.push((kind, bytes[offset + 16..offset + size].to_vec()));
                    if flags & 0x300 == 0 {
                        return Ok(output);
                    }
                }
                offset += align(size);
            }
        }
    }
    pub(super) fn hardware(index: u32) -> Result<[u8; 6], String> {
        let mut query = vec![0; 16];
        query[4..8].copy_from_slice(&index.to_ne_bytes());
        for (kind, body) in exchange(18, 1, &query)? {
            if kind != 16 || body.len() < 16 || body[4..8] != index.to_ne_bytes() {
                continue;
            }
            if u16::from_ne_bytes(body[2..4].try_into().unwrap()) != 1 {
                return Err("ARP requires an Ethernet interface".into());
            }
            let values = attrs(&body[16..]).ok_or("Invalid link attributes")?;
            if let Some((_, mac)) = values.iter().find(|(kind, _)| *kind == 1) {
                return (*mac)
                    .try_into()
                    .map_err(|_| "Interface lacks a six-byte Ethernet MAC".into());
            }
        }
        Err("Interface hardware address unavailable".into())
    }
    fn bytes(ip: IpAddr) -> Vec<u8> {
        match ip {
            IpAddr::V4(v) => v.octets().to_vec(),
            IpAddr::V6(v) => v.octets().to_vec(),
        }
    }
    pub(super) fn route(ip: IpAddr, interface: &str) -> Result<u32, String> {
        let mut body = vec![
            if ip.is_ipv4() { 2 } else { 10 },
            if ip.is_ipv4() { 32 } else { 128 },
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
            0,
        ];
        attr(&mut body, 1, &bytes(ip));
        if !interface.is_empty() {
            crate::net_policy::validate_interface_name(interface)?;
            let name = std::ffi::CString::new(interface).map_err(|_| "Invalid interface")?;
            let index = unsafe { if_nametoindex(name.as_ptr()) };
            if index == 0 {
                return Err("Network interface unavailable".into());
            }
            attr(&mut body, 4, &index.to_ne_bytes());
        }
        for (kind, route) in exchange(26, 1, &body)? {
            if kind != 24 || route.len() < 12 {
                continue;
            }
            let attrs = attrs(&route[12..]).ok_or("Invalid route attributes")?;
            if attrs.iter().any(|(kind, _)| *kind == 5 || *kind == 18) {
                return Err(
                    "Target is routed through a gateway; local neighbor probing was skipped".into(),
                );
            }
            if route[7] != 1 {
                return Err("Target has no on-link unicast neighbor route".into());
            }
            for (kind, value) in attrs {
                if kind == 4 && value.len() == 4 {
                    return Ok(u32::from_ne_bytes(value.try_into().unwrap()));
                }
            }
        }
        Err("No on-link interface found".into())
    }
    #[derive(Clone)]
    struct Entry {
        state: u16,
        mac: String,
    }
    fn entry(ip: IpAddr, index: u32) -> Result<Option<Entry>, String> {
        let mut query = vec![if ip.is_ipv4() { 2 } else { 10 }, 0, 0, 0];
        query.extend(index.to_ne_bytes());
        query.extend([0; 4]);
        for (kind, body) in exchange(30, 0x301, &query)? {
            if kind != 28
                || body.len() < 12
                || u32::from_ne_bytes(body[4..8].try_into().unwrap()) != index
            {
                continue;
            }
            let attributes = attrs(&body[12..]).ok_or("Invalid neighbor attributes")?;
            if !attributes
                .iter()
                .any(|(kind, value)| *kind == 1 && *value == bytes(ip).as_slice())
            {
                continue;
            }
            if let Some((_, mac)) = attributes.iter().find(|(kind, _)| *kind == 2) {
                if mac.len() != 6 {
                    return Ok(None);
                }
                let mac = mac
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<Vec<_>>()
                    .join(":");
                return Ok(Some(Entry {
                    state: u16::from_ne_bytes(body[8..10].try_into().unwrap()),
                    mac,
                }));
            }
        }
        Ok(None)
    }
    pub(super) fn probe(
        ip: IpAddr,
        timeout: Duration,
        interface: &str,
        mut active: impl FnMut() -> bool,
        o: &mut Observation,
    ) -> Result<(), String> {
        if !active() {
            return Err("Neighbor probe cancelled before transmission".into());
        }
        let index = route(ip, interface)?;
        o.interface_index = index;
        let before = entry(ip, index)?;
        if !active() {
            return Err("Neighbor probe cancelled before transmission".into());
        }
        let echo = crate::advanced::ping_on(ip, timeout.min(Duration::from_millis(500)), interface);
        let after = entry(ip, index)?;
        if let Some(after) = after {
            let fresh = after.state & 2 != 0
                && before
                    .as_ref()
                    .is_none_or(|prior| prior.state & (2 | 128) == 0);
            let (status, evidence) = super::classify(echo.status == "responded", fresh, true);
            o.status = status.into();
            o.mac = Some(after.mac);
            o.evidence = evidence.into();
        } else {
            o.status = "unknown".into();
            o.evidence = format!(
                "No usable on-link neighbor after directed probe; ICMP status {}",
                echo.status
            );
        }
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn attribute_parser_bounds_are_strict() {
            assert!(attrs(&[3, 0, 1, 0]).is_none());
            assert!(attrs(&[8, 0, 1, 0]).is_none());
            assert_eq!(
                attrs(&[8, 0, 1, 0, 1, 2, 3, 4]).unwrap()[0].1,
                &[1, 2, 3, 4]
            );
        }
    }
}

#[cfg(test)]
mod classify_tests {
    use super::classify;

    #[test]
    fn reachable_without_echo_does_not_confirm_liveness() {
        assert_eq!(classify(false, true, true).0, "unknown");
        assert!(classify(false, true, true).1.contains("does not confirm"));
        assert_eq!(classify(true, true, true).0, "confirmed");
        assert_eq!(classify(false, false, true).0, "cached");
    }
}
