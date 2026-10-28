// SPDX-License-Identifier: AGPL-3.0-only
//! One correlated ARP request on an explicit on-link IPv4 target and interface.
use crate::protocol_checks::ResultRow;
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};

fn request(local: Ipv4Addr, mac: [u8; 6], target: Ipv4Addr) -> Vec<u8> {
    let mut bytes = vec![0, 1, 8, 0, 6, 4, 0, 1];
    bytes.extend(mac);
    bytes.extend(local.octets());
    bytes.extend([0; 6]);
    bytes.extend(target.octets());
    bytes
}
fn reply(bytes: &[u8], local: Ipv4Addr, mac: [u8; 6], target: Ipv4Addr) -> Option<[u8; 6]> {
    if !(28..=64).contains(&bytes.len())
        || bytes[..8] != [0, 1, 8, 0, 6, 4, 0, 2]
        || bytes[14..18] != target.octets()
        || bytes[18..24] != mac
        || bytes[24..28] != local.octets()
    {
        return None;
    }
    let source: [u8; 6] = bytes[8..14].try_into().ok()?;
    (source != [0; 6] && source[0] & 1 == 0).then_some(source)
}
pub fn run(
    ip: IpAddr,
    interface: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row =
        crate::native_metadata::row("native-arp-neighbor", "Directed on-link ARP observation").row;
    #[cfg(target_os = "linux")]
    let result = linux::exchange(ip, interface, timeout, active);
    #[cfg(not(target_os = "linux"))]
    let result: Result<[u8; 6], String> = {
        let _ = (ip, interface, timeout, active);
        Err("Native ARP requires Linux".into())
    };
    match result {
        Ok(mac) => {
            row.status = "observed".into();
            row.evidence="A fresh ARP reply matched the selected interface, requested sender IPv4, local target IPv4 and local target MAC. This is link-layer evidence, not an open service or a TCP/ICMP liveness confirmation".into();
            row.details.insert(
                "Address advertisement".into(),
                vec![format!(
                    "{ip} at {} on {interface}",
                    mac.iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<Vec<_>>()
                        .join(":")
                )],
            );
        }
        Err(reason) => row.evidence = reason.chars().take(500).collect(),
    }
    row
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
        protocol: u16,
        index: i32,
        hardware: u16,
        packet_type: u8,
        length: u8,
        address: [u8; 8],
    }
    #[repr(C)]
    struct Poll {
        fd: i32,
        events: i16,
        revents: i16,
    }
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        fn bind(fd: i32, address: *const c_void, size: u32) -> i32;
        fn sendto(
            fd: i32,
            bytes: *const u8,
            length: usize,
            flags: i32,
            address: *const c_void,
            size: u32,
        ) -> isize;
        fn recvfrom(
            fd: i32,
            bytes: *mut u8,
            length: usize,
            flags: i32,
            address: *mut c_void,
            size: *mut u32,
        ) -> isize;
        fn poll(poll: *mut Poll, count: usize, timeout: i32) -> i32;
    }
    pub(super) fn exchange(
        ip: IpAddr,
        interface: &str,
        timeout: Duration,
        active: &mut dyn FnMut() -> bool,
    ) -> Result<[u8; 6], String> {
        let IpAddr::V4(target) = ip else {
            return Err("ARP requires an IPv4 target".into());
        };
        crate::native_broadcast_scope::require_interface(interface)?;
        if !active() {
            return Err("ARP cancelled before transmission".into());
        }
        let index = crate::neighbor_discovery::on_link_interface(ip, interface)?;
        let mac = crate::neighbor_discovery::interface_mac(index)?;
        if mac == [0; 6] || mac[0] & 1 != 0 {
            return Err("Interface lacks a unicast Ethernet MAC".into());
        }
        let route = crate::net_policy::udp_bind(interface, false).map_err(|e| e.to_string())?;
        route.connect((target, 9)).map_err(|e| e.to_string())?;
        let IpAddr::V4(local) = route.local_addr().map_err(|e| e.to_string())?.ip() else {
            return Err("IPv4 source address unavailable".into());
        };
        let protocol = 0x0806u16.to_be();
        let rawfd = unsafe { socket(17, 2 | 0x80000 | 0x800, i32::from(protocol)) };
        if rawfd < 0 {
            return Err(format!(
                "ARP packet socket unavailable: {}",
                std::io::Error::last_os_error()
            ));
        }
        // Own the successful socket immediately, including every early-return path.
        let fd = unsafe { OwnedFd::from_raw_fd(rawfd) };
        let address = Address {
            family: 17,
            protocol,
            index: index as i32,
            hardware: 1,
            packet_type: 0,
            length: 6,
            address: [255, 255, 255, 255, 255, 255, 0, 0],
        };
        let size = std::mem::size_of::<Address>() as u32;
        if unsafe { bind(fd.as_raw_fd(), (&address as *const Address).cast(), size) } != 0 {
            return Err("ARP interface binding failed".into());
        }
        let bytes = request(local, mac, target);
        if !active() {
            return Err("ARP cancelled before transmission".into());
        }
        if unsafe {
            sendto(
                fd.as_raw_fd(),
                bytes.as_ptr(),
                bytes.len(),
                0,
                (&address as *const Address).cast(),
                size,
            )
        } != bytes.len() as isize
        {
            return Err("ARP transmission failed".into());
        }
        let deadline = Instant::now() + timeout.min(Duration::from_secs(1));
        let mut received = 0;
        while Instant::now() < deadline && active() {
            let mut ready = Poll {
                fd: fd.as_raw_fd(),
                events: 1,
                revents: 0,
            };
            let wait = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(25) as i32;
            if unsafe { poll(&mut ready, 1, wait) } <= 0 {
                continue;
            }
            let mut bytes = [0; 256];
            let mut peer = Address {
                family: 0,
                protocol: 0,
                index: 0,
                hardware: 0,
                packet_type: 0,
                length: 0,
                address: [0; 8],
            };
            let mut peer_size = size;
            let count = unsafe {
                recvfrom(
                    fd.as_raw_fd(),
                    bytes.as_mut_ptr(),
                    bytes.len(),
                    0,
                    (&mut peer as *mut Address).cast(),
                    &mut peer_size,
                )
            };
            received += 1;
            if received > 128 {
                return Err("ARP response budget exhausted".into());
            }
            if count > 0
                && peer.index == index as i32
                && peer.packet_type != 4
                && let Some(value) = reply(&bytes[..count as usize], local, mac, target)
            {
                return Ok(value);
            }
        }
        Err("No correlated ARP reply within the bounded window; availability is unconfirmed".into())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "requires tests/auxiliary_arp_lab.py in a private user/network namespace"]
    fn isolated_link_fixture() {
        assert_eq!(
            std::env::var("CUMO_ARP_LAB_INTERFACE").as_deref(),
            Ok("cumo-arp-a")
        );
        assert_ne!(
            std::fs::read_link("/proc/self/ns/net").unwrap(),
            std::path::PathBuf::from(std::env::var("CUMO_ARP_LAB_PARENT_NETNS").unwrap())
        );
        let result = run(
            "192.0.2.2".parse().unwrap(),
            "cumo-arp-a",
            Duration::from_millis(800),
            &mut || true,
        );
        assert_eq!(result.status, "observed", "{}", result.evidence);
        assert!(result.details["Address advertisement"][0].contains("02:00:00:00:00:02"));
        let cancelled = run(
            "192.0.2.2".parse().unwrap(),
            "cumo-arp-a",
            Duration::from_millis(50),
            &mut || false,
        );
        assert_eq!(cancelled.status, "not_assessed");
    }
    #[test]
    fn arp_requires_exact_sender_target_mac_and_ipv4_correlation() {
        let local = Ipv4Addr::new(192, 0, 2, 1);
        let target = Ipv4Addr::new(192, 0, 2, 2);
        let mac = [2, 0, 0, 0, 0, 1];
        let peer = [2, 0, 0, 0, 0, 2];
        let mut bytes = request(target, peer, local);
        bytes[6..8].copy_from_slice(&2u16.to_be_bytes());
        bytes[18..24].copy_from_slice(&mac);
        assert_eq!(reply(&bytes, local, mac, target), Some(peer));
        assert!(reply(&bytes, target, mac, local).is_none());
        for end in 0..bytes.len() {
            assert!(reply(&bytes[..end], local, mac, target).is_none());
        }
        bytes[8] = 255;
        assert!(reply(&bytes, local, mac, target).is_none());
    }
}
