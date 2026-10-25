// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded UDP hop discovery through the kernel error queue; routers are observed only.
use serde::{Deserialize, Serialize};
use std::{
    net::IpAddr,
    time::{Duration, Instant},
};
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub status: String,
    pub target: String,
    pub port: u16,
    pub reason: String,
    pub hops: Vec<Hop>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Hop {
    pub ttl: u8,
    pub address: Option<String>,
    pub latency_ms: Option<f64>,
    pub reason: String,
}
pub fn valid(report: &Report) -> bool {
    ["complete", "partial", "unavailable", "cancelled", "error"].contains(&report.status.as_str())
        && report.target.parse::<IpAddr>().is_ok()
        && report.port > 0
        && report.reason.len() <= 300
        && report.hops.len() <= 32
        && report.hops.iter().all(|hop| {
            hop.ttl > 0
                && hop.ttl <= 32
                && hop
                    .address
                    .as_ref()
                    .is_none_or(|a| a.parse::<IpAddr>().is_ok())
                && hop
                    .latency_ms
                    .is_none_or(|rtt| rtt.is_finite() && (0.0..60000.0).contains(&rtt))
                && hop.reason.len() <= 100
        })
}
pub fn trace(
    ip: IpAddr,
    port: u16,
    max_hops: u8,
    timeout: Duration,
    interface: &str,
    mut active: impl FnMut() -> bool,
) -> Report {
    let mut report = Report {
        target: ip.to_string(),
        port,
        status: "partial".into(),
        ..Default::default()
    };
    #[cfg(target_os = "linux")]
    if let Err(error) = linux::trace(
        ip,
        port,
        max_hops,
        timeout,
        interface,
        &mut active,
        &mut report,
    ) {
        report.status = "unavailable".into();
        report.reason = error.chars().take(300).collect();
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (ip, max_hops, timeout, interface, active);
        report.status = "unavailable".into();
        report.reason = "Kernel error-queue path probing requires Linux".into();
    }
    report
}
#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::{
        ffi::c_void,
        net::{Ipv4Addr, Ipv6Addr},
        os::fd::AsRawFd,
    };
    #[repr(C)]
    struct IoVec {
        base: *mut c_void,
        len: usize,
    }
    #[repr(C)]
    struct Msg {
        name: *mut c_void,
        name_len: u32,
        iov: *mut IoVec,
        iov_len: usize,
        control: *mut c_void,
        control_len: usize,
        flags: i32,
    }
    unsafe extern "C" {
        fn setsockopt(fd: i32, level: i32, name: i32, value: *const i32, len: u32) -> i32;
        fn recvmsg(fd: i32, msg: *mut Msg, flags: i32) -> isize;
    }
    fn option(fd: i32, level: i32, name: i32, value: i32) -> Result<(), String> {
        if unsafe { setsockopt(fd, level, name, &value, 4) } != 0 {
            Err(format!(
                "Configure path socket: {}",
                std::io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }
    fn decode(control: &[u8], ipv6: bool) -> Option<(Option<IpAddr>, u8, u8)> {
        let header = std::mem::size_of::<usize>() + 8;
        let align = std::mem::size_of::<usize>();
        let mut at = 0;
        while at + header <= control.len() {
            let length = usize::from_ne_bytes(control.get(at..at + align)?.try_into().ok()?);
            if length < header + 16 || at.checked_add(length)? > control.len() {
                return None;
            }
            let level = i32::from_ne_bytes(control[at + align..at + align + 4].try_into().ok()?);
            let kind = i32::from_ne_bytes(control[at + align + 4..at + align + 8].try_into().ok()?);
            let body = &control[at + header..at + length];
            if (level == 0 && kind == 11 && !ipv6) || (level == 41 && kind == 25 && ipv6) {
                if body[4] != if ipv6 { 3 } else { 2 } {
                    return None;
                }
                let family = u16::from_ne_bytes(body.get(16..18)?.try_into().ok()?);
                let address = match family {
                    2 => Some(IpAddr::V4(Ipv4Addr::from(
                        <[u8; 4]>::try_from(body.get(20..24)?).ok()?,
                    ))),
                    10 => Some(IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(body.get(24..40)?).ok()?,
                    ))),
                    _ => None,
                };
                return Some((address, body[5], body[6]));
            }
            at += (length + align - 1) & !(align - 1);
        }
        None
    }
    pub(super) fn trace(
        ip: IpAddr,
        port: u16,
        max_hops: u8,
        timeout: Duration,
        interface: &str,
        active: &mut impl FnMut() -> bool,
        report: &mut Report,
    ) -> Result<(), String> {
        let socket = crate::net_policy::udp_bind(interface, ip.is_ipv6())?;
        let address = crate::net_policy::scoped_address(ip, port, interface)?;
        socket
            .connect(address)
            .map_err(|e| format!("Path route: {e}"))?;
        socket.set_nonblocking(true).map_err(|e| e.to_string())?;
        let fd = socket.as_raw_fd();
        option(
            fd,
            if ip.is_ipv6() { 41 } else { 0 },
            if ip.is_ipv6() { 25 } else { 11 },
            1,
        )?;
        let mut nonce = [0u8; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut nonce))
            .map_err(|_| "Path correlation entropy unavailable")?;
        let overall = Instant::now() + Duration::from_secs(8);
        let mut gaps = 0;
        for ttl in 1..=max_hops.min(32) {
            if !active() {
                report.status = "cancelled".into();
                break;
            }
            if Instant::now() >= overall {
                report.reason = "Overall path budget reached".into();
                break;
            }
            option(
                fd,
                if ip.is_ipv6() { 41 } else { 0 },
                if ip.is_ipv6() { 16 } else { 2 },
                i32::from(ttl),
            )?;
            let mut payload = nonce.to_vec();
            payload.push(ttl);
            let started = Instant::now();
            let deadline = (started + timeout.min(Duration::from_millis(500))).min(overall);
            if let Err(error) = socket.send(&payload) {
                report.reason = format!("Path send: {error}");
                break;
            }
            let mut hop = Hop {
                ttl,
                reason: "no_correlated_reply".into(),
                ..Default::default()
            };
            while Instant::now() < deadline {
                if !active() {
                    report.status = "cancelled".into();
                    break;
                }
                let mut returned = [0u8; 64];
                let mut controls = [0u64; 128];
                let mut peer = [0u64; 16];
                let mut iov = IoVec {
                    base: returned.as_mut_ptr().cast(),
                    len: returned.len(),
                };
                let mut msg = Msg {
                    name: peer.as_mut_ptr().cast(),
                    name_len: 128,
                    iov: &mut iov,
                    iov_len: 1,
                    control: controls.as_mut_ptr().cast(),
                    control_len: 1024,
                    flags: 0,
                };
                let n = unsafe { recvmsg(fd, &mut msg, 0x2000 | 0x40) };
                if n >= 0 {
                    if n as usize != payload.len() || returned[..n as usize] != payload {
                        continue;
                    }
                    let bytes = unsafe {
                        std::slice::from_raw_parts(
                            controls.as_ptr().cast::<u8>(),
                            msg.control_len.min(1024),
                        )
                    };
                    if let Some((offender, kind, code)) = decode(bytes, ip.is_ipv6()) {
                        hop.address = offender.map(|ip| ip.to_string());
                        hop.latency_ms = Some(started.elapsed().as_secs_f64() * 1000.0);
                        let reached = (ip.is_ipv4() && kind == 3 && code == 3)
                            || (ip.is_ipv6() && kind == 1 && code == 4);
                        hop.reason = if reached {
                            "destination_port_unreachable".into()
                        } else {
                            format!("icmp_type_{kind}_code_{code}")
                        };
                        if reached && offender == Some(ip) {
                            report.status = "complete".into();
                        }
                        break;
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            gaps = if hop.address.is_none() { gaps + 1 } else { 0 };
            report.hops.push(hop);
            if report.status == "complete" || report.status == "cancelled" {
                break;
            }
            if gaps >= 3 {
                report.reason = "Stopped after three consecutive unresponsive hops".into();
                break;
            }
        }
        Ok(())
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        #[test]
        fn ancillary_parser_rejects_truncated_lengths() {
            for n in 0..80 {
                assert!(decode(&vec![0; n], false).is_none());
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cancelled_path_never_sends() {
        let r = trace(
            "127.0.0.1".parse().unwrap(),
            33434,
            3,
            Duration::from_millis(50),
            "",
            || false,
        );
        assert!(r.hops.is_empty());
        assert!(valid(&r));
    }
    #[cfg(target_os = "linux")]
    #[test]
    fn loopback_path_requires_correlated_kernel_error() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = socket.local_addr().unwrap().port();
        drop(socket);
        let r = trace(
            "127.0.0.1".parse().unwrap(),
            port,
            3,
            Duration::from_millis(100),
            "",
            || true,
        );
        assert_eq!(r.status, "complete", "{r:?}");
        assert_eq!(r.hops[0].address.as_deref(), Some("127.0.0.1"));
    }
}
