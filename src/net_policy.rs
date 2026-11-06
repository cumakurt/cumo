// SPDX-License-Identifier: AGPL-3.0-only
//! Workspace network policy: interface bind, HTTP(S) proxy, printer exclusion.
use serde::Serialize;
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket},
    process::Command,
    time::Duration,
};

/// Common printer / JetDirect / IPP / LPD ports skipped when exclusion is enabled.
pub const PRINTER_PORTS: &[u16] = &[515, 631, 9100, 9101, 9102, 9112, 3702, 8611, 8612];

#[derive(Clone, Debug, Serialize)]
pub struct NetworkInterface {
    pub name: String,
    pub addresses: Vec<String>,
    pub is_up: bool,
}

pub fn is_printer_port(port: u16) -> bool {
    PRINTER_PORTS.contains(&port)
}

pub fn filter_tcp_ports(ports: Vec<u16>, exclude_printers: bool) -> Vec<u16> {
    if !exclude_printers {
        return ports;
    }
    ports
        .into_iter()
        .filter(|port| !is_printer_port(*port))
        .collect()
}

pub fn is_printer_device(device_class: Option<&str>, service_name: &str) -> bool {
    if device_class.is_some_and(|class| class.eq_ignore_ascii_case("printer")) {
        return true;
    }
    let name = service_name.to_ascii_lowercase();
    name.contains("printer")
        || name.contains("ipp")
        || name.contains("jetdirect")
        || name.contains("cups")
        || name == "lpd"
        || name == "bjnp"
}

pub fn validate_interface_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Ok(());
    }
    if name.len() > 32
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
    {
        return Err(
            "Network interface name must be 1–32 ASCII letters, digits, '.', '-' or '_'".into(),
        );
    }
    if name == "." || name == ".." || name.contains('/') {
        return Err("Network interface name is invalid".into());
    }
    Ok(())
}

pub fn validate_http_proxy(proxy: &str) -> Result<(), String> {
    if proxy.is_empty() {
        return Ok(());
    }
    if proxy.len() > 512 {
        return Err("HTTP proxy URL must be at most 512 characters".into());
    }
    let lower = proxy.to_ascii_lowercase();
    if !(lower.starts_with("http://") || lower.starts_with("https://")) {
        return Err("HTTP proxy must use http:// or https:// (SOCKS is not supported)".into());
    }
    let without_scheme = proxy
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(proxy);
    let host_part = without_scheme
        .rsplit('@')
        .next()
        .unwrap_or(without_scheme)
        .split('/')
        .next()
        .unwrap_or("");
    if host_part.is_empty() || host_part.starts_with(':') {
        return Err("HTTP proxy URL is missing a host".into());
    }
    Ok(())
}

/// Redact userinfo in proxy URLs for API responses while keeping scheme/host/port visible.
pub fn redact_http_proxy(proxy: &str) -> String {
    if proxy.is_empty() || !proxy.contains('@') {
        return proxy.to_owned();
    }
    let Some((scheme, rest)) = proxy.split_once("://") else {
        return proxy.to_owned();
    };
    let Some((_userinfo, host)) = rest.rsplit_once('@') else {
        return proxy.to_owned();
    };
    format!("{scheme}://***@{host}")
}

/// Reconcile a redacted proxy form (`scheme://***@host`) with the stored secret URL.
///
/// The UI shows redacted userinfo. Saving must keep credentials while still allowing the
/// operator to change scheme/host/port without re-typing the password.
pub fn merge_redacted_http_proxy(stored: &str, submitted: &str) -> Result<String, String> {
    if !submitted.contains("***@") {
        return Ok(submitted.to_owned());
    }
    validate_http_proxy(submitted)?;
    if stored.is_empty() {
        return Err(
            "Proxy credentials were redacted; enter the full proxy URL including credentials"
                .into(),
        );
    }
    validate_http_proxy(stored)?;
    if redact_http_proxy(stored) == submitted {
        return Ok(stored.to_owned());
    }
    let Some((scheme, rest)) = submitted.split_once("://") else {
        return Err("HTTP proxy URL is missing a scheme".into());
    };
    let Some((_marker, host)) = rest.rsplit_once('@') else {
        return Err("HTTP proxy URL is missing a host".into());
    };
    if host.is_empty() || host.starts_with(':') {
        return Err("HTTP proxy URL is missing a host".into());
    }
    let Some((_stored_scheme, stored_rest)) = stored.split_once("://") else {
        return Err("Stored HTTP proxy URL is invalid".into());
    };
    let Some((userinfo, _)) = stored_rest.rsplit_once('@') else {
        // Stored proxy had no credentials; accept the new host without inventing userinfo.
        let merged = format!("{scheme}://{host}");
        validate_http_proxy(&merged)?;
        return Ok(merged);
    };
    if userinfo.is_empty() || userinfo.contains("***") {
        return Err(
            "Proxy credentials were redacted; enter the full proxy URL including credentials"
                .into(),
        );
    }
    let merged = format!("{scheme}://{userinfo}@{host}");
    validate_http_proxy(&merged)?;
    Ok(merged)
}

pub fn validate_report_branding(
    org: &str,
    title: &str,
    blurb: &str,
    logo_png_base64: &str,
) -> Result<(), String> {
    if org.len() > 120 {
        return Err("Report organization name must be at most 120 characters".into());
    }
    if title.len() > 160 {
        return Err("Report cover title must be at most 160 characters".into());
    }
    if blurb.len() > 800 {
        return Err("Report cover blurb must be at most 800 characters".into());
    }
    if logo_png_base64.is_empty() {
        return Ok(());
    }
    if logo_png_base64.len() > 120_000 {
        return Err("Report logo exceeds the 90 KiB encoded PNG limit".into());
    }
    if !logo_png_base64.chars().all(|c| {
        c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '=' || c == '\n' || c == '\r'
    }) {
        return Err("Report logo must be raw base64 PNG data".into());
    }
    let compact: String = logo_png_base64
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    let bytes =
        decode_base64(&compact).map_err(|_| "Report logo is not valid base64".to_string())?;
    if bytes.len() > 90 * 1024 {
        return Err("Report logo exceeds the 90 KiB PNG limit".into());
    }
    if bytes.len() < 8 || &bytes[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err("Report logo must be a PNG image".into());
    }
    Ok(())
}

fn decode_base64(input: &str) -> Result<Vec<u8>, ()> {
    fn value(c: u8) -> Option<u8> {
        match c {
            b'A'..=b'Z' => Some(c - b'A'),
            b'a'..=b'z' => Some(c - b'a' + 26),
            b'0'..=b'9' => Some(c - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks_exact(4) {
        let (a, b, c, d) = (chunk[0], chunk[1], chunk[2], chunk[3]);
        let va = value(a).ok_or(())?;
        let vb = value(b).ok_or(())?;
        let vc = if c == b'=' { 0 } else { value(c).ok_or(())? };
        let vd = if d == b'=' { 0 } else { value(d).ok_or(())? };
        out.push((va << 2) | (vb >> 4));
        if c != b'=' {
            out.push((vb << 4) | (vc >> 2));
        }
        if d != b'=' {
            out.push((vc << 6) | vd);
        }
    }
    Ok(out)
}

pub fn list_interfaces() -> Vec<NetworkInterface> {
    let mut rows = Vec::new();
    let Ok(entries) = fs::read_dir("/sys/class/net") else {
        return rows;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if validate_interface_name(&name).is_err() {
            continue;
        }
        let operstate = fs::read_to_string(entry.path().join("operstate")).unwrap_or_default();
        let is_up = matches!(operstate.trim(), "up" | "unknown");
        rows.push(NetworkInterface {
            name: name.clone(),
            addresses: interface_addresses(&name),
            is_up,
        });
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    rows
}

fn interface_addresses(name: &str) -> Vec<String> {
    let output = Command::new("ip")
        .args(["-o", "addr", "show", "dev", name])
        .output();
    let Ok(output) = output else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&output.stdout);
    let mut addresses = Vec::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        while let Some(token) = parts.next() {
            if (token == "inet" || token == "inet6")
                && let Some(addr) = parts.next()
            {
                let clean = addr.split('/').next().unwrap_or(addr);
                if !clean.is_empty() {
                    addresses.push(clean.to_owned());
                }
            }
        }
    }
    addresses
}

/// Apply curl proxy flags. Empty proxy keeps direct egress with `--noproxy *`.
pub fn apply_curl_proxy(command: &mut Command, proxy: &str) {
    if proxy.is_empty() {
        command.args(["--noproxy", "*"]);
    } else {
        command.args(["--proxy", proxy, "--noproxy", "127.0.0.1,localhost,::1"]);
    }
}

pub fn scoped_address(ip: IpAddr, port: u16, interface: &str) -> Result<SocketAddr, String> {
    let mut address = SocketAddr::new(ip, port);
    if let IpAddr::V6(ip) = ip
        && ip.is_unicast_link_local()
    {
        validate_interface_name(interface)?;
        if interface.is_empty() {
            return Err("A link-local IPv6 target requires a selected network interface".into());
        }
        #[cfg(target_os = "linux")]
        {
            unsafe extern "C" {
                fn if_nametoindex(name: *const i8) -> u32;
            }
            let name = std::ffi::CString::new(interface).map_err(|_| "Invalid interface")?;
            let index = unsafe { if_nametoindex(name.as_ptr()) };
            if index == 0 {
                return Err("Selected interface is unavailable".into());
            }
            if let SocketAddr::V6(value) = &mut address {
                value.set_scope_id(index);
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            return Err("Link-local IPv6 interface selection requires Linux".into());
        }
    }
    Ok(address)
}

pub(crate) fn bind_existing_datagram(
    socket: UdpSocket,
    interface: &str,
) -> Result<UdpSocket, String> {
    if interface.is_empty() {
        return Ok(socket);
    }
    validate_interface_name(interface)?;
    #[cfg(target_os = "linux")]
    {
        linux_bind_device(socket, interface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = socket;
        Err("Interface binding requires Linux".into())
    }
}

pub fn tcp_connect(
    address: SocketAddr,
    timeout: Duration,
    interface: &str,
) -> Result<TcpStream, String> {
    let _operation = crate::scan_runtime::live::operation()?;
    let address = if matches!(address,SocketAddr::V6(value) if value.ip().is_unicast_link_local() && value.scope_id()==0)
    {
        scoped_address(address.ip(), address.port(), interface)?
    } else {
        address
    };
    if interface.is_empty() {
        return TcpStream::connect_timeout(&address, timeout).map_err(|e| e.to_string());
    }
    validate_interface_name(interface)?;
    #[cfg(target_os = "linux")]
    {
        linux_tcp_connect(address, timeout, interface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (address, timeout, interface);
        Err("Network interface binding is only supported on Linux".into())
    }
}

/// A liveness connection can stop once another independent probe confirms the host.
/// Policy pacing remains identical to ordinary TCP discovery.
pub fn tcp_connect_cancellable(
    address: SocketAddr,
    timeout: Duration,
    interface: &str,
    active: &mut dyn FnMut() -> bool,
) -> Result<TcpStream, String> {
    if !active() {
        return Err("Liveness probe cancelled".into());
    }
    let _operation = crate::scan_runtime::live::operation_while(active)?;
    if !active() {
        return Err("Liveness probe cancelled".into());
    }
    let address = scoped_address(address.ip(), address.port(), interface)?;
    if !interface.is_empty() {
        validate_interface_name(interface)?;
    }
    #[cfg(target_os = "linux")]
    {
        linux_tcp_connect_cancellable(address, timeout, interface, active)
    }
    #[cfg(not(target_os = "linux"))]
    {
        tcp_connect(address, timeout, interface)
    }
}

#[allow(dead_code)]
pub fn udp_bind(interface: &str, ipv6: bool) -> Result<UdpSocket, String> {
    let bind = if ipv6 {
        SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let socket = UdpSocket::bind(bind).map_err(|e| e.to_string())?;
    if interface.is_empty() {
        return Ok(socket);
    }
    validate_interface_name(interface)?;
    #[cfg(target_os = "linux")]
    {
        linux_bind_device(socket, interface)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = interface;
        Err("Network interface binding is only supported on Linux".into())
    }
}

#[cfg(target_os = "linux")]
#[allow(dead_code)]
fn linux_bind_device(socket: UdpSocket, interface: &str) -> Result<UdpSocket, String> {
    use std::os::fd::AsRawFd;
    bind_to_device(socket.as_raw_fd(), interface)?;
    Ok(socket)
}

#[cfg(target_os = "linux")]
fn linux_tcp_connect(
    address: SocketAddr,
    timeout: Duration,
    interface: &str,
) -> Result<TcpStream, String> {
    linux_tcp_connect_cancellable(address, timeout, interface, &mut || true)
}

#[cfg(target_os = "linux")]
fn linux_tcp_connect_cancellable(
    address: SocketAddr,
    timeout: Duration,
    interface: &str,
    active: &mut dyn FnMut() -> bool,
) -> Result<TcpStream, String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    let domain = match address {
        SocketAddr::V4(_) => 2,  // AF_INET
        SocketAddr::V6(_) => 10, // AF_INET6
    };
    let fd = unsafe { sys::socket(domain, 1, 0) }; // SOCK_STREAM
    if fd < 0 {
        return Err("Failed to create TCP socket".into());
    }
    if !interface.is_empty()
        && let Err(error) = bind_to_device(fd, interface)
    {
        unsafe {
            sys::close(fd);
        }
        return Err(error);
    }
    let stream = unsafe { TcpStream::from_raw_fd(fd) };
    stream.set_nonblocking(true).map_err(|e| e.to_string())?;
    let connect_rc = unsafe { sys_connect(stream.as_raw_fd(), address) };
    if connect_rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() != std::io::ErrorKind::WouldBlock && err.raw_os_error() != Some(115) {
            return Err(err.to_string());
        }
    }
    wait_connected(&stream, timeout, active)?;
    stream.set_nonblocking(false).map_err(|e| e.to_string())?;
    Ok(stream)
}

#[cfg(target_os = "linux")]
unsafe fn sys_connect(fd: i32, address: SocketAddr) -> i32 {
    match address {
        SocketAddr::V4(v4) => {
            let addr = SockAddrIn {
                sin_family: 2, // AF_INET
                sin_port: v4.port().to_be(),
                sin_addr: u32::from_ne_bytes(v4.ip().octets()),
                sin_zero: [0; 8],
            };
            unsafe {
                sys::connect(
                    fd,
                    &addr as *const SockAddrIn as *const u8,
                    std::mem::size_of::<SockAddrIn>() as u32,
                )
            }
        }
        SocketAddr::V6(v6) => {
            let addr = SockAddrIn6 {
                sin6_family: 10, // AF_INET6
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: v6.ip().octets(),
                sin6_scope_id: v6.scope_id(),
            };
            unsafe {
                sys::connect(
                    fd,
                    &addr as *const SockAddrIn6 as *const u8,
                    std::mem::size_of::<SockAddrIn6>() as u32,
                )
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrIn {
    sin_family: u16,
    sin_port: u16,
    sin_addr: u32,
    sin_zero: [u8; 8],
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct SockAddrIn6 {
    sin6_family: u16,
    sin6_port: u16,
    sin6_flowinfo: u32,
    sin6_addr: [u8; 16],
    sin6_scope_id: u32,
}

#[cfg(target_os = "linux")]
fn wait_connected(
    stream: &TcpStream,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    let fd = stream.as_raw_fd();
    let mut pollfd = sys::PollFd {
        fd,
        events: 0x0004, // POLLOUT
        revents: 0,
    };
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if !active() {
            return Err("Liveness probe cancelled".into());
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err("Interface-bound connect timed out".into());
        }
        let millis = remaining.as_millis().clamp(1, 20) as i32;
        let ready = unsafe { sys::poll(&mut pollfd, 1usize, millis) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err("Interface-bound connect poll failed".into());
        }
        if ready > 0 {
            break;
        }
    }
    let mut err: i32 = 0;
    let mut len = std::mem::size_of::<i32>() as u32;
    let rc = unsafe {
        sys::getsockopt(
            fd,
            1, // SOL_SOCKET
            4, // SO_ERROR
            &mut err as *mut i32 as *mut u8,
            &mut len,
        )
    };
    if rc != 0 {
        return Err("Interface-bound connect failed".into());
    }
    if err != 0 {
        return Err(std::io::Error::from_raw_os_error(err).to_string());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn bind_to_device(fd: i32, interface: &str) -> Result<(), String> {
    let mut bytes = interface.as_bytes().to_vec();
    if bytes.len() >= 16 {
        return Err("Network interface name is too long for SO_BINDTODEVICE".into());
    }
    bytes.push(0);
    let rc = unsafe {
        sys::setsockopt(
            fd,
            1,  // SOL_SOCKET
            25, // SO_BINDTODEVICE
            bytes.as_ptr().cast::<i32>(),
            bytes.len() as u32,
        )
    };
    if rc != 0 {
        return Err(format!(
            "Could not bind to network interface '{interface}' (requires CAP_NET_RAW or root on many kernels)"
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
mod sys {
    #[repr(C)]
    pub struct PollFd {
        pub fd: i32,
        pub events: i16,
        pub revents: i16,
    }
    unsafe extern "C" {
        pub fn socket(domain: i32, ty: i32, protocol: i32) -> i32;
        pub fn close(fd: i32) -> i32;
        pub fn connect(sockfd: i32, addr: *const u8, addrlen: u32) -> i32;
        pub fn setsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *const i32,
            optlen: u32,
        ) -> i32;
        pub fn getsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *mut u8,
            optlen: *mut u32,
        ) -> i32;
        pub fn poll(fds: *mut PollFd, nfds: usize, timeout: i32) -> i32;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn cancellable_liveness_connect_preserves_peer_and_cancels_before_sending() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        assert!(
            super::tcp_connect_cancellable(
                address,
                std::time::Duration::from_secs(1),
                "",
                &mut || false
            )
            .unwrap_err()
            .contains("cancelled")
        );
        let stream = super::tcp_connect_cancellable(
            address,
            std::time::Duration::from_millis(200),
            "",
            &mut || true,
        )
        .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), address);
        let (_, peer) = listener.accept().unwrap();
        assert_eq!(peer, stream.local_addr().unwrap());
    }

    use super::*;

    #[test]
    fn printer_ports_and_proxy_validation() {
        assert!(is_printer_port(9100));
        assert!(is_printer_port(8611));
        assert!(is_printer_port(8612));
        assert!(is_printer_device(None, "BJNP"));
        assert!(!is_printer_port(22));
        assert_eq!(filter_tcp_ports(vec![22, 9100, 80], true), vec![22, 80]);
        assert!(validate_http_proxy("").is_ok());
        assert!(validate_http_proxy("http://127.0.0.1:8080").is_ok());
        assert!(validate_http_proxy("socks5://127.0.0.1:1080").is_err());
        assert_eq!(
            redact_http_proxy("http://user:secret@127.0.0.1:8080"),
            "http://***@127.0.0.1:8080"
        );
        assert_eq!(
            redact_http_proxy("http://127.0.0.1:8080"),
            "http://127.0.0.1:8080"
        );
        assert_eq!(
            merge_redacted_http_proxy(
                "http://user:secret@127.0.0.1:8080",
                "http://***@127.0.0.1:8080"
            )
            .unwrap(),
            "http://user:secret@127.0.0.1:8080"
        );
        assert_eq!(
            merge_redacted_http_proxy(
                "http://user:secret@127.0.0.1:8080",
                "http://***@10.0.0.1:9090"
            )
            .unwrap(),
            "http://user:secret@10.0.0.1:9090"
        );
        assert_eq!(
            merge_redacted_http_proxy("http://127.0.0.1:8080", "https://***@proxy.example:8443")
                .unwrap(),
            "https://proxy.example:8443"
        );
        assert!(
            merge_redacted_http_proxy("", "http://***@127.0.0.1:8080")
                .unwrap_err()
                .contains("full proxy URL")
        );
        assert!(validate_interface_name("eth0").is_ok());
        assert!(validate_interface_name("../etc").is_err());
        assert!(is_printer_device(Some("printer"), "HTTP"));
        assert!(is_printer_device(None, "JetDirect"));
    }

    #[test]
    fn branding_rejects_non_png() {
        assert!(validate_report_branding("Org", "Title", "Blurb", "").is_ok());
        assert!(validate_report_branding("Org", "Title", "Blurb", "not-base64!!!").is_err());
    }
}
