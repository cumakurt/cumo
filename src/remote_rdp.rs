// SPDX-License-Identifier: AGPL-3.0-only
//! Actual FreeRDP-rendered capture in a private authenticated X server.
use super::{Screenshot, check, finish};
use crate::native_wire::Endpoint;
use std::os::{
    fd::AsRawFd,
    unix::{
        fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
};
use std::{
    fs::{self, File},
    io::{Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const WIDTH: usize = 1280;
const HEIGHT: usize = 800;
const TITLE: &str = "CUMO-remote-framebuffer";
const MAX_LOG: u64 = 1024 * 1024;
static RENDERER: std::sync::Mutex<()> = std::sync::Mutex::new(());

unsafe extern "C" {
    fn dup2(old: i32, new: i32) -> i32;
    fn fcntl(fd: i32, command: i32, argument: i32) -> i32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn setrlimit(resource: i32, limit: *const Limit) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn getuid() -> u32;
}
#[repr(C)]
struct Limit {
    current: u64,
    maximum: u64,
}
#[repr(C)]
struct Filter {
    code: u16,
    yes: u8,
    no: u8,
    value: u32,
}
#[repr(C)]
struct Program {
    length: u16,
    filter: *const Filter,
}

/// The helper can use only its inherited pinned TCP descriptor. X11 still uses
/// AF_UNIX; attempted redirects, proxies, DNS or side-channel sockets fail.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn restrict_network() -> std::io::Result<()> {
    let instructions = [
        Filter {
            code: 0x20,
            yes: 0,
            no: 0,
            value: 4,
        }, // seccomp_data.arch
        Filter {
            code: 0x15,
            yes: 1,
            no: 0,
            value: 0xc000003e,
        },
        Filter {
            code: 0x06,
            yes: 0,
            no: 0,
            value: 0x80000000,
        },
        Filter {
            code: 0x20,
            yes: 0,
            no: 0,
            value: 0,
        }, // syscall number
        Filter {
            code: 0x15,
            yes: 0,
            no: 4,
            value: 41,
        }, // socket
        Filter {
            code: 0x20,
            yes: 0,
            no: 0,
            value: 16,
        }, // first argument: family
        Filter {
            code: 0x15,
            yes: 1,
            no: 0,
            value: 2,
        }, // AF_INET
        Filter {
            code: 0x15,
            yes: 0,
            no: 1,
            value: 10,
        }, // AF_INET6
        Filter {
            code: 0x06,
            yes: 0,
            no: 0,
            value: 0x00050001,
        }, // EPERM
        Filter {
            code: 0x06,
            yes: 0,
            no: 0,
            value: 0x7fff0000,
        },
    ];
    let program = Program {
        length: instructions.len() as u16,
        filter: instructions.as_ptr(),
    };
    // SAFETY: fixed BPF program/length live for these synchronous Linux calls.
    if unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0
        || unsafe { prctl(22, 2usize, &program as *const Program) } != 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
fn restrict_network() -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "Pinned renderer network restriction unavailable",
    ))
}
fn limits(file_bytes: u64) -> std::io::Result<()> {
    // SAFETY: Linux resource identifiers and valid synchronous rlimit pointers.
    for (resource, value) in [(1, file_bytes), (9, 768 * 1024 * 1024)] {
        let limit = Limit {
            current: value,
            maximum: value,
        };
        if unsafe { setrlimit(resource, &limit) } != 0 {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(())
}

struct Group(Child);
impl Group {
    fn spawn(command: &mut Command) -> Result<Self, String> {
        command
            .process_group(0)
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        command
            .spawn()
            .map(Self)
            .map_err(|_| "Remote desktop helper could not start".into())
    }
    fn running(&mut self) -> bool {
        matches!(self.0.try_wait(), Ok(None))
    }
}
impl Drop for Group {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(None)) {
            return;
        }
        // SAFETY: process_group(0) established this child's own process group.
        unsafe { kill(-(self.0.id() as i32), 15) };
        let until = Instant::now() + Duration::from_millis(150);
        while Instant::now() < until {
            if matches!(self.0.try_wait(), Ok(Some(_))) {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        }
        unsafe { kill(-(self.0.id() as i32), 9) };
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Artifact {
    device: u64,
    inode: u64,
    owner: u32,
}
impl Artifact {
    fn at(path: &Path, socket: bool) -> Option<Self> {
        let metadata = fs::symlink_metadata(path).ok()?;
        if (socket && !metadata.file_type().is_socket()) || (!socket && !metadata.is_file()) {
            return None;
        }
        Some(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            owner: metadata.uid(),
        })
    }
}

/// Remember only artifacts attributed to this child before terminating it.
/// Unknown, replaced or foreign display files are always left untouched.
struct Display {
    child: Option<Group>,
    socket: PathBuf,
    lock: PathBuf,
    owned: Option<(Option<Artifact>, Artifact)>,
}
impl Display {
    fn spawn(command: &mut Command, display: u16) -> Result<Self, String> {
        let socket = PathBuf::from(format!("/tmp/.X11-unix/X{display}"));
        let lock = PathBuf::from(format!("/tmp/.X{display}-lock"));
        if fs::symlink_metadata(&socket).is_ok() || fs::symlink_metadata(&lock).is_ok() {
            return Err("Private RDP display number was busy; retry the capture".into());
        }
        Ok(Self {
            child: Some(Group::spawn(command)?),
            socket,
            lock,
            owned: None,
        })
    }
    fn observe(&mut self) {
        if self.owned.is_some_and(|(socket, _)| socket.is_some()) {
            return;
        }
        let Some(child) = &self.child else { return };
        let Some(lock) = Artifact::at(&self.lock, false) else {
            return;
        };
        if self.owned.is_some_and(|(_, original)| original != lock) {
            return;
        }
        let socket = Artifact::at(&self.socket, true);
        // SAFETY: getuid has no arguments and cannot fail.
        if socket.is_none_or(|socket| socket.owner == lock.owner)
            && lock.owner == unsafe { getuid() }
            && fs::read_to_string(&self.lock)
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok())
                == Some(child.0.id())
        {
            self.owned = Some((socket, lock));
        }
    }
    fn running(&mut self) -> bool {
        self.observe();
        self.child.as_mut().is_some_and(Group::running)
    }
}
impl Drop for Display {
    fn drop(&mut self) {
        self.observe();
        let pid = self.child.as_ref().map(|child| child.0.id());
        drop(self.child.take());
        let Some((socket, lock)) = self.owned else {
            return;
        };
        // Cancellation can happen after Xvfb creates its PID lock but before
        // it binds the display socket. Remove only that recorded lock when
        // no socket (including a symlink or an unknown file) occupies the path.
        let Some(socket) = socket else {
            if Artifact::at(&self.lock, false) == Some(lock)
                && fs::read_to_string(&self.lock)
                    .ok()
                    .and_then(|text| text.trim().parse::<u32>().ok())
                    == pid
                && fs::symlink_metadata(&self.socket)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            {
                let _ = fs::remove_file(&self.lock);
            }
            return;
        };
        if Artifact::at(&self.socket, true) == Some(socket)
            && Artifact::at(&self.lock, false) == Some(lock)
            && fs::read_to_string(&self.lock)
                .ok()
                .and_then(|text| text.trim().parse::<u32>().ok()) == pid
            // A live listener (including an inherited listener in another
            // process) must never be unlinked. Datagram connect cannot block
            // on a stream listener's accept queue; only refusal proves stale.
            && std::os::unix::net::UnixDatagram::unbound().is_ok_and(|probe| {
                probe.set_nonblocking(true).is_ok()
                    && probe.connect(&self.socket).is_err_and(|error| {
                        error.kind() == std::io::ErrorKind::ConnectionRefused
                    })
            })
            && Artifact::at(&self.socket, true) == Some(socket)
            && Artifact::at(&self.lock, false) == Some(lock)
        {
            let _ = fs::remove_file(&self.socket);
            let _ = fs::remove_file(&self.lock);
        }
    }
}
struct Work(PathBuf);
impl Work {
    fn create() -> Result<Self, String> {
        for _ in 0..8 {
            let mut nonce = [0; 12];
            File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut nonce))
                .map_err(|_| "Remote capture entropy unavailable")?;
            let hex: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
            let path =
                std::env::temp_dir().join(format!("cumo-remote-{}-{hex}", std::process::id()));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => (),
                Err(_) => return Err("Private remote capture workspace unavailable".into()),
            }
        }
        Err("Private remote capture workspace unavailable".into())
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
    fn create_file(&self, name: &str) -> Result<File, String> {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.file(name))
            .map_err(|_| "Private remote capture file could not be created".into())
    }
}
impl Drop for Work {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn executable(names: &[&str]) -> Option<PathBuf> {
    for name in names {
        for directory in ["/usr/bin", "/usr/local/bin", "/bin"] {
            let path = Path::new(directory).join(name);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}
fn response(
    stream: &mut TcpStream,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, String> {
    let mut bytes = vec![0; 4];
    for (start, end) in [(0, 4), (4, 19)] {
        if start == 4 {
            if bytes[..2] != [3, 0] {
                return Err("The selected endpoint did not return an RDP TPKT".into());
            }
            let length = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
            if ![11, 19].contains(&length) {
                return Err("RDP capture negotiation was malformed".into());
            }
            bytes.resize(length, 0);
        }
        let end = end.min(bytes.len());
        let mut at = start;
        while at < end {
            let budget = check(deadline, active)?.min(Duration::from_millis(50));
            stream
                .set_read_timeout(Some(budget))
                .map_err(|_| "RDP negotiation timeout setup failed")?;
            match stream.read(&mut bytes[at..end]) {
                Ok(0) => return Err("RDP capture negotiation was truncated".into()),
                Ok(size) => at += size,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err("RDP capture negotiation failed".into()),
            }
        }
    }
    Ok(bytes)
}
#[derive(Debug, PartialEq, Eq)]
enum CaptureSecurity {
    Tls { flags: u8 },
    StandardRdp { flags: Option<u8> },
}

impl CaptureSecurity {
    fn renderer_profile(&self) -> &'static str {
        match self {
            Self::Tls { .. } => "tls",
            Self::StandardRdp { .. } => "rdp",
        }
    }

    fn preflight_evidence(&self) -> String {
        match self {
            Self::Tls { flags } => {
                format!("X.224 preflight selected TLS (1, flags 0x{flags:02x})")
            }
            Self::StandardRdp { flags: Some(flags) } => {
                format!("X.224 preflight selected standard RDP (0, flags 0x{flags:02x})")
            }
            Self::StandardRdp { flags: None } => {
                "X.224 preflight returned a legacy confirmation without security flags".into()
            }
        }
    }
}

fn selected_security(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<CaptureSecurity, String> {
    let budget = check(deadline, active)?.min(Duration::from_millis(650));
    let mut stream = crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface)
        .map_err(|_| "RDP capture connection failed")?;
    stream
        .set_write_timeout(Some(budget))
        .map_err(|_| "RDP capture timeout setup failed")?;
    // Request TLS without NLA: offering both lets a server prefer NLA even when
    // its unauthenticated TLS logon screen is available.
    stream
        .write_all(&crate::native_rdp::negotiation_request(1))
        .map_err(|_| "RDP capture negotiation failed")?;
    let bytes = response(&mut stream, deadline, active)?;
    use crate::native_rdp::Negotiation;
    match crate::native_rdp::negotiation(&bytes, 1)
        .map_err(|_| "The selected endpoint did not confirm a supported RDP protocol")?
    {
        Negotiation::Selected { protocol: 1, flags } => Ok(CaptureSecurity::Tls { flags }),
        Negotiation::Selected { protocol: 0, flags } => {
            Ok(CaptureSecurity::StandardRdp { flags: Some(flags) })
        }
        Negotiation::Legacy => Ok(CaptureSecurity::StandardRdp { flags: None }),
        Negotiation::Rejected(5) => Err("RDP server requires NLA authentication for the tested connection (X.224 rejection 5); unauthenticated screenshot unavailable".into()),
        Negotiation::Rejected(code) => Err(format!(
            "RDP server rejected the credential-free security offer (X.224 rejection 0x{code:08x}); effective access policy is unknown"
        )),
        _ => Err("RDP selected an unsupported capture security profile".into()),
    }
}
fn xauthority(display: u16, cookie: &[u8; 16]) -> Vec<u8> {
    let mut out = 65535u16.to_be_bytes().to_vec(); // FamilyWild, exact display number.
    for value in [
        &[][..],
        display.to_string().as_bytes(),
        b"MIT-MAGIC-COOKIE-1",
        cookie,
    ] {
        out.extend((value.len() as u16).to_be_bytes());
        out.extend(value);
    }
    out
}
fn tool(
    command: &mut Command,
    path: &Path,
    max: u64,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, String> {
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| "Private desktop helper output unavailable")?;
    command.stdout(Stdio::from(file));
    // SAFETY: only async-signal-safe resource-limit syscalls after fork.
    unsafe {
        command.pre_exec(move || limits(max));
    }
    let mut child = Group::spawn(command)?;
    loop {
        check(deadline, active)?;
        match child.0.try_wait() {
            Ok(Some(status)) if status.success() => break,
            Ok(Some(_)) => return Err("Remote desktop surface helper failed".into()),
            Ok(None) => thread::sleep(Duration::from_millis(15)),
            Err(_) => return Err("Remote desktop surface helper could not be monitored".into()),
        }
    }
    if fs::metadata(path)
        .map_err(|_| "Desktop helper output missing")?
        .len()
        > max
    {
        return Err("Desktop helper output exceeded its bound".into());
    }
    fs::read(path).map_err(|_| "Desktop helper output could not be read".into())
}
fn frame_evidence(log: &[u8]) -> bool {
    let log = String::from_utf8_lossy(log);
    // Some distribution builds omit state-transition diagnostics. A parsed
    // received BitmapUpdate is the transport proof; capture additionally requires
    // the exact mapped client content window and nonuniform real XWD pixels.
    log.lines().any(|line| {
        if !line.contains("[com.freerdp.core.update]") {
            return false;
        }
        let Some((_, count)) = line.split_once("BitmapUpdate: ") else {
            return false;
        };
        count
            .trim()
            .parse::<u32>()
            .is_ok_and(|count| count > 0 && count <= 4096)
    })
}
fn window(tree: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(tree).ok()?;
    let mut matches = text.lines().filter(|line| {
        line.contains(&format!("\"{TITLE}\"")) && line.contains(&format!("{WIDTH}x{HEIGHT}+"))
    });
    let line = matches.next()?;
    if matches.next().is_some() {
        return None;
    }
    let id = line.split_ascii_whitespace().next()?;
    if !id.starts_with("0x")
        || id.len() > 18
        || !id[2..].bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some(id.into())
}
fn pixels(bytes: &[u8]) -> Result<(usize, usize, Vec<u8>), String> {
    if bytes.len() < 100 {
        return Err("RDP renderer did not produce a complete XWD header".into());
    }
    let field =
        |at: usize| u32::from_be_bytes(bytes[at * 4..at * 4 + 4].try_into().unwrap()) as usize;
    let (
        header,
        version,
        format,
        depth,
        width,
        height,
        xoffset,
        order,
        bpp,
        stride,
        visual,
        red,
        green,
        blue,
        colors,
    ) = (
        field(0),
        field(1),
        field(2),
        field(3),
        field(4),
        field(5),
        field(6),
        field(7),
        field(11),
        field(12),
        field(13),
        field(14) as u32,
        field(15) as u32,
        field(16) as u32,
        field(19),
    );
    if version != 7
        || format != 2
        || ![24, 32].contains(&depth)
        || width != WIDTH
        || height != HEIGHT
        || xoffset != 0
        || order > 1
        || ![24, 32].contains(&bpp)
        || visual != 4
        || !(100..=8192).contains(&header)
        || colors > 4096
        || stride < width * (bpp / 8)
        || stride > width * (bpp / 8) + 4096
    {
        return Err("RDP renderer surface uses an unsupported bounded XWD format".into());
    }
    let offset = header
        .checked_add(colors.checked_mul(12).ok_or("Invalid XWD color table")?)
        .ok_or("Invalid XWD offset")?;
    let size = stride.checked_mul(height).ok_or("Invalid XWD dimensions")?;
    if bytes.len() != offset.checked_add(size).ok_or("Invalid XWD size")? {
        return Err("RDP renderer surface was incomplete".into());
    }
    if red == 0
        || green == 0
        || blue == 0
        || red & green != 0
        || red & blue != 0
        || green & blue != 0
    {
        return Err("RDP renderer surface color masks were invalid".into());
    }
    let channel = |value: u32, mask: u32| -> u8 {
        let shift = mask.trailing_zeros();
        let maximum = mask >> shift;
        ((u64::from((value & mask) >> shift) * 255) / u64::from(maximum)) as u8
    };
    let mut rgb = Vec::with_capacity(width * height * 3);
    for line in bytes[offset..].chunks_exact(stride) {
        for pixel in line[..width * (bpp / 8)].chunks_exact(bpp / 8) {
            let value = if order == 0 {
                pixel.iter().enumerate().fold(0u32, |value, (shift, byte)| {
                    value | (u32::from(*byte) << (shift * 8))
                })
            } else {
                pixel
                    .iter()
                    .fold(0u32, |value, byte| (value << 8) | u32::from(*byte))
            };
            rgb.extend([
                channel(value, red),
                channel(value, green),
                channel(value, blue),
            ]);
        }
    }
    if rgb.chunks_exact(3).all(|pixel| pixel == &rgb[..3]) {
        return Err(
            "RDP renderer surface was uniform; no meaningful remote display was captured".into(),
        );
    }
    Ok((width, height, rgb))
}

pub(super) fn capture(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Screenshot, String> {
    if endpoint.tls {
        return Err(
            "RDP capture does not accept an outer TLS tunnel; use native RDP security negotiation"
                .into(),
        );
    }
    let security = selected_security(endpoint, deadline, active)?;
    let _slot = loop {
        check(deadline, active)?;
        match RENDERER.try_lock() {
            Ok(slot) => break slot,
            Err(std::sync::TryLockError::Poisoned(error)) => break error.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => thread::sleep(Duration::from_millis(30)),
        }
    };
    let client = executable(&["xfreerdp3", "xfreerdp"])
        .ok_or("RDP screenshot renderer is unavailable; install the system FreeRDP X11 client")?;
    let xvfb = executable(&["Xvfb"]).ok_or("RDP screenshot requires the system Xvfb helper")?;
    let xwininfo =
        executable(&["xwininfo"]).ok_or("RDP screenshot requires the system X11 window helper")?;
    let xwd =
        executable(&["xwd"]).ok_or("RDP screenshot requires the system XWD surface helper")?;
    let work = Work::create()?;
    let mut random = [0; 18];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| "Remote capture entropy unavailable")?;
    let display = 10000 + (u16::from_be_bytes([random[0], random[1]]) % 50000);
    let cookie: [u8; 16] = random[2..].try_into().unwrap();
    work.create_file("authority")?
        .write_all(&xauthority(display, &cookie))
        .map_err(|_| "Private X11 authentication could not be created")?;
    let display_name = format!(":{display}");
    let mut server_command = Command::new(xvfb);
    server_command
        .args([
            display_name.as_str(),
            "-screen",
            "0",
            "1280x800x24",
            "-nolisten",
            "tcp",
            "-br",
            "-noreset",
            "-auth",
        ])
        .arg(work.file("authority"))
        .stdout(Stdio::null());
    let mut server = Display::spawn(&mut server_command, display)?;
    while !Path::new(&format!("/tmp/.X11-unix/X{display}")).exists() {
        check(deadline, active)?;
        if !server.running() {
            return Err("Private RDP display failed to start".into());
        }
        thread::sleep(Duration::from_millis(20));
    }
    let budget = check(deadline, active)?.min(Duration::from_millis(650));
    let stream = crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface)
        .map_err(|_| "Pinned RDP renderer connection failed")?;
    let socket = stream.as_raw_fd();
    let log = work.create_file("renderer.log")?;
    let mut command = Command::new(client);
    command
        .args([
            "/v:|:3",
            "/p",
            "-authentication",
            "-auto-reconnect",
            "-clipboard",
            "-grab-keyboard",
            "-grab-mouse",
            "-mouse-motion",
            "-decorations",
            "-gfx",
            "-rfx",
            "-nsc",
            "/audio-mode:2",
            "/gdi:sw",
            "/bpp:32",
            "/size:1280x800",
            "/window-position:0x0",
            "/cert:ignore",
            "/log-level:WARN",
            "/log-filters:com.freerdp.core.update:TRACE",
        ])
        .arg(format!("/sec:{}", security.renderer_profile()))
        .arg(format!("/t:{TITLE}"))
        .arg(format!(
            "/timeout:{}",
            check(deadline, active)?.as_millis().min(10000)
        ))
        .env("DISPLAY", &display_name)
        .env("XAUTHORITY", work.file("authority"))
        .env("WLOG_APPENDER", "CONSOLE")
        .env_remove("WLOG_PREFIX")
        .env_remove("WLOG_FILTER")
        .env_remove("WLOG_LEVEL")
        .env("XDG_CONFIG_HOME", &work.0)
        .env("XDG_CACHE_HOME", &work.0)
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy")
        .env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .stdout(Stdio::from(
            log.try_clone()
                .map_err(|_| "Private RDP renderer log unavailable")?,
        ))
        .stderr(Stdio::from(log));
    command.process_group(0).stdin(Stdio::null());
    // SAFETY: only descriptor/resource/prctl operations after fork. The original
    // socket is kept alive until spawn completes; fd3 has no close-on-exec flag.
    unsafe {
        command.pre_exec(move || {
            if dup2(socket, 3) < 0 || fcntl(3, 2, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            limits(MAX_LOG)?;
            restrict_network()
        });
    }
    let mut renderer = Group(
        command
            .spawn()
            .map_err(|_| "Pinned FreeRDP renderer could not start")?,
    );
    drop(stream);
    let mut surface_ready = None;
    loop {
        check(deadline, active)?;
        if !server.running() {
            return Err("Private RDP display stopped before capture".into());
        }
        if !renderer.running() {
            return Err(
                "RDP did not activate a credential-free display; no screenshot was created".into(),
            );
        }
        let metadata =
            fs::metadata(work.file("renderer.log")).map_err(|_| "RDP renderer log unavailable")?;
        if metadata.len() > MAX_LOG {
            return Err("RDP renderer exceeded its diagnostic bound".into());
        }
        let log =
            fs::read(work.file("renderer.log")).map_err(|_| "RDP renderer evidence unavailable")?;
        if frame_evidence(&log) {
            let since = surface_ready.get_or_insert_with(Instant::now);
            if since.elapsed() < Duration::from_millis(250) {
                thread::sleep(Duration::from_millis(30));
                continue;
            }
            let mut find = Command::new(&xwininfo);
            find.args(["-root", "-tree"])
                .env("DISPLAY", &display_name)
                .env("XAUTHORITY", work.file("authority"));
            if let Ok(tree) = tool(&mut find, &work.file("windows"), 16384, deadline, active)
                && let Some(id) = window(&tree)
            {
                let mut dump = Command::new(&xwd);
                dump.args(["-id", &id, "-nobdrs", "-silent"])
                    .env("DISPLAY", &display_name)
                    .env("XAUTHORITY", work.file("authority"));
                let bytes = tool(
                    &mut dump,
                    &work.file("surface.xwd"),
                    6 * 1024 * 1024,
                    deadline,
                    active,
                )?;
                if let Ok((width, height, rgb)) = pixels(&bytes) {
                    return finish(
                        width,
                        height,
                        &rgb,
                        "RDP",
                        format!(
                            "{}. The renderer used the {} profile on a separate preconnected socket to the same selected peer. A received RDP BitmapUpdate and the exact mapped FreeRDP client window were required before recording the {width}x{height} content on a private authenticated X display. No credentials were supplied. TLS certificate trust and endpoint-wide NLA policy were not assessed. Keyboard, pointer motion, clipboard, drive/audio redirection and reconnect were disabled.",
                            security.preflight_evidence(),
                            security.renderer_profile(),
                        ),
                    );
                }
            }
        }
        thread::sleep(Duration::from_millis(75));
    }
}

#[cfg(test)]
#[path = "remote_rdp_tests.rs"]
mod tests;
