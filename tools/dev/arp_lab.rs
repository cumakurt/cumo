// SPDX-License-Identifier: AGPL-3.0-only
//! Disposable veth ARP wire test. Namespace identity is checked before any ip command.
use std::{
    ffi::{CString, c_int, c_uint, c_void},
    fs, io,
    mem::size_of,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
    process::Command,
    sync::mpsc,
    time::Duration,
};
#[repr(C)]
struct Address {
    family: u16,
    protocol: u16,
    index: i32,
    hatype: u16,
    packet_type: u8,
    halen: u8,
    address: [u8; 8],
}
#[repr(C)]
struct Timeval {
    seconds: isize,
    micros: isize,
}
unsafe extern "C" {
    fn geteuid() -> u32;
    fn socket(domain: c_int, kind: c_int, protocol: c_int) -> c_int;
    fn bind(fd: c_int, address: *const c_void, length: c_uint) -> c_int;
    fn recv(fd: c_int, bytes: *mut c_void, length: usize, flags: c_int) -> isize;
    fn sendto(
        fd: c_int,
        bytes: *const c_void,
        length: usize,
        flags: c_int,
        address: *const c_void,
        address_len: c_uint,
    ) -> isize;
    fn setsockopt(
        fd: c_int,
        level: c_int,
        option: c_int,
        value: *const c_void,
        length: c_uint,
    ) -> c_int;
    fn if_nametoindex(name: *const std::ffi::c_char) -> c_uint;
}
fn ip(args: &[&str]) -> Result<(), String> {
    let output = crate::util::capture(Command::new("ip").args(args), Duration::from_secs(5))?;
    if !output.status.success() {
        return Err(format!(
            "Private namespace ip command failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}
struct Link;
impl Drop for Link {
    fn drop(&mut self) {
        let _ = ip(&["link", "delete", "cumo-arp-a"]);
    }
}
fn responder(ready: mpsc::Sender<Result<(), String>>) -> Result<(), String> {
    let fd = unsafe { socket(17, 2, 0x0806u16.to_be() as c_int) };
    if fd < 0 {
        let error = io::Error::last_os_error().to_string();
        let _ = ready.send(Err(error.clone()));
        return Err(error);
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let index = unsafe { if_nametoindex(CString::new("cumo-arp-b").unwrap().as_ptr()) };
    if index == 0 {
        return Err(io::Error::last_os_error().to_string());
    }
    let mut address = Address {
        family: 17,
        protocol: 0x0806u16.to_be(),
        index: index as i32,
        hatype: 1,
        packet_type: 0,
        halen: 6,
        address: [0; 8],
    };
    let timeout = Timeval {
        seconds: 5,
        micros: 0,
    };
    if unsafe {
        bind(
            fd.as_raw_fd(),
            (&address as *const Address).cast(),
            size_of::<Address>() as c_uint,
        )
    } != 0
        || unsafe {
            setsockopt(
                fd.as_raw_fd(),
                1,
                20,
                (&timeout as *const Timeval).cast(),
                size_of::<Timeval>() as c_uint,
            )
        } != 0
    {
        return Err(io::Error::last_os_error().to_string());
    }
    ready.send(Ok(())).map_err(|e| e.to_string())?;
    loop {
        let mut request = [0; 8192];
        let n = unsafe {
            recv(
                fd.as_raw_fd(),
                request.as_mut_ptr().cast(),
                request.len(),
                0,
            )
        };
        if n < 0 {
            return Err(io::Error::last_os_error().to_string());
        }
        if n != 28 || request[..8] != [0, 1, 8, 0, 6, 4, 0, 1] || request[24..28] != [192, 0, 2, 2]
        {
            continue;
        }
        let mut reply = vec![0, 1, 8, 0, 6, 4, 0, 2, 2, 0, 0, 0, 0, 2, 192, 0, 2, 2];
        reply.extend(&request[8..14]);
        reply.extend(&request[14..18]);
        let mut wrong = reply.clone();
        wrong[24..28].copy_from_slice(&[192, 0, 2, 99]);
        address.address[..6].copy_from_slice(&request[8..14]);
        for bytes in [wrong, reply] {
            if unsafe {
                sendto(
                    fd.as_raw_fd(),
                    bytes.as_ptr().cast(),
                    bytes.len(),
                    0,
                    (&address as *const Address).cast(),
                    size_of::<Address>() as c_uint,
                )
            } != bytes.len() as isize
            {
                return Err(io::Error::last_os_error().to_string());
            }
        }
        break;
    }
    Ok(())
}
pub fn run(args: &[String]) -> Result<(), String> {
    let binary = Path::new(
        args.first()
            .ok_or("Usage: cumo-dev fixture-arp TEST_EXECUTABLE")?,
    )
    .canonicalize()
    .map_err(|e| e.to_string())?;
    let namespace = fs::read_link("/proc/self/ns/net").map_err(|e| e.to_string())?;
    if let Some(parent) = std::env::var_os("CUMO_ARP_LAB_PARENT_NETNS") {
        if namespace == Path::new(&parent) || unsafe { geteuid() } != 0 {
            return Err("A private network namespace and mapped root are required".into());
        }
    } else {
        let executable = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut command = Command::new("unshare");
        command
            .args(["--user", "--map-root-user", "--net"])
            .arg(executable)
            .arg("fixture-arp")
            .arg(binary)
            .env("CUMO_ARP_LAB_PARENT_NETNS", namespace);
        let status = crate::process::OwnedChild::spawn(&mut command)
            .and_then(|mut c| c.wait(Duration::from_secs(30)))
            .map_err(|e| e.to_string())?;
        return if status.success() {
            Ok(())
        } else {
            Err(format!("Private ARP namespace fixture failed: {status}"))
        };
    }
    ip(&[
        "link",
        "add",
        "cumo-arp-a",
        "type",
        "veth",
        "peer",
        "name",
        "cumo-arp-b",
    ])?;
    let _link = Link;
    for args in [
        &["link", "set", "cumo-arp-a", "address", "02:00:00:00:00:01"][..],
        &["link", "set", "cumo-arp-b", "address", "02:00:00:00:00:02"],
        &["address", "add", "192.0.2.1/24", "dev", "cumo-arp-a"],
        &["link", "set", "cumo-arp-a", "up"],
        &["link", "set", "cumo-arp-b", "up"],
    ] {
        ip(args)?;
    }
    let (tx, rx) = mpsc::channel();
    let worker = std::thread::spawn(move || responder(tx));
    rx.recv_timeout(Duration::from_secs(5))
        .map_err(|e| e.to_string())??;
    let mut command = Command::new(binary);
    command
        .args([
            "--exact",
            "native_arp::tests::isolated_link_fixture",
            "--ignored",
            "--nocapture",
        ])
        .env("CUMO_ARP_LAB_INTERFACE", "cumo-arp-a");
    let status = crate::process::OwnedChild::spawn(&mut command)
        .and_then(|mut c| c.wait(Duration::from_secs(15)))
        .map_err(|e| e.to_string())?;
    worker.join().map_err(|_| "ARP responder panicked")??;
    if !status.success() {
        return Err("ARP namespace fixture test failed".into());
    }
    println!(
        "Isolated ARP lab passed: explicit veth scope, invalid-correlation rejection, fresh reply and cancellation."
    );
    Ok(())
}
