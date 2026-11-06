// SPDX-License-Identifier: AGPL-3.0-only
//! Child-only network egress restriction, layered with Chromium's own sandbox.
use std::io;
#[repr(C)]
#[derive(Clone, Copy)]
struct Instruction {
    code: u16,
    yes: u8,
    no: u8,
    value: u32,
}
#[repr(C)]
struct Program {
    length: u16,
    instructions: *const Instruction,
}
const fn load(offset: u32) -> Instruction {
    Instruction {
        code: 0x20,
        yes: 0,
        no: 0,
        value: offset,
    }
}
const fn equal(value: u32, yes: u8, no: u8) -> Instruction {
    Instruction {
        code: 0x15,
        yes,
        no,
        value,
    }
}
const fn ret(value: u32) -> Instruction {
    Instruction {
        code: 0x06,
        yes: 0,
        no: 0,
        value,
    }
}
const DENY: u32 = 0x0005_0001; // SECCOMP_RET_ERRNO | EPERM
const ALLOW: u32 = 0x7fff_0000;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const ABI: (u32, u32, u32, [u32; 7]) = (0xc000_003e, 41, 53, [425, 426, 427, 101, 310, 311, 438]);
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const ABI: (u32, u32, u32, [u32; 7]) = (0xc000_00b7, 198, 199, [425, 426, 427, 117, 270, 271, 438]);

#[cfg(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub(super) fn install() -> io::Result<()> {
    let (arch, socket, socketpair, extra) = ABI;
    // Check the ABI before syscall numbers. x32 syscall aliases cannot bypass this filter.
    // No allocator operations are permitted in the child between fork and exec.
    let mut instructions = [ret(ALLOW); 27];
    instructions[..6].copy_from_slice(&[
        load(4),
        equal(arch, 1, 0),
        ret(DENY),
        load(0),
        Instruction {
            code: 0x35,
            yes: 0,
            no: 1,
            value: 0x4000_0000,
        },
        ret(DENY),
    ]);
    // io_uring socket operations and cross-process descriptor/memory access are not
    // needed by this pipe/AF_UNIX-only mode and could bypass a socket-family check.
    for (index, syscall) in extra.into_iter().enumerate() {
        instructions[6 + index * 2] = equal(syscall, 0, 1);
        instructions[7 + index * 2] = ret(DENY);
    }
    instructions[20..].copy_from_slice(&[
        equal(socket, 1, 0),
        equal(socketpair, 0, 4),
        load(16),
        equal(1, 1, 0),
        ret(DENY),
        ret(ALLOW),
        ret(ALLOW),
    ]);
    let program = Program {
        length: instructions.len() as u16,
        instructions: instructions.as_ptr(),
    };
    // SAFETY: Linux prctl constants and a synchronous fixed-layout BPF buffer. Called
    // only in a child before exec; Chromium descendants inherit the restrictions.
    if unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0
        || unsafe { prctl(22, 2usize, &program as *const Program, 0usize, 0usize) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(not(all(
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub(super) fn install() -> io::Result<()> {
    Err(io::Error::from_raw_os_error(95))
}
unsafe extern "C" {
    fn prctl(option: i32, ...) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn filter_denies_internet_sockets_and_preserves_local_ipc_in_a_child() {
        const KEY: &str = "CUMO_BROWSER_EGRESS_TEST_CHILD";
        if std::env::var_os(KEY).is_some() {
            if std::env::var_os("CUMO_BROWSER_EGRESS_EXEC_CHILD").is_none() {
                install().unwrap();
            }
            assert_eq!(
                std::net::TcpListener::bind("127.0.0.1:0")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                std::net::UdpSocket::bind("[::1]:0").unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            let (mut read, mut write) = std::os::unix::net::UnixStream::pair().unwrap();
            use std::io::{Read, Write};
            write.write_all(b"ipc").unwrap();
            let mut value = [0; 3];
            read.read_exact(&mut value).unwrap();
            assert_eq!(&value, b"ipc");
            // A descendant must not regain socket creation after exec.
            if std::env::var_os("CUMO_BROWSER_EGRESS_EXEC_CHILD").is_none() {
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "chromium::egress::tests::filter_denies_internet_sockets_and_preserves_local_ipc_in_a_child", "--nocapture"])
                    .env(KEY, "1").env("CUMO_BROWSER_EGRESS_EXEC_CHILD", "1")
                    .output().unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        }
        let output=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","chromium::egress::tests::filter_denies_internet_sockets_and_preserves_local_ipc_in_a_child","--nocapture"]).env(KEY,"1").output().unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[cfg(all(
    test,
    target_os = "linux",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
mod failure_tests {
    use super::*;
    #[test]
    #[ignore = "requires Chromium and a child-only Linux seccomp failure fixture"]
    fn unavailable_filter_never_falls_back_to_an_unrestricted_browser() {
        const KEY: &str = "CUMO_BROWSER_FILTER_FAILURE_CHILD";
        if std::env::var_os(KEY).is_some() {
            assert!(
                crate::chromium::chromium_executable().is_some(),
                "Chromium fixture required"
            );
            let syscall = if cfg!(target_arch = "x86_64") {
                157
            } else {
                167
            };
            let instructions = [load(0), equal(syscall, 0, 1), ret(DENY), ret(ALLOW)];
            let program = Program {
                length: instructions.len() as u16,
                instructions: instructions.as_ptr(),
            };
            // SAFETY: test-child-only fixed BPF fixture; subsequent prctl calls fail.
            assert_eq!(unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) }, 0);
            assert_eq!(
                unsafe { prctl(22, 2usize, &program as *const Program, 0usize, 0usize) },
                0
            );
            let error = crate::chromium::Browser::launch_discovery()
                .err()
                .expect("Isolation failure must reject launch");
            assert!(error.contains("Start Chromium"));
            return;
        }
        let output=std::process::Command::new(std::env::current_exe().unwrap()).args(["--exact","chromium::egress::failure_tests::unavailable_filter_never_falls_back_to_an_unrestricted_browser","--ignored","--nocapture"]).env(KEY,"1").output().unwrap();
        assert!(
            output.status.success(),
            "{} {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
