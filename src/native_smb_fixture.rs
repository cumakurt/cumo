// SPDX-License-Identifier: AGPL-3.0-only
//! Shared private, mandatory-signing Samba harness for interoperability tests only.
use std::{
    io::{BufRead, BufReader},
    os::unix::process::CommandExt,
    process::{Child, Stdio},
    time::{Duration, Instant},
};
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}
pub struct Fixture(Option<Child>);
impl Fixture {
    pub fn start() -> (Self, serde_json::Value) {
        Self::start_with_role(false)
    }
    pub fn start_with_role(server_admin: bool) -> (Self, serde_json::Value) {
        Self::start_with_options(server_admin, false)
    }
    /// `smb311` raises the fixture ceiling to SMB 3.1.1 so the negotiate
    /// contexts, pre-authorization transcript and CMAC signing are exercised.
    pub fn start_with_options(server_admin: bool, smb311: bool) -> (Self, serde_json::Value) {
        let mut child = None;
        let path = if let Ok(path) = std::env::var("CUMO_SMB_FIXTURE_CONFIG") {
            path
        } else {
            let mut command = crate::test_peer::command("smb");
            command.arg("--serve");
            if smb311 {
                command.arg("--smb311");
            }
            if server_admin {
                command.arg("--server-admin");
            }
            let process = command
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("private Samba prerequisites");
            child = Some(process);
            let mut path = String::new();
            BufReader::new(child.as_mut().unwrap().stdout.take().unwrap())
                .read_line(&mut path)
                .unwrap();
            if path.trim().is_empty() {
                let guard = Self(child);
                drop(guard);
                panic!("private Samba did not become ready");
            }
            path.trim().to_owned()
        };
        let guard = Self(child);
        let config = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        (guard, config)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let Some(child) = self.0.as_mut() else {
            return;
        };
        drop(child.stdin.take());
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until {
            if child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        unsafe {
            kill(-(child.id() as i32), 15);
        }
        let until = Instant::now() + Duration::from_secs(1);
        while Instant::now() < until {
            if child.try_wait().ok().flatten().is_some() {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        unsafe {
            kill(-(child.id() as i32), 9);
        }
        let _ = child.wait();
    }
}
