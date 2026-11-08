// SPDX-License-Identifier: AGPL-3.0-only
//! Own complete stage process groups, including grandchildren after leader exit.
use std::{
    io,
    process::{Child, Command, ExitStatus},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
pub static INTERRUPTED: AtomicBool = AtomicBool::new(false);
#[cfg(unix)]
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn signal(number: i32, handler: usize) -> usize;
}
extern "C" fn interrupted(_: i32) {
    INTERRUPTED.store(true, Ordering::SeqCst);
}
pub fn signals() {
    #[cfg(unix)]
    unsafe {
        signal(2, interrupted as *const () as usize);
        signal(15, interrupted as *const () as usize);
        signal(1, interrupted as *const () as usize);
    }
}
pub struct OwnedChild {
    child: Child,
    group: i32,
    finished: bool,
}
impl OwnedChild {
    pub fn spawn(command: &mut Command) -> io::Result<Self> {
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let child = command.spawn()?;
        let group = child.id() as i32;
        Ok(Self {
            child,
            group,
            finished: false,
        })
    }
    pub fn child(&mut self) -> &mut Child {
        &mut self.child
    }
    fn send(&mut self, number: i32) {
        #[cfg(unix)]
        unsafe {
            kill(-self.group, number);
        }
        #[cfg(not(unix))]
        let _ = self.child.kill();
    }
    pub fn stop(&mut self) {
        if self.finished {
            return;
        }
        self.send(15);
        let end = Instant::now() + Duration::from_secs(2);
        while Instant::now() < end {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                _ => std::thread::sleep(Duration::from_millis(20)),
            }
        } // Always kill the group, even if the leader has exited.
        self.send(9);
        let _ = self.child.wait();
        self.finished = true;
    }
    pub fn wait(&mut self, timeout: Duration) -> io::Result<ExitStatus> {
        let deadline = Instant::now() + timeout;
        loop {
            if INTERRUPTED.load(Ordering::SeqCst) {
                self.stop();
                return Err(io::Error::new(
                    io::ErrorKind::Interrupted,
                    "Stage interrupted",
                ));
            }
            if let Some(status) = self.child.try_wait()? {
                self.send(9);
                self.finished = true;
                return Ok(status);
            }
            if Instant::now() >= deadline {
                self.stop();
                return Err(io::Error::new(io::ErrorKind::TimedOut, "Stage timed out"));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        self.stop();
    }
}
/// Exercise the actual validation CLI's SIGTERM handling with an inert Cargo double.
pub fn contract() -> Result<(), String> {
    use std::{fs, os::unix::fs::PermissionsExt, process::Stdio};
    let directory = crate::util::Temporary::new("cumo-runner-contract")?;
    let pidfile = directory.0.join("stage.pid");
    let cargo = directory.0.join("cargo");
    fs::write(
        &cargo,
        "#!/bin/sh\nprintf '%s' \"$$\" > \"$CUMO_STAGE_PIDFILE\"\nexec sleep 60\n",
    )
    .map_err(|e| e.to_string())?;
    fs::set_permissions(&cargo, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())?;
    let mut command = Command::new(std::env::current_exe().map_err(|e| e.to_string())?);
    command
        .args(["validate-native", "--no-release", "--logs"])
        .arg(directory.0.join("logs"))
        .env("CUMO_STAGE_PIDFILE", &pidfile)
        .env(
            "PATH",
            format!(
                "{}:{}",
                directory.0.display(),
                std::env::var("PATH").unwrap_or_default()
            ),
        )
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut runner = OwnedChild::spawn(&mut command).map_err(|e| e.to_string())?;
    let end = Instant::now() + Duration::from_secs(5);
    let pid = loop {
        if let Ok(value) = fs::read_to_string(&pidfile)
            && let Ok(pid) = value.trim().parse::<i32>()
        {
            break pid;
        }
        if Instant::now() >= end {
            return Err("Fixture validation stage did not start".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    unsafe {
        kill(runner.child().id() as i32, 15);
    }
    let status = runner
        .wait(Duration::from_secs(5))
        .map_err(|e| e.to_string())?;
    if status.code() != Some(130) {
        return Err(format!(
            "Validation CLI interruption returned {status}, expected 130"
        ));
    }
    let state = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    if !state.is_empty()
        && state
            .split(") ")
            .nth(1)
            .and_then(|v| v.split_whitespace().next())
            != Some("Z")
    {
        unsafe {
            kill(pid, 9);
        }
        return Err("Owned validation stage survived SIGTERM".into());
    }
    println!("Passed validation CLI SIGTERM ownership and exit-code contract");
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[test]
    fn status_and_output_are_preserved() {
        let path = std::env::temp_dir().join(format!("cumo-stage-{}.log", std::process::id()));
        let file = fs::File::create(&path).unwrap();
        let mut command = Command::new("sh");
        command
            .args(["-c", "printf fixture-output; exit 7"])
            .stdout(file);
        let mut child = OwnedChild::spawn(&mut command).unwrap();
        assert_eq!(child.wait(Duration::from_secs(3)).unwrap().code(), Some(7));
        assert_eq!(fs::read_to_string(&path).unwrap(), "fixture-output");
        fs::remove_file(path).unwrap();
    }
    #[test]
    fn timeout_kills_term_ignoring_descendant() {
        let path = std::env::temp_dir().join(format!("cumo-descendant-{}", std::process::id()));
        let mut command = Command::new("sh");
        command
            .args([
                "-c",
                "sh -c 'trap \"\" TERM; while :; do sleep 1; done' & echo $! > \"$1\"; wait",
                "cumo-fixture",
            ])
            .arg(&path);
        let mut child = OwnedChild::spawn(&mut command).unwrap();
        let error = child.wait(Duration::from_millis(300)).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        let pid = fs::read_to_string(&path)
            .unwrap()
            .trim()
            .parse::<i32>()
            .unwrap();
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            let status = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
            if status.is_empty()
                || status
                    .split(") ")
                    .nth(1)
                    .and_then(|v| v.split_whitespace().next())
                    == Some("Z")
            {
                break;
            }
            assert!(Instant::now() < end, "descendant survived: {status}");
            std::thread::sleep(Duration::from_millis(10));
        }
        fs::remove_file(path).unwrap();
    }
}
