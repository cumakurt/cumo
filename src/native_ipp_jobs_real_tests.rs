// SPDX-License-Identifier: AGPL-3.0-only
//! Non-root local scheduler fixture; the system print service is never reconfigured.
use std::{
    fs,
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    time::{Duration, Instant},
};
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn getppid() -> i32;
    fn getuid() -> u32;
}
struct Directory(std::path::PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Running(std::process::Child);
impl Drop for Running {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            unsafe {
                kill(self.0.id() as i32, 15);
            }
            let until = Instant::now() + Duration::from_secs(2);
            while Instant::now() < until && self.0.try_wait().ok().flatten().is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}
fn identity(flag: &str) -> String {
    let output = Command::new("id").arg(flag).output().unwrap();
    assert!(output.status.success());
    let value = String::from_utf8(output.stdout).unwrap().trim().to_owned();
    assert!(
        !value.is_empty()
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
    );
    value
}
#[test]
#[ignore = "requires non-root Linux procfs, local cupsd and loopback sockets"]
fn real_cups_scheduler_returns_job_state_metadata_without_print_or_document_operations() {
    assert_ne!(
        unsafe { getuid() },
        0,
        "isolated scheduler fixture requires a non-root runner"
    );
    assert!(std::path::Path::new("/usr/sbin/cupsd").is_file());
    let directory =
        Directory(std::env::temp_dir().join(crate::operations::id("cumo-ipp-jobs-fixture")));
    fs::create_dir(&directory.0).unwrap();
    for name in ["etc", "state", "cache", "spool", "tmp", "ssl"] {
        fs::create_dir(directory.0.join(name)).unwrap();
    }
    let root = directory.0.display();
    let user = identity("-un");
    let group = identity("-gn");
    let files = directory.0.join("files.conf");
    fs::write(&files, format!("User {user}\nGroup {group}\nSystemGroup {group}\nServerRoot {root}/etc\nStateDir {root}/state\nCacheDir {root}/cache\nRequestRoot {root}/spool\nTempDir {root}/tmp\nDataDir /usr/share/cups\nServerBin /usr/lib/cups\nAccessLog {root}/access.log\nErrorLog {root}/error.log\nPageLog {root}/page.log\nFileDevice No\nCreateSelfSignedCerts No\n")).unwrap();
    // This stopped, non-accepting raw queue has no jobs, PPD, supplied document or runnable backend.
    fs::write(directory.0.join("etc/printers.conf"), "<Printer CumoMetadataFixture>\nInfo Metadata fixture\nDeviceURI file:/dev/null\nState Stopped\nStateMessage Metadata-only test fixture\nAccepting No\nShared No\nJobSheets none none\n</Printer>\n").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let config = directory.0.join("cupsd.conf");
    fs::write(&config, format!("LogLevel warn\nAccessLogLevel all\nListen 127.0.0.1:{}\nBrowsing Off\nWebInterface No\nDefaultEncryption Never\n<Location />\nOrder allow,deny\nAllow localhost\n</Location>\n<Policy default>\nJobPrivateAccess @OWNER @SYSTEM\nJobPrivateValues default\nSubscriptionPrivateAccess @OWNER @SYSTEM\nSubscriptionPrivateValues default\n<Limit All>\nOrder allow,deny\nAllow localhost\n</Limit>\n</Policy>\n", address.port())).unwrap();
    let parent = std::process::id() as i32;
    let mut command = Command::new("/usr/sbin/cupsd");
    command
        .arg("-f")
        .arg("-s")
        .arg(&files)
        .arg("-c")
        .arg(&config)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            fs::File::create(directory.0.join("stderr.log")).unwrap(),
        ));
    // The child inherits the runner's owned process group. Parent death also terminates this
    // scheduler if the individual test executable is killed without running destructors.
    unsafe {
        command.pre_exec(move || {
            if prctl(1, 15usize, 0usize, 0usize, 0usize) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if getppid() != parent {
                return Err(std::io::Error::other(
                    "Scheduler fixture parent exited before signal setup",
                ));
            }
            Ok(())
        });
    }
    let mut running = Running(command.spawn().unwrap());
    let pid = running.0.id();
    let until = Instant::now() + Duration::from_secs(5);
    let selected = format!("0100007F:{:04X}", address.port());
    loop {
        assert!(
            running.0.try_wait().unwrap().is_none(),
            "isolated scheduler exited: {}; {}",
            fs::read_to_string(directory.0.join("error.log")).unwrap_or_default(),
            fs::read_to_string(directory.0.join("stderr.log")).unwrap_or_default()
        );
        let sockets = fs::read_dir(format!("/proc/{pid}/fd"))
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| fs::read_link(entry.path()).ok())
            .filter_map(|path| {
                path.to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')
                    .map(str::to_owned)
            })
            .collect::<std::collections::HashSet<_>>();
        let ready = fs::read_to_string("/proc/net/tcp")
            .unwrap()
            .lines()
            .any(|line| {
                let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
                fields.get(1) == Some(&selected.as_str())
                    && fields.get(3) == Some(&"0A")
                    && fields.get(9).is_some_and(|inode| sockets.contains(*inode))
            });
        if ready {
            break;
        }
        assert!(
            Instant::now() < until,
            "scheduler fixture readiness expired"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let rows = crate::native_http::run(
        address,
        &format!("http://127.0.0.1:{}/", address.port()),
        "http",
        "",
        Duration::from_secs(1),
        true,
        || true,
    );
    let printers = rows
        .iter()
        .find(|row| row.id == "native-cups-info")
        .unwrap();
    assert_eq!(
        printers.status,
        "observed",
        "{}; {}; access {}",
        serde_json::to_string(&rows).unwrap(),
        fs::read_to_string(directory.0.join("error.log")).unwrap_or_default(),
        fs::read_to_string(directory.0.join("access.log")).unwrap_or_default()
    );
    let jobs = rows
        .iter()
        .find(|row| row.id == "native-cups-job-states")
        .unwrap();
    assert_eq!(
        jobs.status,
        "observed",
        "{}",
        serde_json::to_string(jobs).unwrap()
    );
    assert_eq!(jobs.details["Validated job-state group count"], ["0"]);
    assert!(crate::protocol_checks::validate(&rows));
    drop(running);
    let requests = fs::read_to_string(directory.0.join("access.log")).unwrap();
    assert_eq!(requests.lines().count(), 4, "{requests}");
    assert_eq!(
        requests
            .lines()
            .filter(|line| line.contains("\"POST /"))
            .count(),
        2,
        "{requests}"
    );
    assert!(requests.contains("CUPS-Get-Printers"), "{requests}");
    assert!(requests.contains("Get-Jobs"), "{requests}");
    for operation in [
        "Print-Job",
        "Create-Job",
        "Send-Document",
        "Get-Document",
        "Cancel-Job",
        "Hold-Job",
        "Release-Job",
    ] {
        assert!(!requests.contains(operation), "{requests}");
    }
    assert!(
        fs::read_dir(directory.0.join("spool"))
            .unwrap()
            .all(|entry| !entry.unwrap().file_type().unwrap().is_file())
    );
}
