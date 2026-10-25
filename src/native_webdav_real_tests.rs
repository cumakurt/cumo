// SPDX-License-Identifier: AGPL-3.0-only
//! Isolated non-root Apache DAV fixture; never modifies system server configuration.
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
        let group = -(self.0.id() as i32);
        unsafe {
            kill(group, 15);
        }
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until && self.0.try_wait().ok().flatten().is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
        // Workers can outlive the leader briefly; terminate only this fixture's isolated group.
        unsafe {
            kill(group, 9);
        }
        let _ = self.0.wait();
    }
}
#[test]
#[ignore = "requires non-root Linux procfs, local Apache with DAV modules and loopback sockets"]
fn real_apache_dav_lists_only_selected_metadata_without_get_or_mutation() {
    assert_ne!(
        unsafe { getuid() },
        0,
        "this local Apache fixture requires a non-root test runner"
    );
    let binary = "/usr/sbin/apache2";
    assert!(
        std::path::Path::new(binary).is_file(),
        "local Apache binary unavailable"
    );
    for module in [
        "mod_mpm_event.so",
        "mod_authz_core.so",
        "mod_dav.so",
        "mod_dav_fs.so",
    ] {
        assert!(
            std::path::Path::new("/usr/lib/apache2/modules")
                .join(module)
                .is_file(),
            "local Apache module unavailable: {module}"
        );
    }
    let directory = Directory(std::env::temp_dir().join(crate::operations::id("cumo-dav-fixture")));
    fs::create_dir(&directory.0).unwrap();
    for child in ["run", "locks", "www", "www/repo", "www/repo/public-dir"] {
        fs::create_dir(directory.0.join(child)).unwrap();
    }
    fs::write(
        directory.0.join("www/repo/public.txt"),
        b"PRIVATE fixture file contents must not be requested",
    )
    .unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let root = directory.0.display();
    let config = format!(
        "ServerRoot \"{root}\"\nDefaultRuntimeDir \"{root}/run\"\nPidFile \"{root}/httpd.pid\"\nErrorLog \"{root}/error.log\"\nLogLevel warn\nListen 127.0.0.1:{}\nServerName 127.0.0.1\nLoadModule mpm_event_module /usr/lib/apache2/modules/mod_mpm_event.so\nLoadModule authz_core_module /usr/lib/apache2/modules/mod_authz_core.so\nLoadModule dav_module /usr/lib/apache2/modules/mod_dav.so\nLoadModule dav_fs_module /usr/lib/apache2/modules/mod_dav_fs.so\nServerLimit 1\nStartServers 1\nThreadLimit 16\nThreadsPerChild 4\nMinSpareThreads 1\nMaxSpareThreads 4\nMaxRequestWorkers 4\nMaxConnectionsPerChild 64\nTimeout 2\nKeepAlive Off\nDavLockDB \"{root}/locks/DavLock\"\nDocumentRoot \"{root}/www\"\nCustomLog \"{root}/access.log\" \"%m %U\"\n<Directory \"{root}/www\">\nRequire all granted\nAllowOverride None\nOptions None\nDAV On\n</Directory>\n",
        address.port()
    );
    let path = directory.0.join("httpd.conf");
    fs::write(&path, config).unwrap();
    let parent = std::process::id() as i32;
    let mut command = Command::new(binary);
    command
        .args(["-f"])
        .arg(&path)
        .args(["-DFOREGROUND"])
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            fs::File::create(directory.0.join("stdout.log")).unwrap(),
        ))
        .stderr(Stdio::from(
            fs::File::create(directory.0.join("stderr.log")).unwrap(),
        ));
    unsafe {
        command.pre_exec(move || {
            if prctl(1, 15usize, 0usize, 0usize, 0usize) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if getppid() != parent {
                return Err(std::io::Error::other(
                    "DAV fixture parent exited before signal setup",
                ));
            }
            Ok(())
        });
    }
    let mut running = Running(command.spawn().unwrap());
    let pid = running.0.id();
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    assert_eq!(
        stat.rsplit_once(") ")
            .unwrap()
            .1
            .split_ascii_whitespace()
            .nth(2)
            .unwrap()
            .parse::<u32>()
            .unwrap(),
        pid
    );
    let until = Instant::now() + Duration::from_secs(5);
    let selected = format!("0100007F:{:04X}", address.port());
    loop {
        assert!(
            running.0.try_wait().unwrap().is_none(),
            "Apache fixture exited: {}; {}",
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
            "Apache fixture did not become ready"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let rows = crate::native_http::run(
        address,
        &format!("http://127.0.0.1:{}/repo/", address.port()),
        "http",
        "",
        Duration::from_secs(1),
        false,
        || true,
    );
    let result = rows
        .iter()
        .find(|row| row.id == "native-http-webdav-info")
        .unwrap();
    assert_eq!(
        result.status,
        "observed",
        "{}; server {}",
        serde_json::to_string(result).unwrap(),
        fs::read_to_string(directory.0.join("error.log")).unwrap_or_default()
    );
    assert_eq!(result.details["Selected-scope advertised URI count"], ["3"]);
    assert!(
        result.details["Selected resource and immediate-child advertisements"]
            .iter()
            .any(|line| line.starts_with("/repo/public.txt: Non-collection"))
    );
    assert!(
        result.details["Selected resource and immediate-child advertisements"]
            .iter()
            .any(|line| line.starts_with("/repo/public-dir/: Collection"))
    );
    assert!(crate::protocol_checks::validate(&rows));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    drop(running);
    let requests = fs::read_to_string(directory.0.join("access.log")).unwrap();
    assert_eq!(
        requests.lines().collect::<Vec<_>>(),
        ["HEAD /repo/", "OPTIONS /repo/", "PROPFIND /repo/"]
    );
    assert_eq!(
        fs::read(directory.0.join("www/repo/public.txt")).unwrap(),
        b"PRIVATE fixture file contents must not be requested"
    );
}
