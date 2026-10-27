// SPDX-License-Identifier: AGPL-3.0-only
//! Independent Samba interoperability; never fabricate an SMB response fixture.
use super::*;
use std::{
    os::unix::process::{CommandExt, ExitStatusExt},
    process::{Child, Command, Stdio},
    time::Instant,
};
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn getppid() -> i32;
}
struct Directory(std::path::PathBuf);
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let group = -(self.0.id() as i32);
        // The Command-owned process group contains the private Samba parent
        // and its connection workers, including workers left after a panic.
        unsafe {
            kill(group, 15);
        }
        let until = Instant::now() + Duration::from_secs(2);
        while Instant::now() < until && self.0.try_wait().ok().flatten().is_none() {
            std::thread::sleep(Duration::from_millis(10));
        }
        unsafe {
            kill(group, 9);
        }
        let _ = self.0.wait();
    }
}
fn logs(directory: &Directory) -> String {
    ["server.log", "stdout.log", "stderr.log"]
        .into_iter()
        .map(|name| std::fs::read_to_string(directory.0.join(name)).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}
fn wait_ready(running: &mut Running, ports: &[u16], directory: &Directory) {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = running.0.try_wait().unwrap() {
            panic!("private Samba exited {status}: {}", logs(directory));
        }
        let sockets = std::fs::read_dir(format!("/proc/{}/fd", running.0.id()))
            .unwrap()
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read_link(entry.path()).ok())
            .filter_map(|path| {
                path.to_str()?
                    .strip_prefix("socket:[")?
                    .strip_suffix(']')
                    .map(str::to_owned)
            })
            .collect::<std::collections::HashSet<_>>();
        let tcp = std::fs::read_to_string("/proc/net/tcp").unwrap();
        if ports.iter().all(|port| {
            let selected = format!("0100007F:{port:04X}");
            tcp.lines().any(|line| {
                let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
                fields.get(1) == Some(&selected.as_str())
                    && fields.get(3) == Some(&"0A")
                    && fields.get(9).is_some_and(|inode| sockets.contains(*inode))
            })
        }) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "private Samba readiness expired: {}",
            logs(directory)
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}
#[test]
#[ignore = "requires Linux procfs, local Samba with tcp:/nbt: transports, NT1 and loopback sockets"]
fn real_private_samba_validates_smb_matrix_and_legacy_os_over_direct_and_netbios_transports() {
    let directory = Directory(std::env::temp_dir().join(
        format!("cumo-smb-matrix-{}-{}",std::process::id(),
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()),
    ));
    std::fs::create_dir(&directory.0).unwrap();
    for name in ["rpc", "usershares"] {
        std::fs::create_dir(directory.0.join(name)).unwrap();
    }
    // Keep both ephemeral reservations open until spawning. Readiness then
    // requires our child to own both listeners, never another concurrent test.
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let nbt = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let tcp_address = tcp.local_addr().unwrap();
    let nbt_address = nbt.local_addr().unwrap();
    let root = directory.0.display();
    let config = format!(
        "[global]\nserver role = standalone server\nsecurity = user\nworkgroup = CUMOLAB\nnetbios name = CUMOTEST\ninterfaces = 127.0.0.1\nbind interfaces only = yes\nserver smb transports = tcp:{}, nbt:{}\ndisable netbios = no\nserver min protocol = NT1\nserver max protocol = SMB3_11\nserver signing = mandatory\nmap to guest = Never\nload printers = no\nprinting = bsd\nprintcap name = /dev/null\nprivate dir = {root}\nstate directory = {root}\nlock directory = {root}\ncache directory = {root}\npid directory = {root}\nncalrpc dir = {root}/rpc\nusershare path = {root}/usershares\nlog file = {root}/server.log\nlog level = 3\nmax log size = 64\n",
        tcp_address.port(),
        nbt_address.port()
    );
    let config_path = directory.0.join("smb.conf");
    std::fs::write(&config_path, config).unwrap();
    let binary = if std::path::Path::new("/usr/sbin/smbd").is_file() {
        "/usr/sbin/smbd"
    } else {
        "smbd"
    };
    let parent = std::process::id() as i32;
    let mut command = Command::new(binary);
    // Interactive smbd exits after one connection. Foreground mode serves all
    // singleton offers, and no-process-group preserves our isolated group.
    command
        .args(["--foreground", "--no-process-group", "--configfile"])
        .arg(&config_path)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::from(
            std::fs::File::create(directory.0.join("stdout.log")).unwrap(),
        ))
        .stderr(Stdio::from(
            std::fs::File::create(directory.0.join("stderr.log")).unwrap(),
        ));
    unsafe {
        command.pre_exec(move || {
            if prctl(1, 15usize, 0usize, 0usize, 0usize) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if getppid() != parent {
                return Err(std::io::Error::other(
                    "SMB matrix fixture parent exited before signal setup",
                ));
            }
            Ok(())
        });
    }
    drop(tcp);
    drop(nbt);
    let mut running = Running(
        command
            .spawn()
            .expect("private smbd must be installed for this explicitly selected test"),
    );
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", running.0.id())).unwrap();
    let group = stat
        .rsplit_once(") ")
        .unwrap()
        .1
        .split_ascii_whitespace()
        .nth(2)
        .unwrap()
        .parse::<u32>()
        .unwrap();
    assert_eq!(
        group,
        running.0.id(),
        "Samba fixture must own its process group"
    );
    wait_ready(
        &mut running,
        &[tcp_address.port(), nbt_address.port()],
        &directory,
    );
    for (address, netbios) in [(tcp_address, false), (nbt_address, true)] {
        let endpoint = Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        };
        let rows =
            complete_transport_profile(endpoint, netbios, Duration::from_secs(5), &mut || true);
        let diagnostics = format!(
            "transport netbios={netbios}; {}; {}",
            serde_json::to_string(&rows).unwrap(),
            logs(&directory)
        );
        let row = |id: &str| rows.iter().find(|row| row.id == id).unwrap();
        assert!(crate::protocol_checks::validate(&rows), "{diagnostics}");
        assert_eq!(
            row("native-smb2-capabilities").status,
            "observed",
            "{diagnostics}"
        );
        for dialect in ["SMB 2.0.2", "SMB 2.1"] {
            assert!(
                row("native-smb2-capabilities")
                    .details
                    .contains_key(dialect),
                "{diagnostics}"
            );
        }
        let outcomes = &row("native-smb2-capabilities").details[if netbios {
            "Transport assessment"
        } else {
            "Dialect assessment"
        }];
        for dialect in ["SMB 3.0", "SMB 3.0.2", "SMB 3.1.1"] {
            // A real server may explicitly reject a singleton dialect or its
            // encryption offer. Parser errors/timeouts cannot satisfy this test.
            assert!(
                row("native-smb2-capabilities")
                    .details
                    .contains_key(dialect)
                    || outcomes.iter().any(|outcome| outcome
                        .starts_with(&format!("{dialect}: explicit negotiation status 0x"))),
                "{diagnostics}"
            );
        }
        assert_eq!(
            row("native-smb1-protocol-matrix").status,
            "observed",
            "{diagnostics}"
        );
        assert!(
            row("native-smb1-protocol-matrix").details["NT LM 0.12"][0]
                .starts_with("Negotiated alone"),
            "{diagnostics}"
        );
        // Modern Samba can reject obsolete pre-NT1 dialects; do not turn that
        // refusal into false positive support claims for CORE/LANMAN.
        assert_eq!(
            row("native-smb1-os-info").status,
            "observed",
            "{diagnostics}"
        );
        assert!(
            !row("native-smb1-os-info").details["Native OS advertisement"][0].is_empty(),
            "{diagnostics}"
        );
        assert!(
            row("native-smb1-os-info").details["Native LAN Manager advertisement"][0]
                .contains("Samba"),
            "{diagnostics}"
        );
        assert_eq!(
            row("native-smb-ntlm-info").status,
            "observed",
            "{diagnostics}"
        );
        assert!(
            row("native-smb-ntlm-info")
                .details
                .values()
                .flatten()
                .any(|name| name == "CUMOTEST"),
            "{diagnostics}"
        );
        if netbios {
            assert_eq!(
                row("native-smb1-negotiate").status,
                "observed",
                "{diagnostics}"
            );
        }
    }
    // Explicitly stop and reap the owned server before checking its logs.
    unsafe {
        kill(-(running.0.id() as i32), 15);
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        if let Some(status) = running.0.try_wait().unwrap() {
            assert!(
                status.success() || status.signal() == Some(15),
                "unexpected private Samba exit {status}: {}",
                logs(&directory)
            );
            break;
        }
        assert!(
            Instant::now() < deadline,
            "private Samba did not exit after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let server_logs = logs(&directory);
    let upper = server_logs.to_ascii_uppercase();
    assert!(
        !upper.contains("PANIC") && !upper.contains("INTERNAL ERROR"),
        "private Samba failure: {server_logs}"
    );
}
