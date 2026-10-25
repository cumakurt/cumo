// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_der::tlv;
use std::io::Read;
const NTLM: &[u8] = crate::native_spnego::NTLM_OID;
fn advertisement(ntlm: bool) -> Vec<u8> {
    let mechanism = if ntlm {
        NTLM
    } else {
        &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 1, 2, 2]
    };
    let mut fields = tlv(0xa0, &tlv(0x30, &tlv(6, mechanism)));
    fields.extend(tlv(
        0xa3,
        &tlv(0x30, &tlv(0xa0, &tlv(0x1b, b"PRIVATE hint NTLMSSP"))),
    ));
    let mut body = tlv(6, &[0x2b, 6, 1, 5, 5, 2]);
    body.extend(tlv(0xa0, &tlv(0x30, &fields)));
    tlv(0x60, &body)
}
fn negotiated(dialect: u16, advertise: bool) -> Vec<u8> {
    let blob = advertisement(advertise);
    let mut packet = vec![0; 128];
    packet[..4].copy_from_slice(b"\xfeSMB");
    packet[4..6].copy_from_slice(&64u16.to_le_bytes());
    packet[16] = 1;
    packet[64..66].copy_from_slice(&65u16.to_le_bytes());
    packet[66] = 3;
    packet[68..70].copy_from_slice(&dialect.to_le_bytes());
    for at in [92, 96, 100] {
        packet[at..at + 4].copy_from_slice(&65536u32.to_le_bytes());
    }
    packet[120..122].copy_from_slice(&128u16.to_le_bytes());
    packet[122..124].copy_from_slice(&(blob.len() as u16).to_le_bytes());
    packet.extend(blob);
    if dialect == 0x0311 {
        let offset = (packet.len() + 7) & !7;
        packet[70..72].copy_from_slice(&2u16.to_le_bytes());
        packet[124..128].copy_from_slice(&(offset as u32).to_le_bytes());
        packet.resize(offset, 0);
        packet.extend([
            1, 0, 6, 0, 0, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 1, 0, 2, 0,
        ]);
    }
    packet
}
fn challenge() -> Vec<u8> {
    let mut fields = tlv(0xa0, &[0x0a, 1, 1]);
    fields.extend(tlv(0xa1, &tlv(6, NTLM)));
    fields.extend(tlv(0xa2, &tlv(4, &crate::native_ntlm::fixture())));
    let token = tlv(0xa1, &tlv(0x30, &fields));
    let mut packet = vec![0; 72];
    packet[..4].copy_from_slice(b"\xfeSMB");
    packet[4..6].copy_from_slice(&64u16.to_le_bytes());
    packet[8..12].copy_from_slice(&0xc0000016u32.to_le_bytes());
    packet[12..14].copy_from_slice(&1u16.to_le_bytes());
    packet[16] = 1;
    packet[24] = 1;
    packet[40..48].copy_from_slice(&0x1122334455667788u64.to_le_bytes());
    packet[64..66].copy_from_slice(&9u16.to_le_bytes());
    packet[68..70].copy_from_slice(&72u16.to_le_bytes());
    packet[70..72].copy_from_slice(&(token.len() as u16).to_le_bytes());
    packet.extend(token);
    packet
}
fn read_frame(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut length = [0; 4];
    stream.read_exact(&mut length).unwrap();
    let length = u32::from_be_bytes(length) as usize;
    assert!(length <= 16384);
    let mut body = vec![0; length];
    stream.read_exact(&mut body).unwrap();
    body
}
#[test]
fn negotiated_socket_yields_one_correlated_type2_across_the_matrix_without_type3_or_share_access() {
    for mode in 0..5 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for (index, dialect) in [0x0202u16, 0x0210, 0x0300, 0x0302, 0x0311]
                .into_iter()
                .enumerate()
            {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let negotiate = read_frame(&mut socket);
                assert_eq!(word(&negotiate, 12).unwrap(), 0);
                crate::native_transport_fixture::frame(
                    &mut socket,
                    &negotiated(dialect, mode != 2),
                );
                if index == 0 && mode != 2 {
                    let setup = read_frame(&mut socket);
                    assert_eq!(word(&setup, 12).unwrap(), 1);
                    assert_eq!(qword(&setup, 24).unwrap(), 1);
                    assert_eq!(qword(&setup, 40).unwrap(), 0);
                    assert_eq!(word(&setup, 64).unwrap(), 25);
                    assert_eq!(setup[66], 0);
                    assert_eq!(&setup[68..76], &[0; 8]);
                    assert_eq!(&setup[80..88], &[0; 8]);
                    assert_eq!(word(&setup, 76).unwrap(), 88);
                    assert!(crate::native_spnego::advertises_ntlm(&setup[88..]).unwrap());
                    let at = setup.windows(8).position(|w| w == b"NTLMSSP\0").unwrap();
                    let token = &setup[at..];
                    assert_eq!(token.len(), 40);
                    assert_eq!(dword(token, 8).unwrap(), 1);
                    assert_eq!(&token[16..20], &[0; 4]);
                    assert_eq!(&token[24..28], &[0; 4]);
                    let mut response = challenge();
                    match mode {
                        1 => response[24] = 2,
                        3 => {
                            response.truncate(72);
                            response[8..12].copy_from_slice(&0xc000006du32.to_le_bytes());
                            response[40..48].fill(0);
                            response[68..72].fill(0);
                        }
                        4 => {
                            response.truncate(72);
                            response[8..12].fill(0);
                            response[68..72].fill(0);
                        }
                        _ => {}
                    }
                    crate::native_transport_fixture::frame(&mut socket, &response);
                }
                crate::native_transport_fixture::finish(socket);
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_inventory::run(
            crate::native_wire::Endpoint {
                address,
                host: "selected.invalid",
                interface: "",
                tls: false,
            },
            "SMB",
            std::time::Duration::from_secs(1),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows.len(), 4);
        assert!(rows[..2].iter().all(|row| row.status == "observed"));
        let row = &rows[3];
        assert_eq!(row.id, "native-smb-ntlm-info");
        assert_eq!(
            row.status,
            if mode == 0 {
                "observed"
            } else {
                "not_assessed"
            }
        );
        assert!(crate::protocol_checks::validate(&rows));
        let text = serde_json::to_string(&rows).unwrap();
        assert!(!text.contains("PRIVATE"));
        assert!(!text.contains("SECRET12"));
        if mode == 0 {
            assert!(row.details.contains_key("DNS domain name"));
        }
        if mode == 3 {
            assert!(row.details["Session-setup status"][0].starts_with("0xc000006d"));
        }
    }
}
#[test]
fn complete_setup_der_and_ntlm_framing_are_required_before_names_become_observations() {
    let packet = challenge();
    assert!(matches!(parse(&packet), Ok(Reply::Challenge(_))));
    for end in 0..packet.len() {
        assert!(parse(&packet[..end]).is_err());
    }
    for (at, value) in [
        (0, 0),
        (4, 0),
        (12, 0),
        (16, 3),
        (20, 1),
        (24, 0),
        (36, 1),
        (40, 0),
        (48, 1),
        (64, 0),
        (66, 1),
        (68, 73),
        (70, 0),
    ] {
        let mut bad = packet.clone();
        if at == 40 {
            bad[40..48].fill(0);
        } else {
            bad[at] = value;
        }
        assert!(parse(&bad).is_err(), "field {at}");
    }
    let mut bad = packet.clone();
    bad.push(0);
    assert!(parse(&bad).is_err());
    let mut raw = packet[..72].to_vec();
    let token = crate::native_ntlm::fixture();
    raw[70..72].copy_from_slice(&(token.len() as u16).to_le_bytes());
    raw.extend(token);
    assert!(parse(&raw).is_err());
    assert!(crate::native_spnego::advertises_ntlm(&advertisement(true)).unwrap());
    assert!(!crate::native_spnego::advertises_ntlm(&advertisement(false)).unwrap());
    for end in 0..advertisement(true).len() {
        assert!(crate::native_spnego::advertises_ntlm(&advertisement(true)[..end]).is_err());
    }
    let mut fields = tlv(0xa0, &tlv(0x30, &[tlv(6, NTLM), tlv(6, NTLM)].concat()));
    let mut outer = tlv(6, &[0x2b, 6, 1, 5, 5, 2]);
    outer.extend(tlv(0xa0, &tlv(0x30, &fields)));
    assert!(crate::native_spnego::advertises_ntlm(&tlv(0x60, &outer)).is_err());
    fields.extend(tlv(0xa0, &tlv(0x30, &tlv(6, NTLM))));
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Linux procfs, local smbd and loopback sockets"]
fn real_samba_yields_type2_names_on_the_negotiated_socket_without_credentials_or_tree_requests() {
    use std::{
        os::unix::process::{CommandExt, ExitStatusExt},
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
        fn prctl(option: i32, ...) -> i32;
        fn getppid() -> i32;
    }
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            if self.0.try_wait().ok().flatten().is_none() {
                let group = -(self.0.id() as i32);
                // This fixture owns the isolated child group; Samba must never signal the test runner.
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
    }
    let directory = Directory(std::env::temp_dir().join(format!(
            "cumo-smb-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        )));
    std::fs::create_dir(&directory.0).unwrap();
    std::fs::create_dir(directory.0.join("rpc")).unwrap();
    std::fs::create_dir(directory.0.join("usershares")).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let root = directory.0.display();
    let config = format!(
        "[global]\nserver role = standalone server\nsecurity = user\nworkgroup = CUMOLAB\nnetbios name = CUMOTEST\ninterfaces = 127.0.0.1\nbind interfaces only = yes\nsmb ports = {}\ndisable netbios = yes\nserver min protocol = SMB2_02\nserver max protocol = SMB2_10\nserver signing = mandatory\nmap to guest = Never\nload printers = no\nprinting = bsd\nprintcap name = /dev/null\nprivate dir = {root}\nstate directory = {root}\nlock directory = {root}\ncache directory = {root}\npid directory = {root}\nncalrpc dir = {root}/rpc\nusershare path = {root}/usershares\nlog file = {root}/server.log\nmax log size = 32\n",
        address.port()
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
    command
        .args(["--interactive", "--configfile"])
        .arg(&config_path)
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::from(
            std::fs::File::create(directory.0.join("stdout.log")).unwrap(),
        ))
        .stderr(Stdio::from(
            std::fs::File::create(directory.0.join("stderr.log")).unwrap(),
        ));
    // The runner can be interrupted without Rust destructors. The kernel then terminates Samba,
    // whose signal handler cleans its isolated group, avoiding an orphaned local fixture.
    unsafe {
        command.pre_exec(move || {
            if prctl(1, 15usize, 0usize, 0usize, 0usize) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if getppid() != parent {
                return Err(std::io::Error::other(
                    "SMB fixture parent exited before signal setup",
                ));
            }
            Ok(())
        });
    }
    let mut running = Running(command.spawn().unwrap());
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
        "SMB fixture must own a separate process group"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let selected = format!("0100007F:{:04X}", address.port());
    loop {
        if let Some(status) = running.0.try_wait().unwrap() {
            panic!(
                "local SMB fixture exited: {status}; {}",
                std::fs::read_to_string(directory.0.join("server.log")).unwrap_or_default()
            );
        }
        // A different concurrent fixture may briefly reuse the reserved port before Samba
        // binds it. Only our child owning that listening socket proves readiness.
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
        let ready = std::fs::read_to_string("/proc/net/tcp")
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
            Instant::now() < deadline,
            "local SMB fixture readiness expired"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut active = || true;
    let mut socket = crate::native_wire::Session::connect(
        crate::native_wire::Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        crate::native_wire::deadline(Duration::from_secs(1)),
        &mut active,
    )
    .unwrap_or_else(|error| {
        panic!(
            "local SMB connect {error:?}, status {:?}; server {}; stderr {}; stdout {}",
            running.0.try_wait().unwrap(),
            std::fs::read_to_string(directory.0.join("server.log")).unwrap_or_default(),
            std::fs::read_to_string(directory.0.join("stderr.log")).unwrap_or_default(),
            std::fs::read_to_string(directory.0.join("stdout.log")).unwrap_or_default()
        )
    });
    socket
        .send(&crate::native_smb::compatibility_request([0x5a; 16]))
        .unwrap();
    let length = socket.exact(4).unwrap();
    let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
    assert!(length <= 16384);
    let negotiation = socket.exact(length).unwrap();
    assert_eq!(dword(&negotiation, 8).unwrap(), 0);
    assert_eq!(word(&negotiation, 68).unwrap(), 0x0210);
    let offset = usize::from(word(&negotiation, 120).unwrap());
    let length = usize::from(word(&negotiation, 122).unwrap());
    assert!(crate::native_spnego::advertises_ntlm(&negotiation[offset..offset + length]).unwrap());
    let row = assess(&mut socket, 0x0210);
    drop(socket);
    assert_eq!(
        row.status,
        "observed",
        "{}",
        serde_json::to_string(&row).unwrap()
    );
    assert!(
        row.details
            .values()
            .flatten()
            .any(|value| value == "CUMOTEST")
    );
    // A standalone SAM advertises its server name as the NTLM target/domain; it is not an AD workgroup proof.
    assert_eq!(row.details["NetBIOS domain name"], ["CUMOTEST"]);
    assert!(crate::protocol_checks::validate(&[row]));
    let status = running.0.wait().unwrap();
    // Interactive Samba may terminate its isolated group with SIGTERM after the single connection closes.
    assert!(
        status.success() || status.signal() == Some(15),
        "unexpected Samba fixture exit: {status}"
    );
    let logs = ["server.log", "stderr.log", "stdout.log"]
        .into_iter()
        .map(|name| std::fs::read_to_string(directory.0.join(name)).unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n");
    let upper = logs.to_ascii_uppercase();
    assert!(
        !upper.contains("PANIC") && !upper.contains("INTERNAL ERROR"),
        "Samba fixture teardown failed: {logs}"
    );
}
