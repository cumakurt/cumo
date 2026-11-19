// SPDX-License-Identifier: AGPL-3.0-only
use super::*;

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn xwd() -> Vec<u8> {
    let mut fields = [0u32; 25];
    for (index, value) in [
        (0, 100),
        (1, 7),
        (2, 2),
        (3, 24),
        (4, WIDTH as u32),
        (5, HEIGHT as u32),
        (7, 0),
        (8, 32),
        (9, 0),
        (10, 32),
        (11, 32),
        (12, (WIDTH * 4) as u32),
        (13, 4),
        (14, 0xff0000),
        (15, 0xff00),
        (16, 0xff),
        (17, 8),
        (18, 256),
    ] {
        fields[index] = value;
    }
    let mut bytes: Vec<_> = fields.into_iter().flat_map(u32::to_be_bytes).collect();
    for y in 0..HEIGHT {
        for x in 0..WIDTH {
            bytes.extend([
                if y < HEIGHT / 2 { 0x56 } else { 0x11 },
                0x34,
                if x < WIDTH / 2 { 0x12 } else { 0xee },
                0,
            ]);
        }
    }
    bytes
}
#[test]
fn actual_surface_parser_preserves_pixels_and_rejects_blank_truncated_or_unbounded_xwd() {
    let bytes = xwd();
    let (width, height, rgb) = pixels(&bytes).unwrap();
    assert_eq!((width, height), (WIDTH, HEIGHT));
    assert_eq!(&rgb[..3], &[0x12, 0x34, 0x56]);
    let at = ((HEIGHT - 1) * WIDTH + WIDTH - 1) * 3;
    assert_eq!(&rgb[at..at + 3], &[0xee, 0x34, 0x11]);
    let mut blank = bytes.clone();
    blank[100..].fill(0);
    assert!(pixels(&blank).is_err());
    assert!(pixels(&bytes[..bytes.len() - 1]).is_err());
    assert!(pixels(&[]).is_err());
    let mut wrong = bytes.clone();
    wrong[4 * 4..5 * 4].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(pixels(&wrong).is_err());
    assert!(window(b" 0x1234 \"CUMO-remote-framebuffer\": () 1280x800+0+0 +0+0").is_some());
    assert!(window(b" 0x1234 \"Authentication required\": () 1280x800+0+0 +0+0").is_none());
}
#[test]
fn renderer_needs_received_bitmap_evidence_before_reading_a_real_content_surface() {
    let state=b"[DEBUG][com.freerdp.core.rdp] - CONNECTION_STATE_FINALIZATION --> CONNECTION_STATE_ACTIVE\n";
    let bitmap = b"[TRACE][com.freerdp.core.update] - BitmapUpdate: 12\n";
    assert!(!frame_evidence(state));
    assert!(frame_evidence(bitmap));
    let mut both = state.to_vec();
    both.extend(bitmap);
    assert!(frame_evidence(&both));
    let connection = String::from_utf8(both.clone())
        .unwrap()
        .replace("[com.freerdp.core.rdp]", "[com.freerdp.core.connection]");
    assert!(frame_evidence(connection.as_bytes()));
    assert!(frame_evidence(
        connection
            .replace("[com.freerdp.core.connection]", "[com.freerdp.core]")
            .as_bytes()
    ));
    assert!(!frame_evidence(
        b"[ERROR][other] - CONNECTION_STATE_ACTIVE BitmapUpdate: 12\n"
    ));
    assert!(executable(&["cumo-missing-rdp-test-helper-identifier"]).is_none());
}
#[test]
fn nla_required_custom_port_never_launches_a_renderer_or_sends_credentials() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = [0; 19];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(
            &request[..15],
            &[3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0]
        );
        assert_eq!(&request[15..], &1u32.to_le_bytes());
        let mut response = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 3, 0, 8, 0];
        response.extend(5u32.to_le_bytes());
        socket.write_all(&response).unwrap();
        assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let result = super::super::capture(
        endpoint(address),
        super::super::Protocol::Rdp,
        Duration::from_secs(2),
        &mut || true,
    );
    assert!(
        result
            .err()
            .unwrap()
            .contains("requires NLA authentication")
    );
    server.join().unwrap();
}

#[test]
fn tls_only_offer_allows_servers_that_prefer_nla_when_it_is_offered() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = [0; 19];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(&request[15..], &1u32.to_le_bytes());
        let mut response = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 0, 0, 2, 0, 8, 0];
        response.extend(1u32.to_le_bytes());
        socket.write_all(&response).unwrap();
    });
    assert_eq!(
        selected_security(
            endpoint(address),
            Instant::now() + Duration::from_secs(2),
            &mut || true
        )
        .unwrap(),
        CaptureSecurity::Tls { flags: 0 }
    );
    server.join().unwrap();
}

fn guarded_artifacts(work: &Work) -> (Display, std::os::unix::net::UnixListener) {
    let mut command = Command::new("/bin/sleep");
    command.arg("30").stdout(Stdio::null());
    let child = Group::spawn(&mut command).unwrap();
    let socket = work.file("display.socket");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let lock = work.file("display.lock");
    fs::write(&lock, format!("{}\n", child.0.id())).unwrap();
    let mut display = Display {
        child: Some(child),
        socket,
        lock,
        owned: None,
    };
    display.observe();
    assert!(display.owned.is_some());
    (display, listener)
}

#[test]
fn display_guard_removes_only_its_stale_artifacts_and_reaps_its_child() {
    let work = Work::create().unwrap();
    let (display, listener) = guarded_artifacts(&work);
    let pid = display.child.as_ref().unwrap().0.id();
    drop(listener);
    drop(display);
    assert!(!work.file("display.socket").exists());
    assert!(!work.file("display.lock").exists());
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn display_guard_cleans_startup_lock_without_unlinking_an_unknown_socket() {
    for unknown_socket in [false, true] {
        let work = Work::create().unwrap();
        let mut command = Command::new("/bin/sleep");
        command.arg("30").stdout(Stdio::null());
        let child = Group::spawn(&mut command).unwrap();
        let lock = work.file("display.lock");
        let socket = work.file("display.socket");
        fs::write(&lock, format!("{}\n", child.0.id())).unwrap();
        if unknown_socket {
            fs::write(&socket, b"unrelated file").unwrap();
        }
        let display = Display {
            child: Some(child),
            socket,
            lock,
            owned: None,
        };
        drop(display);
        assert_eq!(work.file("display.lock").exists(), unknown_socket);
        assert_eq!(work.file("display.socket").exists(), unknown_socket);
    }
}

#[test]
fn display_guard_preserves_live_replaced_and_foreign_artifacts() {
    for replacement in ["live", "socket", "lock", "foreign"] {
        let work = Work::create().unwrap();
        let (mut display, listener) = guarded_artifacts(&work);
        let mut replacement_listener = None;
        match replacement {
            "socket" => {
                fs::remove_file(&display.socket).unwrap();
                replacement_listener =
                    Some(std::os::unix::net::UnixListener::bind(&display.socket).unwrap());
            }
            "lock" => {
                // Keep the old inode alive so the replacement cannot reuse it.
                let old = File::open(&display.lock).unwrap();
                fs::remove_file(&display.lock).unwrap();
                fs::write(
                    &display.lock,
                    format!("{}\n", display.child.as_ref().unwrap().0.id()),
                )
                .unwrap();
                assert!(Artifact::at(&display.lock, false) != display.owned.map(|(_, lock)| lock));
                drop(old);
            }
            "foreign" => {
                fs::write(&display.lock, format!("{}\n", std::process::id())).unwrap();
                display.owned = None;
                display.observe();
                assert!(display.owned.is_none());
            }
            _ => (),
        }
        if replacement != "live" {
            drop(listener);
        }
        drop(display);
        assert!(work.file("display.socket").exists(), "{replacement}");
        assert!(work.file("display.lock").exists(), "{replacement}");
        drop(replacement_listener);
    }
}

#[test]
fn display_guard_forced_termination_removes_owned_stale_artifacts() {
    let work = Work::create().unwrap();
    let mut command = Command::new("/bin/sh");
    command
        .args([
            "-c",
            "trap '' TERM; printf ready > \"$1\"; exec /bin/sleep 30",
            "cumo-test",
        ])
        .arg(work.file("ready"))
        .stdout(Stdio::null());
    let child = Group::spawn(&mut command).unwrap();
    let until = Instant::now() + Duration::from_secs(2);
    while !work.file("ready").exists() {
        assert!(Instant::now() < until);
        thread::sleep(Duration::from_millis(5));
    }
    let socket = work.file("display.socket");
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let lock = work.file("display.lock");
    let pid = child.0.id();
    fs::write(&lock, format!("{pid}\n")).unwrap();
    let mut display = Display {
        child: Some(child),
        socket,
        lock,
        owned: None,
    };
    display.observe();
    drop(listener);
    let start = Instant::now();
    drop(display);
    assert!(start.elapsed() < Duration::from_secs(2));
    assert!(!Path::new(&format!("/proc/{pid}")).exists());
    assert!(!work.file("display.socket").exists());
    assert!(!work.file("display.lock").exists());
}

#[test]
#[ignore = "starts isolated authenticated real Xvfb displays to check normal and cancelled cleanup"]
fn real_private_xvfb_display_artifacts_are_removed_after_success_cancellation_and_failure() {
    for outcome in ["success", "cancelled", "failure"] {
        let work = Work::create().unwrap();
        let mut random = [0; 18];
        File::open("/dev/urandom")
            .unwrap()
            .read_exact(&mut random)
            .unwrap();
        let display_number = 10000 + u16::from_be_bytes([random[0], random[1]]) % 50000;
        let cookie: [u8; 16] = random[2..].try_into().unwrap();
        work.create_file("authority")
            .unwrap()
            .write_all(&xauthority(display_number, &cookie))
            .unwrap();
        let display_name = format!(":{display_number}");
        let mut command = Command::new(executable(&["Xvfb"]).unwrap());
        command
            .args([
                display_name.as_str(),
                "-screen",
                "0",
                "1280x800x24",
                "-nolisten",
                "tcp",
                "-auth",
            ])
            .arg(work.file("authority"))
            .stdout(Stdio::null());
        let mut display = Display::spawn(&mut command, display_number).unwrap();
        let until = Instant::now() + Duration::from_secs(3);
        while !display.socket.exists() || !display.lock.exists() {
            assert!(display.running());
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(10));
        }
        display.observe();
        assert!(display.owned.is_some());
        let socket = display.socket.clone();
        let lock = display.lock.clone();
        let pid = display.child.as_ref().unwrap().0.id();
        if outcome == "success" {
            let mut dump = Command::new(executable(&["xwd"]).unwrap());
            dump.args(["-root", "-silent"])
                .env("DISPLAY", &display_name)
                .env("XAUTHORITY", work.file("authority"));
            assert!(
                tool(
                    &mut dump,
                    &work.file("surface"),
                    6 * 1024 * 1024,
                    until,
                    &mut || true
                )
                .unwrap()
                .len()
                    > 100
            );
        } else if outcome == "cancelled" {
            assert!(check(until, &mut || false).is_err());
        } else {
            let mut failed = Command::new("/bin/false");
            assert!(tool(&mut failed, &work.file("failed"), 1024, until, &mut || true).is_err());
        }
        drop(display);
        assert!(!socket.exists(), "{outcome}");
        assert!(!lock.exists(), "{outcome}");
        assert!(!Path::new(&format!("/proc/{pid}")).exists());
    }
}

#[test]
#[ignore = "starts an isolated real xrdp TLS listener and system FreeRDP/Xvfb helpers"]
fn real_private_xrdp_logon_pixels_are_captured_without_credentials_or_input() {
    let work = Work::create().unwrap();
    let certificate = work.file("cert.pem");
    let key = work.file("key.pem");
    let status = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=localhost",
            "-keyout",
        ])
        .arg(&key)
        .arg("-out")
        .arg(&certificate)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    let user = String::from_utf8(Command::new("id").arg("-un").output().unwrap().stdout).unwrap();
    let group = String::from_utf8(Command::new("id").arg("-gn").output().unwrap().stdout).unwrap();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let config = format!(
        "[Globals]\nfork=false\nport=tcp://127.0.0.1:{port}\nsecurity_layer=tls\ncrypt_level=high\ncertificate={}\nkey_file={}\nruntime_user={}\nruntime_group={}\nallow_channels=false\nallow_multimon=false\nbitmap_cache=false\nbitmap_compression=true\nbulk_compression=false\nls_top_window_bg_color=123456\nls_bg_color=ffffff\nls_title=CUMO REMOTE PIXEL FIXTURE\nls_width=350\nls_height=370\nls_logo_filename=\n[Logging]\nLogFile={}\nLogLevel=INFO\nEnableSyslog=false\nEnableConsole=false\n[Xorg]\nname=Fixture\nlib=libxup.so\nusername=ask\npassword=ask\nip=127.0.0.1\nport=-1\ncode=20\n",
        certificate.display(),
        key.display(),
        user.trim(),
        group.trim(),
        work.file("xrdp.log").display()
    );
    fs::write(work.file("xrdp.ini"), config).unwrap();
    let mut command = Command::new("/usr/sbin/xrdp");
    command
        .arg("--nodaemon")
        .arg("--config")
        .arg(work.file("xrdp.ini"))
        .current_dir(&work.0)
        .stdout(Stdio::null());
    let mut daemon = Group::spawn(&mut command).unwrap();
    let address = format!("127.0.0.1:{port}").parse().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok() {
            break;
        }
        assert!(
            daemon.running(),
            "private xrdp exited; inspect its bounded private config/permissions"
        );
        assert!(Instant::now() < until, "private xrdp never listened");
        thread::sleep(Duration::from_millis(30));
    }
    let detected = crate::service_probe::desktop(
        address,
        "127.0.0.1",
        "",
        Duration::from_secs(1),
        &Default::default(),
        &mut || true,
    );
    assert_eq!(detected.service_name.as_deref(), Some("RDP"));
    let mut db = crate::store::Store::open(&work.file("workspace")).unwrap();
    let document: serde_json::Value =
        serde_json::from_str(include_str!("../examples/sample-tasks.json")).unwrap();
    let mut task: crate::model::Task =
        serde_json::from_value(document["tasks"][0].clone()).unwrap();
    task.status = "running".into();
    task.targets = "127.0.0.1".into();
    task.ports = port.to_string();
    task.assets.truncate(1);
    task.assets[0].host = "127.0.0.1".into();
    task.assets[0].services.truncate(1);
    let service = &mut task.assets[0].services[0];
    service.port = port;
    service.fingerprint = detected;
    service.web_pages.clear();
    let id = task.id.clone();
    db.workspace.tasks.push(task);
    let store = std::sync::Arc::new(std::sync::Mutex::new(db));
    crate::desktop_capture::capture_services(
        &store,
        &id,
        &[((String::from("127.0.0.1"), port), address)]
            .into_iter()
            .collect(),
        Duration::from_secs(12),
        &mut || true,
    )
    .unwrap();
    let db = store.lock().unwrap();
    let capture = &db.workspace.tasks[0].assets[0].services[0].desktop_captures[0];
    assert_eq!(capture.kind, "rdp");
    assert_eq!(capture.screenshot_error, None);
    assert_eq!(
        (capture.width, capture.height),
        (Some(WIDTH as u32), Some(HEIGHT as u32))
    );
    let image = db
        .read_screenshot(capture.screenshot.as_deref().unwrap())
        .unwrap();
    let (_, _, rgb) = super::super::png::tests::decode(&image);
    // The remote server's configured background, not the private Xvfb black root.
    assert_eq!(&rgb[..3], &[0x12, 0x34, 0x56]);
    assert!(rgb.chunks_exact(3).any(|pixel| pixel != [0x12, 0x34, 0x56]));
    let log = fs::read_to_string(work.file("xrdp.log")).unwrap_or_default();
    assert!(!log.contains("login successful"));
    assert!(!log.contains("connecting to sesman"));
}

#[test]
#[ignore = "starts an isolated real no-authentication VNC X server and local color fixture"]
fn real_private_vnc_framebuffer_pixels_come_from_the_system_server() {
    let work = Work::create().unwrap();
    let mut nonce = [0; 18];
    File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut nonce)
        .unwrap();
    let display = 10000 + u16::from_be_bytes([nonce[0], nonce[1]]) % 50000;
    assert!(!Path::new(&format!("/tmp/.X11-unix/X{display}")).exists());
    let cookie: [u8; 16] = nonce[2..].try_into().unwrap();
    work.create_file("authority")
        .unwrap()
        .write_all(&xauthority(display, &cookie))
        .unwrap();
    let port = {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let program = executable(&["Xtightvnc", "Xvnc"]).expect("system VNC X server is required");
    let display_name = format!(":{display}");
    let mut command = Command::new(program);
    command
        .args([
            display_name.as_str(),
            "-geometry",
            "320x240",
            "-depth",
            "24",
            "-rfbport",
        ])
        .arg(port.to_string())
        .args(["-localhost", "-alwaysshared", "-nolisten", "tcp", "-auth"])
        .arg(work.file("authority"))
        .stdout(Stdio::null());
    let mut daemon = Group::spawn(&mut command).unwrap();
    let address = format!("127.0.0.1:{port}").parse().unwrap();
    let until = Instant::now() + Duration::from_secs(5);
    loop {
        if TcpStream::connect_timeout(&address, Duration::from_millis(50)).is_ok() {
            break;
        }
        assert!(
            daemon.running(),
            "private VNC X server exited before listening"
        );
        assert!(Instant::now() < until, "private VNC server never listened");
        thread::sleep(Duration::from_millis(30));
    }
    let mut color = Command::new("/usr/bin/xsetroot");
    color
        .args(["-display", &display_name, "-solid", "#1987cb"])
        .env("XAUTHORITY", work.file("authority"));
    tool(
        &mut color,
        &work.file("color.out"),
        16384,
        until,
        &mut || true,
    )
    .unwrap();
    let image = super::super::capture(
        endpoint(address),
        super::super::Protocol::Vnc,
        Duration::from_secs(5),
        &mut || true,
    )
    .unwrap();
    assert_eq!(image.protocol, "VNC");
    assert_eq!((image.width, image.height), (320, 240));
    let (_, _, rgb) = super::super::png::tests::decode(&image.png);
    assert_eq!(&rgb[..3], &[0x19, 0x87, 0xcb]);
    // A server-rendered cursor can cover a small portion of the otherwise solid root.
    assert!(
        rgb.chunks_exact(3)
            .filter(|pixel| *pixel == [0x19, 0x87, 0xcb])
            .count()
            > 320 * 240 * 9 / 10
    );
}
