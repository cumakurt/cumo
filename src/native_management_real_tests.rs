// SPDX-License-Identifier: AGPL-3.0-only
//! Private loopback agents, isolated configuration and owned foreground processes.
use std::{
    fs,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};
struct Directory(PathBuf);
impl Directory {
    fn new(prefix: &str) -> Self {
        let directory = Self(std::env::temp_dir().join(crate::operations::id(prefix)));
        fs::create_dir(&directory.0).unwrap();
        directory
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
#[ignore = "requires Linux procfs, local snmpd and loopback UDP sockets"]
fn actual_snmp_agent_reuses_fresh_audit_socket_and_retains_typed_partial_views() {
    let directory = Directory::new("cumo-snmp-agent");
    fs::create_dir(directory.0.join("persistent")).unwrap();
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    drop(socket);
    let config = directory.0.join("agent.conf");
    fs::write(&config,format!("agentaddress udp:127.0.0.1:{}\nrocommunity CUMO_FIXTURE_ONLY_COMMUNITY 127.0.0.1 .1\nsysDescr Cumo isolated fixture agent\nsysName CumoFixture\n",address.port())).unwrap();
    let mut agent = Running(
        Command::new("/usr/sbin/snmpd")
            .args(["-f", "-C", "-I", "-smux,agentx", "-c"])
            .arg(&config)
            .arg("-Lf")
            .arg(directory.0.join("agent.log"))
            .arg("-p")
            .arg(directory.0.join("agent.pid"))
            .env("SNMP_PERSISTENT_DIR", directory.0.join("persistent"))
            .env("SNMPCONFPATH", &directory.0)
            .env("MIBS", "")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(5);
    let port = format!(":{:04X}", address.port());
    loop {
        assert!(
            agent.0.try_wait().unwrap().is_none(),
            "private agent exited before readiness"
        );
        if fs::read_to_string("/proc/net/udp")
            .unwrap()
            .lines()
            .any(|line| {
                line.split_whitespace()
                    .nth(1)
                    .is_some_and(|local| local.ends_with(&port))
            })
        {
            break;
        }
        assert!(Instant::now() < until, "private agent readiness timeout");
        std::thread::sleep(Duration::from_millis(10));
    }
    let probe = crate::advanced::UdpObservation {
        port: address.port(),
        protocol: "SNMP".into(),
        status: "responded".into(),
        ..Default::default()
    };
    let service = crate::auth::snmp_udp_service(&probe).unwrap();
    let audit = crate::auth::AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        protocols: vec!["snmp".into()],
        usernames: vec!["fixture".into()],
        passwords: vec!["CUMO_FIXTURE_ONLY_COMMUNITY".into()],
        max_attempts: 1,
        delay_ms: 2000,
        ..Default::default()
    };
    let (report, rows) = crate::auth::audit_service_with_evidence(
        "127.0.0.1",
        &service,
        &audit,
        &Default::default(),
        &|| true,
        &|_, _| {},
    );
    assert_eq!(report.attempts, 1);
    assert_eq!(report.matches.len(), 1);
    assert_eq!(rows.len(), 8);
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["System description advertisement"],
        ["Cumo isolated fixture agent"]
    );
    assert_eq!(rows[1].status, "observed");
    assert!(
        rows[1]
            .details
            .contains_key("Returned metadata advertisements")
    );
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("CUMO_FIXTURE_ONLY_COMMUNITY")
    );
    let projected = crate::native_snmp_inventory::udp_records(
        &rows,
        [report.attempts, report.matches.len(), report.errors.len()],
        64,
    );
    assert!(
        projected.len() <= 64
            && projected
                .iter()
                .any(|record| record.name == "native-snmp-interfaces/status"
                    && record.value == "observed")
    );
}
#[test]
#[ignore = "requires local mosquitto and loopback TCP sockets"]
fn actual_mqtt_broker_exposes_only_fixed_system_version_and_acknowledges_cleanup() {
    let directory = Directory::new("cumo-mqtt-agent");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let config = directory.0.join("broker.conf");
    fs::write(&config,format!("listener {} 127.0.0.1\nallow_anonymous true\npersistence false\nsys_interval 1\nlog_dest file {}\n",address.port(),directory.0.join("broker.log").display())).unwrap();
    let mut broker = Running(
        Command::new("/usr/sbin/mosquitto")
            .arg("-c")
            .arg(&config)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let until = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(
            broker.0.try_wait().unwrap().is_none(),
            "private broker exited"
        );
        if std::net::TcpStream::connect_timeout(&address, Duration::from_millis(30)).is_ok() {
            break;
        }
        assert!(Instant::now() < until);
        std::thread::sleep(Duration::from_millis(10));
    }
    let rows = crate::native_inventory::run(
        crate::native_wire::Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "MQTT",
        Duration::from_secs(1),
        || true,
    );
    assert_eq!(
        rows[0].status,
        "observed",
        "rows={rows:?}; private broker log={}",
        fs::read_to_string(directory.0.join("broker.log")).unwrap_or_default()
    );
    assert!(rows[0].details["Broker version advertisement"][0].starts_with("mosquitto version "));
    assert_eq!(rows[0].details["Validated transport"], ["tcp"]);
    assert!(rows[0].details["Cleanup assessment"][0].contains("acknowledged"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
#[ignore = "requires local mariadbd, mariadb-install-db, mysql and loopback TCP sockets"]
fn actual_mysql_session_collects_five_fixed_metadata_queries_after_fresh_authentication() {
    use std::{io::Write, os::unix::fs::OpenOptionsExt};
    let directory = Directory::new("cumo-mysql-agent");
    let data = directory.0.join("data");
    // Owned process guards also clean up when an assertion fails.
    let mut initializer = Running(
        Command::new("mariadb-install-db")
            .args([
                "--no-defaults",
                "--auth-root-authentication-method=normal",
                "--skip-test-db",
            ])
            .arg(format!("--datadir={}", data.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(status) = initializer.0.try_wait().unwrap() {
            assert!(status.success(), "private database initialization failed");
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let socket = directory.0.join("database.sock");
    let mut database = Running(
        Command::new("/usr/sbin/mariadbd")
            .args([
                "--no-defaults",
                "--bind-address=127.0.0.1",
                "--skip-ssl",
                "--skip-name-resolve",
                "--skip-log-bin",
            ])
            .arg(format!("--datadir={}", data.display()))
            .arg(format!("--socket={}", socket.display()))
            .arg(format!("--port={}", address.port()))
            .arg(format!(
                "--pid-file={}",
                directory.0.join("database.pid").display()
            ))
            .arg(format!(
                "--log-error={}",
                directory.0.join("database.log").display()
            ))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        assert!(
            database.0.try_wait().unwrap().is_none(),
            "private database exited before readiness"
        );
        if socket.exists()
            && std::net::TcpStream::connect_timeout(&address, Duration::from_millis(20)).is_ok()
        {
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let password = crate::operations::id("fixture");
    assert!(
        password
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    );
    let setup_log = directory.0.join("setup.log");
    let setup_errors = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&setup_log)
        .unwrap();
    let mut setup = Running(
        Command::new("mysql")
            .args([
                "--no-defaults",
                "--protocol=SOCKET",
                "--user=root",
                "--skip-ssl",
            ])
            .arg(format!("--socket={}", socket.display()))
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::from(setup_errors))
            .spawn()
            .unwrap(),
    );
    setup.0.stdin.take().unwrap().write_all(format!("CREATE DATABASE fixture_inventory; CREATE USER 'cumo_fixture'@'127.0.0.1' IDENTIFIED BY '{password}'; GRANT SELECT ON fixture_inventory.* TO 'cumo_fixture'@'127.0.0.1';").as_bytes()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(status) = setup.0.try_wait().unwrap() {
            assert!(
                status.success(),
                "private setup failed: {}",
                fs::read_to_string(&setup_log)
                    .unwrap_or_default()
                    .replace(&password, "[redacted]")
                    .chars()
                    .take(1000)
                    .collect::<String>()
            );
            break;
        }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(10));
    }
    let request = serde_json::json!({"protocol":"mysql","host":"127.0.0.1","port":address.port(),"username":"cumo_fixture","password":password});
    let (accepted, rows) =
        crate::auth_attempt::perform_with_evidence(&request, &mut || true).unwrap();
    assert!(accepted);
    assert_eq!(rows.len(), 5);
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(rows[0].status, "observed");
    assert!(
        serde_json::to_string(&rows[0])
            .unwrap()
            .contains("fixture_inventory")
    );
    assert_eq!(rows[1].status, "not_assessed"); // No mysql.user grant in the fixture.
    assert!(rows[1].evidence.contains("server error code"));
    assert!(
        rows[2..].iter().all(|r| r.status == "observed"),
        "{:?}",
        rows
    );
    let persisted = serde_json::to_string(&rows).unwrap();
    assert!(!persisted.contains(&password));
    assert!(!persisted.contains(&directory.0.display().to_string()));
}

#[test]
#[ignore = "requires openssl, python3 and loopback TDS-wrapped TLS sockets"]
fn tds_wrapped_real_tls_preserves_fresh_identity_metadata_and_certificate_verification() {
    use std::io::{BufRead, Write};
    let directory = Directory::new("cumo-tds-tls");
    let generated = Command::new("openssl")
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
            "-addext",
            "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let ca = fs::read_to_string(directory.0.join("cert.pem")).unwrap();
    let username = crate::operations::id("reader");
    let script = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/native_mssql_peer.py");
    let mut server = Running(
        Command::new("python3")
            .arg(script)
            .current_dir(&directory.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    writeln!(
        server.0.stdin.take().unwrap(),
        "{}",
        serde_json::json!({"username":username})
    )
    .unwrap();
    let mut stdout = std::io::BufReader::new(server.0.stdout.take().unwrap());
    let mut port = String::new();
    stdout.read_line(&mut port).unwrap();
    let port: u16 = port.trim().parse().unwrap();
    for (trust, supported) in [
        (ca.as_str(), Some(true)),
        ("", None),
        (ca.as_str(), Some(false)),
    ] {
        let request = serde_json::json!({"protocol":"mssql","host":"127.0.0.1","port":port,
            "username":username,"password":"","mssql_ca_certificates":trust});
        let result = crate::auth_attempt::perform_with_evidence(&request, &mut || true);
        if let Some(supported) = supported {
            let (accepted, rows) = result.unwrap();
            assert!(accepted);
            assert_eq!(rows.len(), 5);
            assert_eq!(rows[0].id, "native-mssql-empty-password");
            assert!(rows[1..].iter().all(|r| r.status
                == if supported {
                    "observed"
                } else {
                    "not_assessed"
                }));
            assert!(crate::protocol_checks::validate(&rows));
        } else {
            assert!(result.is_err());
        }
    }
    let mut ready = String::new();
    stdout.read_line(&mut ready).unwrap();
    assert_eq!(ready.trim(), "TDS_FIXTURE_OK");
    assert!(server.0.wait().unwrap().success());
}

#[test]
#[ignore = "requires Linux procfs, openssl and loopback NPN TLS sockets"]
fn openssl_npn_advertisements_complete_transport_without_application_data() {
    let directory = Directory::new("cumo-npn-tls");
    let generated = Command::new("openssl")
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
            "key.pem",
            "-out",
            "cert.pem",
        ])
        .current_dir(&directory.0)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let mut peer = Running(
        Command::new("openssl")
            .args([
                "s_server",
                "-accept",
                &address.to_string(),
                "-cert",
                "cert.pem",
                "-key",
                "key.pem",
                "-tls1_2",
                "-nextprotoneg",
                "h2,http/1.1",
                "-quiet",
                "-naccept",
                "1",
            ])
            .current_dir(&directory.0)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let port = format!(":{:04X}", address.port());
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        assert!(
            peer.0.try_wait().unwrap().is_none(),
            "private NPN peer exited before readiness"
        );
        if fs::read_to_string("/proc/net/tcp")
            .unwrap()
            .lines()
            .any(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.get(1).is_some_and(|s| s.ends_with(&port)) && fields.get(3) == Some(&"0A")
            })
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "private NPN peer readiness timeout"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
    let row = crate::native_npn::run(
        crate::native_wire::Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: true,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Server-advertised protocols"],
        ["h2", "http/1.1"]
    );
    assert_eq!(row.details["NPN extension observed"], ["true"]);
    assert!(crate::protocol_checks::validate(&[row]));
    let deadline = Instant::now() + Duration::from_secs(3);
    while peer.0.try_wait().unwrap().is_none() {
        assert!(Instant::now() < deadline, "private NPN peer did not close");
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut received = Vec::new();
    std::io::Read::read_to_end(&mut peer.0.stdout.take().unwrap(), &mut received).unwrap();
    assert!(received.is_empty(), "NPN enumeration sent application data");
}
