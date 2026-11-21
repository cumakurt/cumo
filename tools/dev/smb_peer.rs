// SPDX-License-Identifier: AGPL-3.0-only
//! Private Samba fixture; never touches host accounts, passdb or service state.
use crate::{
    process::{INTERRUPTED, OwnedChild},
    smb_kdc,
    util::Temporary,
};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    process::{Command, Stdio},
    sync::{atomic::Ordering, mpsc},
    time::Duration,
};
unsafe extern "C" {
    fn geteuid() -> u32;
}
fn command(name: &str) -> Command {
    if unsafe { geteuid() } == 0 {
        Command::new(name)
    } else {
        let mut c = Command::new("unshare");
        c.args(["--user", "--map-root-user", "--map-auto", name]);
        c
    }
}
pub fn run(args: &[String]) -> Result<(), String> {
    crate::process::signals();
    let directory = Temporary::new("cumo-private-smb")?;
    let root = &directory.0;
    fs::create_dir(root.join("share")).map_err(|e| e.to_string())?;
    // `--kdc` additionally starts a private MIT KDC and a keytab for Samba, so
    // the Kerberos SMB path can be exercised end to end.
    let kdc = if args.iter().any(|v| v == "--kdc") {
        Some(smb_kdc::start(root, "localhost")?)
    } else {
        None
    };
    fs::write(
        root.join("share/metadata-only.txt"),
        "Fixture content must never be read by inventory.\n",
    )
    .map_err(|e| e.to_string())?;
    let reservation = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
    let port = reservation.local_addr().map_err(|e| e.to_string())?.port();
    drop(reservation);
    let config = root.join("smb.conf");
    let dir = root.display();
    // `--smb3` raises the ceiling so the SMB 3.0/3.0.2 signing path (AES-CMAC
    // over a KDF-derived key) is exercised against a real server.
    // `--smb3` exercises the 3.0.x negotiation path, `--smb311` the SMB 3.1.1
    // negotiate-context path (preauth integrity + sign algorithm agreement).
    let max_protocol = if args.iter().any(|v| v == "--smb311") {
        "SMB3_11"
    } else if args.iter().any(|v| v == "--smb3") {
        "SMB3_02"
    } else {
        "SMB2_10"
    };
    let kerberos = match &kdc {
        Some(kdc) => format!(
            "realm = {realm}\nworkgroup = {realm_up}\nkerberos method = dedicated keytab\ndedicated keytab file = {keytab}\n",
            realm = kdc.realm,
            realm_up = kdc.realm.split('.').next().unwrap_or(kdc.realm),
            keytab = kdc.keytab.display()
        ),
        None => "workgroup = LAB\n".to_string(),
    };
    fs::write(&config,format!("[global]\n{kerberos}server role = standalone server\ninterfaces = 127.0.0.1\nbind interfaces only = yes\nsmb ports = {port}\nserver min protocol = SMB2_02\nserver max protocol = {max_protocol}\nserver signing = mandatory\nmap to guest = Never\nguest account = root\npid directory = {dir}\nlock directory = {dir}\nstate directory = {dir}\ncache directory = {dir}\nprivate dir = {dir}\nncalrpc dir = {dir}/ncalrpc\nlog file = {dir}/log.%m\npassdb backend = tdbsam:{dir}/passdb.tdb\n[Selected]\npath = {dir}/share\nread only = yes\n")).map_err(|e|e.to_string())?;
    let password = crate::util::nonce()?;
    let mut setup = command("smbpasswd");
    setup
        .args(["-s", "-a", "root", "-c"])
        .arg(&config)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut setup = OwnedChild::spawn(&mut setup).map_err(|e| e.to_string())?;
    setup
        .child()
        .stdin
        .take()
        .ok_or("Missing passdb input")?
        .write_all(format!("{password}\n{password}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    if !setup
        .wait(Duration::from_secs(5))
        .map_err(|e| e.to_string())?
        .success()
    {
        return Err(
            "Private Samba passdb creation failed; check namespace mapping prerequisites".into(),
        );
    }
    if args.iter().any(|v| v == "--server-admin") {
        let mut role = command("net");
        role.arg(format!("--configfile={}", config.display()))
            .args([
                "groupmap",
                "add",
                "ntgroup=Administrators",
                "unixgroup=root",
                "sid=S-1-5-32-544",
                "type=builtin",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if !OwnedChild::spawn(&mut role)
            .map_err(|e| e.to_string())?
            .wait(Duration::from_secs(5))
            .map_err(|e| e.to_string())?
            .success()
        {
            return Err("Private Samba administrator mapping failed".into());
        }
    }
    let credentials = root.join("fixture.json");
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&credentials).map_err(|e| e.to_string())?;
    let description = match &kdc {
        Some(kdc) => serde_json::json!({
            "port": port,
            "username": "root",
            "password": kdc.password,
            "domain": "LAB",
            "host": "localhost",
            "realm": kdc.realm,
            "kdc_port": kdc.port,
            "krb5_conf": kdc.krb5_conf,
            "ccache": kdc.ccache,
            "keytab": kdc.keytab,
            "server_admin": args.iter().any(|v| v == "--server-admin"),
        }),
        None => serde_json::json!({
            "port": port,
            "username": "root",
            "password": password,
            "domain": "LAB",
            "server_admin": args.iter().any(|v| v == "--server-admin"),
        }),
    };
    file.write_all(
        serde_json::to_string(&description)
            .map_err(|e| e.to_string())?
            .as_bytes(),
    )
    .map_err(|e| e.to_string())?;
    let log = fs::File::create(root.join("daemon.out")).map_err(|e| e.to_string())?;
    let mut daemon = command("smbd");
    if let Some(kdc) = &kdc {
        daemon.env("KRB5_CONFIG", &kdc.krb5_conf);
    }
    daemon
        .args([
            "--foreground",
            "--no-process-group",
            "--debug-stdout",
            // `--debug` raises the log level so SMB2 internals (signing key,
            // pre-authorization hash) can be compared with a reference client.
            if args.iter().any(|v| v == "--debug") {
                "--debuglevel=10"
            } else {
                "--debuglevel=1"
            },
        ])
        .arg(format!("--configfile={}", config.display()))
        .stdout(log.try_clone().map_err(|e| e.to_string())?)
        .stderr(log);
    let mut daemon = OwnedChild::spawn(&mut daemon).map_err(|e| e.to_string())?;
    let mut ready = false;
    for _ in 0..50 {
        if daemon
            .child()
            .try_wait()
            .map_err(|e| e.to_string())?
            .is_some()
        {
            return Err(
                "Private Samba failed to start; check namespace mapping prerequisites".into(),
            );
        }
        if TcpStream::connect_timeout(&([127, 0, 0, 1], port).into(), Duration::from_millis(100))
            .is_ok()
        {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if !ready {
        return Err("Private Samba did not listen within five seconds".into());
    }
    if args.iter().any(|v| v == "--serve") {
        println!("{}", credentials.display());
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let result = std::io::stdin().read_to_end(&mut Vec::new());
            let _ = tx.send(result);
        });
        loop {
            if INTERRUPTED.load(Ordering::SeqCst) {
                return Err("Private fixture interrupted".into());
            }
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(result) => {
                    result.map_err(|e| e.to_string())?;
                    break;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(e) => return Err(e.to_string()),
            }
        }
    } else {
        let mut tests = Command::new("cargo");
        let (filter, variable) = if kdc.is_some() {
            ("private_samba_kerberos_", "CUMO_KRB_FIXTURE_CONFIG")
        } else {
            ("private_signed_samba_", "CUMO_SMB_FIXTURE_CONFIG")
        };
        tests
            .args([
                "test",
                "--offline",
                "--bin",
                "cumo",
                filter,
                "--",
                "--ignored",
                "--nocapture",
            ])
            .env(variable, credentials)
            .current_dir(env!("CARGO_MANIFEST_DIR"));
        if !OwnedChild::spawn(&mut tests)
            .map_err(|e| e.to_string())?
            .wait(Duration::from_secs(120))
            .map_err(|e| e.to_string())?
            .success()
        {
            return Err("Private Samba tests failed".into());
        }
    }
    drop(daemon);
    Ok(())
}
