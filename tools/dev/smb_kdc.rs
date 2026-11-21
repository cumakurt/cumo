// SPDX-License-Identifier: AGPL-3.0-only
//! Private MIT KDC for the Samba Kerberos fixture.
//!
//! Everything runs unprivileged in the fixture's temporary directory: an
//! ephemeral KDC port, a throwaway database with a random master password, a
//! random account password and a keytab that only this fixture reads. No
//! system Kerberos configuration, account or service is touched.
use crate::process::OwnedChild;
use std::{
    fs,
    io::Write,
    net::{TcpListener, UdpSocket},
    path::Path,
    process::{Command, Stdio},
    time::Duration,
};

pub const REALM: &str = "CUMO.TEST";

pub struct Kdc {
    /// Owned so the fixture keeps the KDC alive for the whole session.
    pub _process: OwnedChild,
    pub realm: &'static str,
    pub port: u16,
    pub krb5_conf: std::path::PathBuf,
    pub keytab: std::path::PathBuf,
    pub ccache: std::path::PathBuf,
    pub password: String,
}

fn tool(name: &str) -> Result<Command, String> {
    // The fixture must fail loudly rather than silently skip Kerberos.
    let path = std::env::var_os("PATH").unwrap_or_default();
    for directory in std::env::split_paths(&path) {
        let candidate = directory.join(name);
        if candidate.is_file() {
            return Ok(Command::new(candidate));
        }
    }
    Err(format!(
        "{name} is required for the Kerberos fixture; install krb5-kdc and krb5-user"
    ))
}

fn run(mut command: Command, what: &str) -> Result<(), String> {
    let output = command
        .stdin(Stdio::null())
        .output()
        .map_err(|error| format!("{what}: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "{what} failed with {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(())
}

/// Find a port that is free for both UDP and TCP on loopback.
fn ephemeral_port() -> Result<u16, String> {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let port = tcp.local_addr().map_err(|e| e.to_string())?.port();
        if UdpSocket::bind(("127.0.0.1", port)).is_ok() {
            drop(tcp);
            return Ok(port);
        }
    }
    Err("No free UDP/TCP port for the private KDC".into())
}

/// Start a KDC for `root`, `cifs/<host>` and `host/<host>`, then obtain a TGT
/// for `root` into `ccache`.
pub fn start(root: &Path, host: &str) -> Result<Kdc, String> {
    let directory = root.join("krb5");
    fs::create_dir_all(&directory).map_err(|e| e.to_string())?;
    let port = ephemeral_port()?;
    let krb5_conf = directory.join("krb5.conf");
    let kdc_conf = directory.join("kdc.conf");
    let keytab = directory.join("samba.keytab");
    let ccache = directory.join("ccache");
    let database = directory.join("principal");
    let password = crate::util::nonce()?;
    let master_password = crate::util::nonce()?;
    // A KDC installed from distribution packages finds its database plugin
    // automatically. When the fixture is pointed at an uninstalled bundle,
    // CUMO_KRB5_PLUGIN_DIR supplies the plugin base directory instead of
    // requiring a system-wide installation.
    let plugin_line = std::env::var("CUMO_KRB5_PLUGIN_DIR")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(|value| format!(" plugin_base_dir = {value}\n"))
        .unwrap_or_default();
    fs::write(
        &krb5_conf,
        format!(
            "[libdefaults]\n{plugin_line} default_realm = {REALM}\n dns_lookup_kdc = false\n dns_lookup_realm = false\n rdns = false\n udp_preference_limit = 1\n default_tkt_enctypes = aes128-cts-hmac-sha1-96\n default_tgs_enctypes = aes128-cts-hmac-sha1-96\n permitted_enctypes = aes128-cts-hmac-sha1-96\n[realms]\n {REALM} = {{\n  kdc = 127.0.0.1:{port}\n }}\n"
        ),
    )
    .map_err(|e| e.to_string())?;
    fs::write(
        &kdc_conf,
        format!(
            "[kdcdefaults]\n kdc_ports = {port}\n kdc_tcp_ports = {port}\n[realms]\n {REALM} = {{\n  database_name = {db}\n  key_stash_file = {stash}\n  acl_file = {acl}\n  max_life = 1h\n  max_renewable_life = 2h\n  supported_enctypes = aes128-cts:normal\n }}\n[logging]\n kdc = FILE:{log}\n",
            db = database.display(),
            stash = directory.join(".k5").display(),
            acl = directory.join("kadm5.acl").display(),
            log = directory.join("kdc.log").display(),
        ),
    )
    .map_err(|e| e.to_string())?;
    fs::write(directory.join("kadm5.acl"), format!("*/admin@{REALM} *\n"))
        .map_err(|e| e.to_string())?;

    let environment = |command: &mut Command| {
        command
            .env("KRB5_CONFIG", &krb5_conf)
            .env("KRB5_KDC_PROFILE", &kdc_conf)
            .env("KRB5CCNAME", &ccache)
            .current_dir(&directory);
    };

    let mut create = tool("kdb5_util")?;
    environment(&mut create);
    create
        .args(["create", "-s", "-r", REALM, "-P", &master_password])
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    run(create, "Private KDC database creation")?;

    for argument in [
        format!("addprinc -pw {password} root"),
        format!("addprinc -randkey cifs/{host}"),
        format!("addprinc -randkey host/{host}"),
        format!("ktadd -k {} cifs/{host} host/{host}", keytab.display()),
    ] {
        let mut command = tool("kadmin.local")?;
        environment(&mut command);
        command
            .args(["-r", REALM, "-q", &argument])
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        run(command, "Private KDC principal creation")?;
    }

    let mut kdc = tool("krb5kdc")?;
    environment(&mut kdc);
    kdc.args(["-n", "-w", "1", "-r", REALM, "-p", &port.to_string()])
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let process = OwnedChild::spawn(&mut kdc).map_err(|e| e.to_string())?;
    // Wait until the KDC answers on TCP; kinit below fails otherwise and its
    // error is more useful than a blind sleep.
    for _ in 0..50 {
        if std::net::TcpStream::connect_timeout(
            &([127, 0, 0, 1], port).into(),
            Duration::from_millis(50),
        )
        .is_ok()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    let mut kinit = tool("kinit")?;
    environment(&mut kinit);
    kinit
        .arg(format!("root@{REALM}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let mut kinit = OwnedChild::spawn(&mut kinit).map_err(|e| e.to_string())?;
    kinit
        .child()
        .stdin
        .take()
        .ok_or("Missing kinit input")?
        .write_all(format!("{password}\n").as_bytes())
        .map_err(|e| e.to_string())?;
    let status = kinit
        .wait(Duration::from_secs(10))
        .map_err(|e| e.to_string())?;
    if !status.success() || !ccache.is_file() {
        return Err("Private KDC kinit failed".into());
    }
    // The service ticket is deliberately not pre-fetched: the client under test
    // must perform its own TGS exchange.
    Ok(Kdc {
        _process: process,
        realm: REALM,
        port,
        krb5_conf,
        keytab,
        ccache,
        password,
    })
}
