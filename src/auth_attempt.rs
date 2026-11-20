// SPDX-License-Identifier: AGPL-3.0-only
//! One bounded credential attempt. Secrets stay in this process and are not logged.
use crate::{digest, tls::TlsError};
use serde_json::Value;
use std::{
    io::{self, Read, Write},
    net::{TcpStream, ToSocketAddrs, UdpSocket},
    os::unix::process::CommandExt,
    path::PathBuf,
    process::{Child, Command, Stdio},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const GENERIC: &str =
    "Authentication could not be completed (connection, TLS, host-key, or protocol error).";

#[cfg(test)]
pub fn perform(request: &Value) -> Result<bool, String> {
    match dispatch(request, None) {
        Ok(success) => Ok(success),
        Err(AttemptError::Rejected) => Ok(false),
        Err(AttemptError::Message(message)) => Err(message),
        Err(AttemptError::Generic) => Err(GENERIC.into()),
    }
}

pub(crate) struct InventoryContext<'a> {
    pub rows: &'a mut Vec<crate::protocol_checks::ResultRow>,
    pub active: &'a mut dyn FnMut() -> bool,
    /// When set, MySQL/MSSQL sessions run only the redacted hash inventory.
    pub secret_extraction: bool,
    /// When set, MSSQL sessions run only the xp_cmdshell execution check.
    pub execution_command: Option<&'a str>,
}
pub(crate) fn perform_with_evidence(
    request: &Value,
    active: &mut dyn FnMut() -> bool,
) -> Result<(bool, Vec<crate::protocol_checks::ResultRow>), String> {
    perform_inventory(request, false, None, active)
}

/// Fresh accepted MySQL/MSSQL audit session used only for opt-in hash inventory.
pub(crate) fn perform_with_secret_extraction(
    request: &Value,
    active: &mut dyn FnMut() -> bool,
) -> Result<(bool, Vec<crate::protocol_checks::ResultRow>), String> {
    perform_inventory(request, true, None, active)
}

/// Fresh accepted MSSQL audit session used only for opt-in xp_cmdshell execution.
pub(crate) fn perform_with_execution(
    request: &Value,
    command: &str,
    active: &mut dyn FnMut() -> bool,
) -> Result<(bool, Vec<crate::protocol_checks::ResultRow>), String> {
    perform_inventory(request, false, Some(command), active)
}

fn perform_inventory(
    request: &Value,
    secret_extraction: bool,
    execution_command: Option<&str>,
    active: &mut dyn FnMut() -> bool,
) -> Result<(bool, Vec<crate::protocol_checks::ResultRow>), String> {
    let mut rows = Vec::new();
    let result = dispatch(
        request,
        Some(&mut InventoryContext {
            rows: &mut rows,
            active,
            secret_extraction,
            execution_command,
        }),
    );
    let accepted = match result {
        Ok(accepted) => accepted,
        Err(AttemptError::Rejected) => false,
        Err(AttemptError::Message(message)) => return Err(message),
        Err(AttemptError::Generic) => return Err(GENERIC.into()),
    };
    Ok((accepted, rows))
}

#[derive(Debug)]
enum AttemptError {
    Rejected,
    Message(String),
    Generic,
}

fn dispatch(
    request: &Value,
    inventory: Option<&mut InventoryContext<'_>>,
) -> Result<bool, AttemptError> {
    let protocol = text(request, "protocol")?;
    let host = text(request, "host")?;
    let port = request
        .get("port")
        .and_then(|value| value.as_u64())
        .and_then(|value| u16::try_from(value).ok())
        .ok_or(AttemptError::Generic)?;
    let username = text(request, "username").unwrap_or("");
    let password = text(request, "password").unwrap_or("");
    if port == 0
        || crate::targets::valid_host(host).is_err()
        || host.starts_with('[')
        || host.contains(']')
        || username.len() > 256
        || username.contains(['\r', '\n', '\0'])
        || password.len() > 1024
        || password.contains(['\r', '\n', '\0'])
    {
        return Err(AttemptError::Message(
            "Invalid credential attempt scope or input.".into(),
        ));
    }
    let timeout = Duration::from_secs(5);
    match protocol {
        "rdp" => rdp(host, port, username, password),
        "smtp" => Err(AttemptError::Message(
            "Plain SMTP credential checks are disabled; select smtp-starttls or smtps.".into(),
        )),
        "smtps" | "smtp-starttls" => smtp(protocol, host, port, username, password, timeout),
        "ftp" | "ftps" => ftp(protocol == "ftps", host, port, username, password, timeout),
        "http-basic" | "https-basic" => http(
            protocol == "https-basic",
            host,
            port,
            username,
            password,
            request
                .get("path")
                .and_then(|value| value.as_str())
                .unwrap_or("/"),
            timeout,
        ),
        "http-form" | "https-form" => {
            let mut always_active = || true;
            let active: &mut dyn FnMut() -> bool = match inventory {
                Some(context) => &mut *context.active,
                None => &mut always_active,
            };
            http_form(
                protocol == "https-form",
                host,
                port,
                username,
                password,
                request
                    .get("path")
                    .and_then(|value| value.as_str())
                    .unwrap_or("/"),
                request
                    .get("form_username_field")
                    .and_then(|value| value.as_str())
                    .unwrap_or("username"),
                request
                    .get("form_password_field")
                    .and_then(|value| value.as_str())
                    .unwrap_or("password"),
                timeout,
                active,
            )
        }
        "ssh" => ssh(host, port, username, password),
        "mysql" => mysql(host, port, username, password, timeout, inventory),
        "postgres" => postgres(host, port, username, password, timeout),
        "mssql" => mssql(
            host,
            port,
            username,
            password,
            timeout,
            request
                .get("mssql_ca_certificates")
                .and_then(Value::as_str)
                .unwrap_or(""),
            inventory,
        ),
        "smb" => smb(
            host,
            port,
            username,
            password,
            request
                .get("domain")
                .and_then(|value| value.as_str())
                .unwrap_or(""),
            timeout,
        ),
        "snmp" => snmp(host, port, password, timeout, inventory),
        "mqtt" => mqtt(host, port, username, password, timeout),
        "vnc" => vnc(host, port, password, timeout),
        _ => Err(AttemptError::Message(
            "Unsupported authentication protocol.".into(),
        )),
    }
}

fn text<'a>(request: &'a Value, key: &str) -> Result<&'a str, AttemptError> {
    request
        .get(key)
        .and_then(|value| value.as_str())
        .ok_or(AttemptError::Generic)
}

fn connect(host: &str, port: u16, timeout: Duration) -> Result<TcpStream, AttemptError> {
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|_| AttemptError::Generic)?
        .next()
        .ok_or(AttemptError::Generic)?;
    let stream =
        TcpStream::connect_timeout(&address, timeout).map_err(|_| AttemptError::Generic)?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|_| AttemptError::Generic)?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|_| AttemptError::Generic)?;
    Ok(stream)
}

fn recvall(stream: &mut impl Read, size: usize) -> Result<Vec<u8>, AttemptError> {
    let mut buffer = vec![0u8; size];
    stream
        .read_exact(&mut buffer)
        .map_err(|_| AttemptError::Generic)?;
    Ok(buffer)
}

fn tls_map(error: TlsError, certificate: &str, handshake: &str) -> AttemptError {
    match error {
        TlsError::Certificate | TlsError::CertificateVerification(_) | TlsError::TrustStore => {
            AttemptError::Message(certificate.into())
        }
        TlsError::Handshake => AttemptError::Message(handshake.into()),
        TlsError::Io(error) => {
            let _ = error.kind();
            AttemptError::Generic
        }
    }
}

fn which(names: &[&str]) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        for name in names {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn random_bytes(size: usize) -> Result<Vec<u8>, AttemptError> {
    let mut bytes = vec![0; size];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| {
            AttemptError::Message("Secure authentication randomness is unavailable.".into())
        })?;
    Ok(bytes)
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn run_bounded(mut child: Child, seconds: u64) -> io::Result<(std::process::Output, bool)> {
    fn drain(mut input: impl Read) -> io::Result<Vec<u8>> {
        let mut retained = Vec::new();
        let mut buffer = [0u8; 4096];
        loop {
            let size = input.read(&mut buffer)?;
            if size == 0 {
                return Ok(retained);
            }
            let keep = size.min(65536usize.saturating_sub(retained.len()));
            retained.extend_from_slice(&buffer[..keep]);
        }
    }
    let stdout = child
        .stdout
        .take()
        .map(|input| std::thread::spawn(move || drain(input)));
    let stderr = child
        .stderr
        .take()
        .map(|input| std::thread::spawn(move || drain(input)));
    let deadline = Instant::now() + Duration::from_secs(seconds);
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait()? {
            break (status, false);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            break (child.wait()?, true);
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let join =
        |reader: Option<std::thread::JoinHandle<io::Result<Vec<u8>>>>| -> io::Result<Vec<u8>> {
            reader.map_or_else(
                || Ok(Vec::new()),
                |r| {
                    r.join()
                        .map_err(|_| io::Error::other("Authentication output reader failed"))?
                },
            )
        };
    Ok((
        std::process::Output {
            status,
            stdout: join(stdout)?,
            stderr: join(stderr)?,
        },
        timed_out,
    ))
}

unsafe extern "C" {
    fn prctl(option: i32, ...) -> i32;
}

fn rdp(host: &str, port: u16, username: &str, password: &str) -> Result<bool, AttemptError> {
    let Some(executable) = which(&["xfreerdp3", "xfreerdp"]) else {
        return Err(AttemptError::Message(
            "RDP authentication requires xfreerdp3 or xfreerdp.".into(),
        ));
    };
    let help_child = Command::new(&executable)
        .arg("/help")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| AttemptError::Generic)?;
    let (help, help_timeout) = run_bounded(help_child, 2).map_err(|_| AttemptError::Generic)?;
    if help_timeout {
        return Err(AttemptError::Message(
            "RDP client capability check timed out.".into(),
        ));
    }
    let mut help_text = help.stdout;
    help_text.extend_from_slice(&help.stderr);
    let help_text = String::from_utf8_lossy(&help_text);
    if !help_text.contains("from-stdin") || !help_text.contains("auth-only") {
        return Err(AttemptError::Message(
            "Installed FreeRDP lacks verified stdin and authentication-only options.".into(),
        ));
    }
    let (domain, login) = username
        .split_once('\\')
        .map(|(domain, login)| (domain.to_owned(), login.to_owned()))
        .unwrap_or_else(|| (String::new(), username.to_owned()));
    let address = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    let mut command = Command::new(executable);
    command
        .args([
            format!("/v:{address}:{port}"),
            format!("/u:{login}"),
            format!("/d:{domain}"),
            "/from-stdin:force".into(),
            "+auth-only".into(),
            "/sec:nla".into(),
            "/cert:deny".into(),
            "/timeout:5000".into(),
            "/log-level:INFO".into(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(|| {
            prctl(1, 9usize, 0usize, 0usize, 0usize);
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|_| AttemptError::Generic)?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(format!("{password}\n").as_bytes());
    }
    let (output, timed_out) = run_bounded(child, 6).map_err(|_| AttemptError::Generic)?;
    let mut text = output.stdout;
    text.extend_from_slice(&output.stderr);
    let text = String::from_utf8_lossy(&text);
    rdp_result(output.status.success(), &text, timed_out)
}
fn rdp_result(successful_exit: bool, text: &str, timed_out: bool) -> Result<bool, AttemptError> {
    if successful_exit && text.contains("Authentication only, exit status 0") {
        return Ok(true);
    }
    if text.contains("ERRCONNECT_LOGON_FAILURE") || text.contains("STATUS_LOGON_FAILURE") {
        return Err(AttemptError::Rejected);
    }
    if timed_out {
        return Err(AttemptError::Message(
            "RDP authentication timed out.".into(),
        ));
    }
    Err(AttemptError::Message(
        "RDP authentication failed to complete (certificate trust, connection, NLA, or client compatibility).".into(),
    ))
}

fn ssh(host: &str, port: u16, username: &str, password: &str) -> Result<bool, AttemptError> {
    let Some(executable) = which(&["ssh"]) else {
        return Err(AttemptError::Message(
            "SSH authentication requires the ssh client.".into(),
        ));
    };
    let file = std::env::temp_dir().join(format!(
        "cumo-askpass-{}-{}",
        std::process::id(),
        hex_bytes(&random_bytes(4)?)
    ));
    let _remove;
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true).mode(0o600);
        let mut handle = options.open(&file).map_err(|_| AttemptError::Generic)?;
        _remove = RemoveFile(file.clone());
        handle
            .write_all(format!("{password}\n").as_bytes())
            .map_err(|_| AttemptError::Generic)?;
    }
    let log = file.with_extension("log");
    {
        use std::os::unix::fs::OpenOptionsExt;
        let _handle = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&log)
            .map_err(|_| AttemptError::Generic)?;
    }
    let _remove_log = RemoveFile(log.clone());
    let current = std::env::current_exe().map_err(|_| AttemptError::Generic)?;
    let mut command = Command::new(executable);
    command
        .arg("-E")
        .arg(&log)
        .args([
            "-F",
            "/dev/null",
            "-N",
            "-T",
            "-v",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "PermitLocalCommand=no",
            "-o",
            "ProxyCommand=none",
            "-o",
            "ProxyJump=none",
            "-o",
            "BatchMode=no",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "PreferredAuthentications=password",
            "-o",
            "NumberOfPasswordPrompts=1",
            "-o",
            "KbdInteractiveAuthentication=no",
            "-o",
            "PubkeyAuthentication=no",
            "-o",
            "IdentitiesOnly=yes",
            "-o",
            "GSSAPIAuthentication=no",
            "-o",
            "ConnectTimeout=5",
            "-p",
            &port.to_string(),
            "-l",
            username,
            "--",
            host,
        ])
        .env("LC_ALL", "C")
        .env("SSH_ASKPASS", &current)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("DISPLAY", "cumo")
        .env("CUMO_ASKPASS_FILE", &file)
        .env(
            "CUMO_ASKPASS_PROMPT",
            format!("{username}@{host}'s password: "),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    let child = command.spawn().map_err(|_| AttemptError::Generic)?;
    let (output, _) = run_bounded(child, 8).map_err(|_| AttemptError::Generic)?;
    let mut local_log = String::new();
    std::fs::File::open(&log)
        .map_err(|_| AttemptError::Generic)?
        .take(65536)
        .read_to_string(&mut local_log)
        .map_err(|_| AttemptError::Generic)?;
    if ssh_password_verified(&local_log, host) {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    if local_log.contains("Permission denied") || stderr.contains("Permission denied") {
        return Err(AttemptError::Rejected);
    }
    Err(AttemptError::Generic)
}

pub fn askpass_allowed(prompt: &str, expected: &str) -> bool {
    prompt == expected && prompt.ends_with("'s password: ") && !prompt.contains(['\r', '\n', '\0'])
}

fn ssh_password_verified(local_log: &str, host: &str) -> bool {
    let prefix = format!("Authenticated to {host} (");
    local_log
        .lines()
        .any(|line| line.starts_with(&prefix) && line.ends_with(r#" using "password"."#))
}

struct RemoveFile(PathBuf);
impl Drop for RemoveFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
trait FixtureStream: Read + Write {}
#[cfg(test)]
impl<T: Read + Write> FixtureStream for T {}

enum Io {
    #[cfg(test)]
    Fixture(Box<dyn FixtureStream>),
    Tcp(TcpStream),
    Tls(crate::tls::TlsStream),
    Tds(crate::tls::TdsTls),
}

impl Read for Io {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            #[cfg(test)]
            Self::Fixture(stream) => stream.read(buf),
            Self::Tcp(stream) => stream.read(buf),
            Self::Tls(stream) => stream.read(buf),
            Self::Tds(stream) => stream.read(buf),
        }
    }
}

impl Write for Io {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            #[cfg(test)]
            Self::Fixture(stream) => stream.write(buf),
            Self::Tcp(stream) => stream.write(buf),
            Self::Tls(stream) => stream.write(buf),
            Self::Tds(stream) => stream.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self {
            #[cfg(test)]
            Self::Fixture(stream) => stream.flush(),
            Self::Tcp(stream) => stream.flush(),
            Self::Tls(stream) => stream.flush(),
            Self::Tds(stream) => stream.flush(),
        }
    }
}

fn read_line(stream: &mut Io, line: &mut Vec<u8>) -> Result<(), AttemptError> {
    loop {
        let mut byte = [0u8; 1];
        if stream.read(&mut byte).map_err(|_| AttemptError::Generic)? == 0 {
            return Err(AttemptError::Generic);
        }
        line.push(byte[0]);
        if line.len() > 8192 {
            return Err(AttemptError::Generic);
        }
        if byte[0] == b'\n' {
            return Ok(());
        }
    }
}

fn smtp_read(stream: &mut Io) -> Result<String, AttemptError> {
    read_reply(stream, false)
}
fn ftp_read(stream: &mut Io) -> Result<String, AttemptError> {
    read_reply(stream, true)
}
fn read_reply(stream: &mut Io, ftp_multiline: bool) -> Result<String, AttemptError> {
    let mut all = String::new();
    let mut code = None;
    for _ in 0..64 {
        let mut line = Vec::new();
        read_line(stream, &mut line)?;
        if !line.ends_with(b"\r\n") {
            return Err(AttemptError::Generic);
        }
        let coded = line.len() >= 5
            && line[..3].iter().all(u8::is_ascii_digit)
            && matches!(line[3], b' ' | b'-');
        if !coded && (!ftp_multiline || code.is_none()) {
            return Err(AttemptError::Generic);
        }
        let done = if let Some(expected) = &code {
            if !ftp_multiline && (!coded || expected != &line[..3]) {
                return Err(AttemptError::Generic);
            }
            coded && expected == &line[..3] && line[3] == b' '
        } else {
            code = Some(line[..3].to_vec());
            line[3] == b' '
        };
        all.push_str(&String::from_utf8_lossy(&line));
        if all.len() > 65536 {
            return Err(AttemptError::Generic);
        }
        if done {
            return Ok(all);
        }
    }
    Err(AttemptError::Generic)
}

fn smtp_write(stream: &mut Io, text: &str) -> Result<(), AttemptError> {
    stream
        .write_all(text.as_bytes())
        .map_err(|_| AttemptError::Generic)
}

fn smtp(
    protocol: &str,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<bool, AttemptError> {
    let stream = connect(host, port, timeout)?;
    let mut stream = if protocol == "smtps" {
        Io::Tls(
            crate::tls::TlsStream::wrap_socket(stream, host, true, &[]).map_err(|error| {
                tls_map(
                    error,
                    "SMTP TLS certificate is not trusted.",
                    "SMTP TLS handshake could not be completed.",
                )
            })?,
        )
    } else {
        Io::Tcp(stream)
    };
    let greeting = smtp_read(&mut stream)?;
    if !greeting.starts_with("220") {
        return Err(AttemptError::Generic);
    }
    smtp_write(&mut stream, "EHLO cumo.invalid\r\n")?;
    let mut capabilities = smtp_read(&mut stream)?;
    if protocol == "smtp-starttls" {
        if !capabilities.to_ascii_uppercase().contains("STARTTLS") {
            return Err(AttemptError::Generic);
        }
        smtp_write(&mut stream, "STARTTLS\r\n")?;
        let ready = smtp_read(&mut stream)?;
        if !ready.starts_with("220") {
            return Err(AttemptError::Generic);
        }
        let Io::Tcp(plain) = stream else {
            return Err(AttemptError::Generic);
        };
        stream = Io::Tls(
            crate::tls::TlsStream::wrap_socket(plain, host, true, &[]).map_err(|error| {
                tls_map(
                    error,
                    "SMTP TLS certificate is not trusted.",
                    "SMTP TLS handshake could not be completed.",
                )
            })?,
        );
        smtp_write(&mut stream, "EHLO cumo.invalid\r\n")?;
        capabilities = smtp_read(&mut stream)?;
    }
    smtp_login(&mut stream, &capabilities, username, password)
}

fn smtp_login(
    stream: &mut Io,
    capabilities: &str,
    username: &str,
    password: &str,
) -> Result<bool, AttemptError> {
    let mut mechanisms = Vec::new();
    for line in capabilities.lines() {
        let upper = line.to_ascii_uppercase();
        if let Some(position) = upper.find("AUTH ") {
            mechanisms.extend(
                line[position + 5..]
                    .split_whitespace()
                    .map(|item| item.to_ascii_uppercase()),
            );
        }
    }
    if mechanisms.is_empty() {
        return Err(AttemptError::Generic);
    }
    for mechanism in ["CRAM-MD5", "PLAIN", "LOGIN"] {
        if mechanisms.iter().any(|item| item == mechanism) {
            return match mechanism {
                "CRAM-MD5" => smtp_cram(stream, username, password),
                "PLAIN" => smtp_plain(stream, username, password),
                _ => smtp_login_command(stream, username, password),
            };
        }
    }
    Err(AttemptError::Generic)
}

fn smtp_finish(reply: &str) -> Result<bool, AttemptError> {
    if reply.starts_with("235") {
        Ok(true)
    } else if reply.starts_with("535") || reply.starts_with("534") {
        Err(AttemptError::Rejected)
    } else {
        Err(AttemptError::Generic)
    }
}

fn smtp_plain(stream: &mut Io, username: &str, password: &str) -> Result<bool, AttemptError> {
    let mut token = vec![0];
    token.extend_from_slice(username.as_bytes());
    token.push(0);
    token.extend_from_slice(password.as_bytes());
    smtp_write(
        stream,
        &format!("AUTH PLAIN {}\r\n", digest::base64_encode(&token)),
    )?;
    let mut reply = smtp_read(stream)?;
    if reply.starts_with("334 ") {
        smtp_write(stream, &format!("{}\r\n", digest::base64_encode(&token)))?;
        reply = smtp_read(stream)?;
    }
    smtp_finish(&reply)
}

fn smtp_login_command(
    stream: &mut Io,
    username: &str,
    password: &str,
) -> Result<bool, AttemptError> {
    smtp_write(stream, "AUTH LOGIN\r\n")?;
    let challenge = smtp_read(stream)?;
    if !challenge.starts_with("334") {
        return Err(AttemptError::Generic);
    }
    smtp_write(
        stream,
        &format!("{}\r\n", digest::base64_encode(username.as_bytes())),
    )?;
    let challenge = smtp_read(stream)?;
    if !challenge.starts_with("334") {
        return smtp_finish(&challenge);
    }
    smtp_write(
        stream,
        &format!("{}\r\n", digest::base64_encode(password.as_bytes())),
    )?;
    smtp_finish(&smtp_read(stream)?)
}

fn smtp_cram(stream: &mut Io, username: &str, password: &str) -> Result<bool, AttemptError> {
    smtp_write(stream, "AUTH CRAM-MD5\r\n")?;
    let challenge = smtp_read(stream)?;
    if !challenge.starts_with("334") {
        return Err(AttemptError::Generic);
    }
    let encoded = challenge.split_whitespace().nth(1).unwrap_or("").trim();
    let Some(decoded) = digest::base64_decode(encoded) else {
        return Err(AttemptError::Generic);
    };
    let digest = hex_bytes(&digest::hmac_md5(password.as_bytes(), &decoded));
    let response = digest::base64_encode(format!("{username} {digest}").as_bytes());
    smtp_write(stream, &format!("{response}\r\n"))?;
    smtp_finish(&smtp_read(stream)?)
}

fn ftp(
    tls: bool,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<bool, AttemptError> {
    let socket = connect(host, port, timeout)?;
    let mut stream = if tls && port == 990 {
        Io::Tls(
            crate::tls::TlsStream::wrap_socket(socket, host, true, &[]).map_err(|e| {
                tls_map(
                    e,
                    "FTP TLS certificate is not trusted.",
                    "FTP TLS handshake could not be completed.",
                )
            })?,
        )
    } else {
        Io::Tcp(socket)
    };
    let banner = ftp_read(&mut stream)?;
    if !banner.starts_with("220") {
        return Err(AttemptError::Generic);
    }
    if tls && port != 990 {
        smtp_write(&mut stream, "AUTH TLS\r\n")?;
        let ready = ftp_read(&mut stream)?;
        if !ready.starts_with("234") {
            return Err(AttemptError::Generic);
        }
        let Io::Tcp(plain) = stream else {
            return Err(AttemptError::Generic);
        };
        stream = Io::Tls(
            crate::tls::TlsStream::wrap_socket(plain, host, true, &[]).map_err(|error| {
                tls_map(
                    error,
                    "FTP TLS certificate is not trusted.",
                    "FTP TLS handshake could not be completed.",
                )
            })?,
        );
    }
    ftp_login(&mut stream, username, password)
}
fn ftp_login(stream: &mut Io, username: &str, password: &str) -> Result<bool, AttemptError> {
    smtp_write(stream, &format!("USER {username}\r\n"))?;
    let user = ftp_read(stream)?;
    if user.starts_with("230") {
        return Err(AttemptError::Message(
            "FTP did not request the supplied password.".into(),
        ));
    }
    if !user.starts_with("331") {
        return if user.starts_with("530") {
            Err(AttemptError::Rejected)
        } else {
            Err(AttemptError::Generic)
        };
    }
    smtp_write(stream, &format!("PASS {password}\r\n"))?;
    let reply = ftp_read(stream)?;
    if reply.starts_with("230") {
        Ok(true)
    } else if reply.starts_with("530") {
        Err(AttemptError::Rejected)
    } else {
        Err(AttemptError::Generic)
    }
}

fn http(
    tls: bool,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    path: &str,
    timeout: Duration,
) -> Result<bool, AttemptError> {
    validate_http_path(path)?;
    http_authenticate(username, password, |basic| {
        http_exchange(tls, host, port, path, basic, timeout)
    })
}

fn validate_http_path(path: &str) -> Result<(), AttemptError> {
    if !path.starts_with('/')
        || path.starts_with("//")
        || path.len() > 2048
        || !path.bytes().all(|b| b.is_ascii_graphic())
        || path.contains("://")
    {
        return Err(AttemptError::Generic);
    }
    Ok(())
}

fn validate_form_field(name: &str) -> Result<(), AttemptError> {
    if name.is_empty()
        || name.len() > 64
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
    {
        return Err(AttemptError::Message(
            "HTTP form field names must be 1–64 ASCII letters, digits, '_' or '-'.".into(),
        ));
    }
    Ok(())
}

#[cfg(test)]
fn has_named_input(body: &str, field: &str) -> bool {
    crate::web::has_named_input(body, field)
}

#[cfg(test)]
fn form_encode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for byte in value.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            b' ' => out.push('+'),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn http_form(
    tls: bool,
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    path: &str,
    username_field: &str,
    password_field: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<bool, AttemptError> {
    validate_http_path(path)?;
    validate_form_field(username_field)?;
    validate_form_field(password_field)?;
    if username_field == password_field || !active() {
        return Err(AttemptError::Message(
            "HTTP form field scope is invalid or the attempt was cancelled.".into(),
        ));
    }
    // Resolve once for the whole login/control/verification sequence. Redirects
    // retain this endpoint; supplied secrets never leave through argv or a URL.
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|_| AttemptError::Generic)?
        .next()
        .ok_or(AttemptError::Generic)?;
    let endpoint = crate::native_wire::Endpoint {
        address,
        host,
        interface: "",
        tls,
    };
    match crate::web::verify_form_authentication(endpoint,path,username,password,username_field,password_field,timeout,active) {
        Ok(_) => Ok(true),
        Err(crate::web::FormAuthError::Rejected) => Err(AttemptError::Rejected),
        Err(crate::web::FormAuthError::Unverified) => Err(AttemptError::Message("HTTP form authentication did not independently verify protected-resource access within the supported bounded session profile.".into())),
    }
}

fn http_authenticate(
    username: &str,
    password: &str,
    mut exchange: impl FnMut(Option<&str>) -> Result<(u16, String), AttemptError>,
) -> Result<bool, AttemptError> {
    let (status, challenge) = exchange(None)?;
    if status != 401 || !has_basic_challenge(&challenge) {
        return Err(AttemptError::Message(
            "Resource did not issue an HTTP Basic authentication challenge.".into(),
        ));
    }
    let token = digest::base64_encode(format!("{username}:{password}").as_bytes());
    let (status, _) = exchange(Some(&token))?;
    match status {
        200..=299 => Ok(true),
        401 | 403 => Err(AttemptError::Rejected),
        _ => Err(AttemptError::Message(
            "HTTP Basic authentication did not return a conclusive authentication result.".into(),
        )),
    }
}

fn http_exchange(
    tls: bool,
    host: &str,
    port: u16,
    path: &str,
    basic: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String), AttemptError> {
    let stream = connect(host, port, timeout)?;
    let mut stream = if tls {
        Io::Tls(
            crate::tls::TlsStream::wrap_socket(stream, host, true, &[]).map_err(|error| {
                tls_map(
                    error,
                    "HTTPS certificate is not trusted.",
                    "HTTPS handshake could not be completed.",
                )
            })?,
        )
    } else {
        Io::Tcp(stream)
    };
    http_conversation(&mut stream, host, port, path, basic)
}
fn has_basic_challenge(value: &str) -> bool {
    let mut quoted = false;
    let mut escaped = false;
    let mut start = 0;
    for (index, ch) in value
        .char_indices()
        .chain(std::iter::once((value.len(), ',')))
    {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && ch == '\\' {
            escaped = true;
            continue;
        }
        if ch == '"' {
            quoted = !quoted;
        }
        if ch == ',' && !quoted {
            let item = value[start..index].trim();
            if item
                .split_whitespace()
                .next()
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case("basic"))
            {
                return true;
            }
            start = index + 1;
        }
    }
    false
}
fn http_conversation(
    stream: &mut Io,
    host: &str,
    port: u16,
    path: &str,
    basic: Option<&str>,
) -> Result<(u16, String), AttemptError> {
    let authority = format!("{}:{port}", crate::targets::authority(host));
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n");
    if let Some(token) = basic {
        request.push_str(&format!("Authorization: Basic {token}\r\n"));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|_| AttemptError::Generic)?;
    let mut buffer = Vec::new();
    while !buffer.ends_with(b"\r\n\r\n") {
        if buffer.len() >= 65536 {
            return Err(AttemptError::Generic);
        }
        let mut byte = [0];
        stream
            .read_exact(&mut byte)
            .map_err(|_| AttemptError::Generic)?;
        buffer.push(byte[0]);
    }
    let text = std::str::from_utf8(&buffer).map_err(|_| AttemptError::Generic)?;
    let mut lines = text.split("\r\n");
    let mut status_line = lines
        .next()
        .ok_or(AttemptError::Generic)?
        .split_whitespace();
    if !matches!(status_line.next(), Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err(AttemptError::Generic);
    }
    let code = status_line.next().ok_or(AttemptError::Generic)?;
    if code.len() != 3 {
        return Err(AttemptError::Generic);
    }
    let status = code.parse::<u16>().map_err(|_| AttemptError::Generic)?;
    if !(200..=599).contains(&status) {
        return Err(AttemptError::Generic);
    }
    let challenges = lines
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.eq_ignore_ascii_case("www-authenticate"))
        .map(|(_, value)| value.trim())
        .collect::<Vec<_>>()
        .join(", ");
    Ok((status, challenges))
}

fn mysql_native_token(password: &str, scramble: &[u8]) -> Vec<u8> {
    if password.is_empty() || scramble.len() < 20 {
        return Vec::new();
    }
    let stage1 = digest::sha1(password.as_bytes());
    let stage2 = digest::sha1(&stage1);
    let mut mixed_input = scramble[..20].to_vec();
    mixed_input.extend_from_slice(&stage2);
    digest::sha1(&mixed_input)
        .iter()
        .zip(stage1)
        .map(|(mixed, first)| first ^ mixed)
        .collect()
}

fn mysql_sha2_token(password: &str, scramble: &[u8]) -> Vec<u8> {
    if password.is_empty() || scramble.len() < 20 {
        return Vec::new();
    }
    let digest1 = digest::sha256(password.as_bytes());
    let digest2 = digest::sha256(&digest1);
    let mut mixed_input = digest2.to_vec();
    mixed_input.extend_from_slice(&scramble[..20]);
    digest::sha256(&mixed_input)
        .iter()
        .zip(digest1)
        .map(|(mixed, first)| first ^ mixed)
        .collect()
}

fn mysql_client_packet(username: &str, token: &[u8], plugin: &str) -> Vec<u8> {
    let caps: u32 =
        0x0000_0200 | 0x0000_8000 | 0x0008_0000 | 0x0020_0000 | 0x0000_0001 | 0x0000_2000;
    let mut packet = Vec::new();
    packet.extend_from_slice(&caps.to_le_bytes());
    packet.extend_from_slice(&16_777_216u32.to_le_bytes());
    packet.push(45);
    packet.extend_from_slice(&[0u8; 23]);
    packet.extend_from_slice(username.as_bytes());
    packet.push(0);
    packet.push(token.len() as u8);
    packet.extend_from_slice(token);
    packet.extend_from_slice(plugin.as_bytes());
    packet.push(0);
    packet
}

fn mysql_capabilities(payload: &[u8]) -> Option<u32> {
    if payload.first() != Some(&10) {
        return None;
    }
    let end = payload[1..].iter().position(|b| *b == 0)? + 2;
    let low = u16::from_le_bytes(payload.get(end + 13..end + 15)?.try_into().ok()?);
    let high = u16::from_le_bytes(payload.get(end + 18..end + 20)?.try_into().ok()?);
    Some(u32::from(low) | (u32::from(high) << 16))
}
fn mysql_handshake(payload: &[u8]) -> Option<(Vec<u8>, String)> {
    let capabilities = mysql_capabilities(payload)?;
    if capabilities & 0x8200 != 0x8200 {
        return None;
    }
    let start = payload[1..].iter().position(|b| *b == 0)? + 2;
    let auth_len = usize::from(*payload.get(start + 20)?);
    let second_start = start + 31;
    let second_len = if capabilities & 0x80000 != 0 {
        auth_len.saturating_sub(8).max(13)
    } else {
        13
    };
    if second_len > 256 {
        return None;
    }
    let mut scramble = payload.get(start + 4..start + 12)?.to_vec();
    scramble.extend_from_slice(payload.get(second_start..second_start + second_len)?);
    if scramble.len() < 20 {
        return None;
    }
    scramble.truncate(20);
    let plugin = if capabilities & 0x80000 != 0 {
        let bytes = payload.get(second_start + second_len..)?;
        let end = bytes.iter().position(|b| *b == 0)?;
        std::str::from_utf8(&bytes[..end]).ok()?.to_owned()
    } else {
        "mysql_native_password".into()
    };
    Some((scramble, plugin))
}

fn mysql_token(password: &str, scramble: &[u8], plugin: &str) -> Option<Vec<u8>> {
    if scramble.len() < 20 {
        return None;
    }
    match plugin {
        "mysql_native_password" => Some(mysql_native_token(password, scramble)),
        "caching_sha2_password" => Some(mysql_sha2_token(password, scramble)),
        _ => None,
    }
}

fn mysql_read(stream: &mut Io) -> Result<(u8, Vec<u8>), AttemptError> {
    let header = recvall(stream, 4)?;
    let length = u32::from_le_bytes([header[0], header[1], header[2], 0]) as usize;
    if length > 1_048_576 {
        return Err(AttemptError::Generic);
    }
    Ok((header[3], recvall(stream, length)?))
}

fn mysql_write(stream: &mut Io, sequence: u8, payload: &[u8]) -> Result<(), AttemptError> {
    let mut header = (payload.len() as u32).to_le_bytes()[..3].to_vec();
    header.push(sequence);
    header.extend_from_slice(payload);
    stream.write_all(&header).map_err(|_| AttemptError::Generic)
}

fn mysql(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
    inventory: Option<&mut InventoryContext<'_>>,
) -> Result<bool, AttemptError> {
    let deadline = Instant::now() + timeout;
    let plain = connect(host, port, timeout)?;
    let control = plain.try_clone().map_err(|_| AttemptError::Generic)?;
    let mut stream = Io::Tcp(plain);
    let (mut sequence, payload) = mysql_read(&mut stream)?;
    let mut secure = false;
    if mysql_capabilities(&payload).is_some_and(|caps| caps & 0x800 != 0) {
        let mut ssl_request = mysql_client_packet("", &[], "mysql_native_password")[..32].to_vec();
        let caps = u32::from_le_bytes(ssl_request[..4].try_into().unwrap()) | 0x800;
        ssl_request[..4].copy_from_slice(&caps.to_le_bytes());
        sequence = sequence.wrapping_add(1);
        mysql_write(&mut stream, sequence, &ssl_request)?;
        let Io::Tcp(plain) = stream else {
            return Err(AttemptError::Generic);
        };
        stream = Io::Tls(
            crate::tls::TlsStream::wrap_socket(plain, host, true, &[]).map_err(|e| {
                tls_map(
                    e,
                    "MySQL TLS certificate is not trusted.",
                    "MySQL TLS handshake could not be completed.",
                )
            })?,
        );
        secure = true;
    }
    let accepted = mysql_login(&mut stream, sequence, payload, username, password, secure)?;
    if accepted {
        let healthy = if let Some(context) = inventory {
            if context.secret_extraction {
                let (row, healthy) = crate::native_mysql_dump_hashes::run_on_session(
                    &mut stream,
                    &control,
                    password,
                    deadline,
                    context.active,
                );
                context.rows.push(row);
                healthy
            } else {
                if password.is_empty() {
                    context
                        .rows
                        .push(crate::native_mysql_session::empty_secret(secure));
                }
                let (rows, healthy) = crate::native_mysql_session::run(
                    &mut stream,
                    &control,
                    password,
                    deadline,
                    context.active,
                );
                context.rows.extend(rows);
                healthy
            }
        } else {
            true
        };
        if healthy && Instant::now() < deadline {
            // Cleanup cannot invalidate an already accepted authentication result.
            let _ = mysql_write(&mut stream, 0, &[0x01]);
        }
    }
    Ok(accepted)
}
fn mysql_login(
    stream: &mut Io,
    mut sequence: u8,
    payload: Vec<u8>,
    username: &str,
    password: &str,
    secure: bool,
) -> Result<bool, AttemptError> {
    let Some((mut scramble, mut plugin)) = mysql_handshake(&payload) else {
        let code = if payload.first() == Some(&0xFF) && payload.len() >= 3 {
            u16::from_le_bytes([payload[1], payload[2]])
        } else {
            0
        };
        if code == 3159 {
            return Err(AttemptError::Message(
                "MySQL server requires TLS before authentication.".into(),
            ));
        }
        return Err(AttemptError::Message(
            "MySQL handshake could not be completed.".into(),
        ));
    };
    let Some(mut token) = mysql_token(password, &scramble, &plugin) else {
        return Err(AttemptError::Message(
            "MySQL authentication plugin is not supported.".into(),
        ));
    };
    let mut login = mysql_client_packet(username, &token, &plugin);
    if secure {
        let caps = u32::from_le_bytes(login[..4].try_into().unwrap()) | 0x800;
        login[..4].copy_from_slice(&caps.to_le_bytes());
    }
    sequence = sequence.wrapping_add(1);
    mysql_write(stream, sequence, &login)?;
    for _ in 0..4 {
        let (next, payload) = mysql_read(stream)?;
        if next != sequence.wrapping_add(1) {
            return Err(AttemptError::Generic);
        }
        sequence = next;
        if payload.is_empty() {
            return Err(AttemptError::Message(
                "MySQL authentication could not be completed.".into(),
            ));
        }
        match payload[0] {
            0x00 if payload.len() >= 7 => {
                return Ok(true);
            }
            0xFF => {
                let code = if payload.len() >= 3 {
                    u16::from_le_bytes([payload[1], payload[2]])
                } else {
                    0
                };
                if code == 1045 {
                    return Err(AttemptError::Rejected);
                }
                if code == 3159 {
                    return Err(AttemptError::Message(
                        "MySQL server requires TLS before authentication.".into(),
                    ));
                }
                return Err(AttemptError::Message(format!(
                    "MySQL authentication could not be completed (error {code})."
                )));
            }
            0xFE => {
                let rest = &payload[1..];
                let split = rest
                    .iter()
                    .position(|byte| *byte == 0)
                    .unwrap_or(rest.len());
                plugin = String::from_utf8_lossy(&rest[..split]).into_owned();
                scramble = rest.get(split + 1..).unwrap_or(&[]).to_vec();
                scramble.truncate(20);
                token = mysql_token(password, &scramble, &plugin).ok_or_else(|| {
                    AttemptError::Message("MySQL authentication plugin is not supported.".into())
                })?;
                sequence = sequence.wrapping_add(1);
                mysql_write(stream, sequence, &token)?;
            }
            0x01 if payload.get(1) == Some(&0x03) => {}
            0x01 if payload.get(1) == Some(&0x04)
                && secure
                && plugin == "caching_sha2_password" =>
            {
                let mut clear = password.as_bytes().to_vec();
                clear.push(0);
                sequence = sequence.wrapping_add(1);
                mysql_write(stream, sequence, &clear)?;
            }
            0x01 if payload.get(1) == Some(&0x04) => {
                return Err(AttemptError::Message(
                    "MySQL requested a second authentication round that is not attempted.".into(),
                ));
            }
            _ => {
                return Err(AttemptError::Message(
                    "MySQL authentication could not be completed.".into(),
                ));
            }
        }
    }
    Err(AttemptError::Message(
        "MySQL authentication could not be completed.".into(),
    ))
}

fn postgres_md5(username: &str, password: &str, salt: &[u8]) -> Vec<u8> {
    let inner = hex_bytes(&digest::md5(format!("{password}{username}").as_bytes()));
    let mut mixed = inner.into_bytes();
    mixed.extend_from_slice(salt);
    let mut out = b"md5".to_vec();
    out.extend(hex_bytes(&digest::md5(&mixed)).into_bytes());
    out
}

fn scram_sha256(
    password: &str,
    salt: &[u8],
    iterations: u32,
    client_first: &str,
    server_first: &str,
    client_final_without_proof: &str,
) -> ([u8; 32], [u8; 32]) {
    let salted = digest::pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations);
    let client_key = digest::hmac_sha256(&salted, b"Client Key");
    let stored = digest::sha256(&client_key);
    let auth = format!("{client_first},{server_first},{client_final_without_proof}");
    let client_signature = digest::hmac_sha256(&stored, auth.as_bytes());
    let proof = std::array::from_fn(|index| client_key[index] ^ client_signature[index]);
    let server_key = digest::hmac_sha256(&salted, b"Server Key");
    let signature = digest::hmac_sha256(&server_key, auth.as_bytes());
    (proof, signature)
}

fn postgres(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<bool, AttemptError> {
    let mut plain = connect(host, port, timeout)?;
    plain
        .write_all(&{
            let mut bytes = Vec::new();
            bytes.extend_from_slice(&8u32.to_be_bytes());
            bytes.extend_from_slice(&80877103u32.to_be_bytes());
            bytes
        })
        .map_err(|_| AttemptError::Generic)?;
    let marker = recvall(&mut plain, 1)?;
    let mut stream = if marker[0] == b'S' {
        Io::Tls(
            crate::tls::TlsStream::wrap_socket(plain, host, true, &[]).map_err(|error| {
                tls_map(
                    error,
                    "PostgreSQL TLS certificate is not trusted.",
                    "PostgreSQL TLS handshake could not be completed.",
                )
            })?,
        )
    } else if marker[0] == b'N' {
        Io::Tcp(plain)
    } else {
        return Err(AttemptError::Message(
            "PostgreSQL server rejected the SSL request.".into(),
        ));
    };
    let nonce = digest::base64_encode(&random_bytes(18)?)
        .replace('+', "-")
        .replace('/', "_")
        .replace('=', "");
    postgres_login(&mut stream, username, password, &nonce)
}
fn postgres_login(
    stream: &mut Io,
    username: &str,
    password: &str,
    nonce: &str,
) -> Result<bool, AttemptError> {
    let user = username.as_bytes();
    let mut startup = b"user\x00".to_vec();
    startup.extend_from_slice(user);
    startup.extend_from_slice(b"\x00database\x00");
    startup.extend_from_slice(user);
    startup.extend_from_slice(b"\x00\x00");
    let mut packet = ((8 + startup.len()) as u32).to_be_bytes().to_vec();
    packet.extend_from_slice(&196608u32.to_be_bytes());
    packet.extend_from_slice(&startup);
    stream
        .write_all(&packet)
        .map_err(|_| AttemptError::Generic)?;
    // 0: initial; 1: password sent; 2: SASL first; 3: SASL proof; 4: server verified.
    let mut stage = 0;
    let escaped = username.replace('=', "=3D").replace(',', "=2C");
    let bare = format!("n={escaped},r={nonce}");
    let mut expect_signature = None;
    for _ in 0..12 {
        let (tag, body) = postgres_read(stream)?;
        if tag == b'R' {
            if body.len() < 4 {
                return Err(AttemptError::Generic);
            }
            let kind = u32::from_be_bytes(body[..4].try_into().unwrap());
            match kind {
                0 if body.len() == 4 => {
                    if !matches!(stage, 1 | 4) {
                        return Err(AttemptError::Message(
                            "PostgreSQL did not verify the supplied password or SCRAM signature."
                                .into(),
                        ));
                    }
                    let mut terminate = b"X".to_vec();
                    terminate.extend_from_slice(&4u32.to_be_bytes());
                    let _ = stream.write_all(&terminate);
                    return Ok(true);
                }
                3 if stage == 0 && body.len() == 4 => {
                    postgres_send(stream, &[password.as_bytes(), &[0]].concat())?;
                    stage = 1;
                }
                5 if stage == 0 && body.len() == 8 => {
                    stage = 1;
                    let mut payload = postgres_md5(username, password, &body[4..8]);
                    payload.push(0);
                    postgres_send(stream, &payload)?;
                }
                10 if stage == 0 => {
                    if !password.is_ascii() || password.bytes().any(|b| b.is_ascii_control()) {
                        return Err(AttemptError::Message(
                            "PostgreSQL SCRAM credentials requiring SASLprep are not supported."
                                .into(),
                        ));
                    }
                    stage = 2;
                    let mechanisms: Vec<&[u8]> = body[4..].split(|byte| *byte == 0).collect();
                    if !mechanisms.iter().any(|item| *item == b"SCRAM-SHA-256") {
                        return Err(AttemptError::Message(
                            "PostgreSQL SASL mechanism is not supported.".into(),
                        ));
                    }
                    let client_first = format!("n,,{bare}").into_bytes();
                    let mut payload = b"SCRAM-SHA-256\x00".to_vec();
                    payload.extend_from_slice(&(client_first.len() as u32).to_be_bytes());
                    payload.extend_from_slice(&client_first);
                    postgres_send(stream, &payload)?;
                }
                11 if stage == 2 => {
                    stage = 3;
                    let server_first =
                        std::str::from_utf8(&body[4..]).map_err(|_| AttemptError::Generic)?;
                    let mut iterations = None;
                    let mut salt = None;
                    let mut server_nonce = None;
                    for part in server_first.split(',') {
                        if let Some((key, value)) = part.split_once('=') {
                            match key {
                                "i" => iterations = value.parse().ok(),
                                "s" => salt = digest::base64_decode(value),
                                "r" => server_nonce = Some(value),
                                _ => {}
                            }
                        }
                    }
                    let (Some(iterations), Some(salt), Some(server_nonce)) =
                        (iterations, salt, server_nonce)
                    else {
                        return Err(AttemptError::Generic);
                    };
                    if !(1..=100_000).contains(&iterations)
                        || salt.len() > 1024
                        || !server_nonce.starts_with(nonce)
                        || server_nonce.len() <= nonce.len()
                    {
                        return Err(AttemptError::Message(
                            "PostgreSQL SCRAM parameters were rejected.".into(),
                        ));
                    }
                    let final_without = format!("c=biws,r={server_nonce}");
                    let (proof, signature) = scram_sha256(
                        password,
                        &salt,
                        iterations,
                        &bare,
                        server_first,
                        &final_without,
                    );
                    expect_signature = Some(signature);
                    postgres_send(
                        stream,
                        format!("{final_without},p={}", digest::base64_encode(&proof)).as_bytes(),
                    )?;
                }
                12 if stage == 3 => {
                    let server_final =
                        std::str::from_utf8(&body[4..]).map_err(|_| AttemptError::Generic)?;
                    let Some(encoded) = server_final.strip_prefix("v=") else {
                        return Err(AttemptError::Message(
                            "PostgreSQL SCRAM server signature did not match.".into(),
                        ));
                    };
                    let given = digest::base64_decode(encoded.split(',').next().unwrap_or(""))
                        .ok_or(AttemptError::Generic)?;
                    let Some(expected) = expect_signature.as_ref() else {
                        return Err(AttemptError::Message(
                            "PostgreSQL SCRAM server signature did not match.".into(),
                        ));
                    };
                    if given.len() != expected.len()
                        || given
                            .iter()
                            .zip(expected)
                            .fold(0u8, |diff, (left, right)| diff | (left ^ right))
                            != 0
                    {
                        return Err(AttemptError::Message(
                            "PostgreSQL SCRAM server signature did not match.".into(),
                        ));
                    }
                    stage = 4;
                }
                _ => {
                    return Err(AttemptError::Message(
                        "PostgreSQL authentication method is not supported.".into(),
                    ));
                }
            }
            continue;
        }
        if tag == b'E' {
            let state = postgres_sqlstate(&body);
            if state.starts_with("28") {
                return Err(AttemptError::Rejected);
            }
            return Err(AttemptError::Message(
                "PostgreSQL authentication could not be completed (server startup error).".into(),
            ));
        }
        if tag == b'Z' {
            return Err(AttemptError::Generic);
        }
    }
    Err(AttemptError::Message(
        "PostgreSQL authentication could not be completed.".into(),
    ))
}

fn postgres_read(stream: &mut Io) -> Result<(u8, Vec<u8>), AttemptError> {
    let header = recvall(stream, 5)?;
    let length = u32::from_be_bytes(header[1..5].try_into().unwrap()) as usize;
    if !(4..=65536).contains(&length) {
        return Err(AttemptError::Generic);
    }
    Ok((header[0], recvall(stream, length - 4)?))
}

fn postgres_send(stream: &mut Io, payload: &[u8]) -> Result<(), AttemptError> {
    let mut packet = vec![b'p'];
    packet.extend_from_slice(&((4 + payload.len()) as u32).to_be_bytes());
    packet.extend_from_slice(payload);
    stream.write_all(&packet).map_err(|_| AttemptError::Generic)
}

fn postgres_sqlstate(body: &[u8]) -> String {
    let mut index = 0;
    while index < body.len() {
        let kind = body[index];
        index += 1;
        let Some(end) = body[index..].iter().position(|byte| *byte == 0) else {
            break;
        };
        let value = &body[index..index + end];
        index += end + 1;
        if kind == b'C' {
            return if value.len() == 5
                && value
                    .iter()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
            {
                String::from_utf8_lossy(value).into_owned()
            } else {
                String::new()
            };
        }
    }
    String::new()
}

fn mssql_password(password: &str) -> Vec<u8> {
    password
        .encode_utf16()
        .flat_map(|unit| {
            let bytes = unit.to_le_bytes();
            bytes.map(|byte| {
                let mixed = byte ^ 0xA5;
                ((mixed & 0x0F) << 4) | ((mixed & 0xF0) >> 4)
            })
        })
        .collect()
}

fn mssql_login_packet(username: &str, password: &str, server: &str) -> Vec<u8> {
    let values = [
        ("host", "cumo"),
        ("user", username),
        ("password", password),
        ("app", "cumo"),
        ("server", server),
        ("library", "cumo"),
        ("database", "master"),
    ];
    let blobs: Vec<Vec<u8>> = values
        .iter()
        .map(|(name, value)| {
            if *name == "password" {
                mssql_password(value)
            } else {
                value
                    .encode_utf16()
                    .flat_map(|unit| unit.to_le_bytes())
                    .collect()
            }
        })
        .collect();
    let data_len: usize = blobs.iter().map(Vec::len).sum();
    let mut packet = vec![0u8; 94 + data_len];
    packet[4..8].copy_from_slice(&0x74000004u32.to_le_bytes());
    packet[8..12].copy_from_slice(&4096u32.to_le_bytes());
    packet[16..20].copy_from_slice(&(std::process::id()).to_le_bytes());
    packet[24] = 0xF0;
    packet[25] = 0x02;
    packet[32..36].copy_from_slice(&0x0000_0409u32.to_le_bytes());
    let mut offset = 94usize;
    let slots = [36, 40, 44, 48, 52, 60, 68];
    for ((slot, (_, value)), blob) in slots.into_iter().zip(values).zip(&blobs) {
        packet[slot..slot + 2].copy_from_slice(&(offset as u16).to_le_bytes());
        packet[slot + 2..slot + 4]
            .copy_from_slice(&(value.encode_utf16().count() as u16).to_le_bytes());
        packet[offset..offset + blob.len()].copy_from_slice(blob);
        offset += blob.len();
    }
    let length = packet.len() as u32;
    packet[..4].copy_from_slice(&length.to_le_bytes());
    packet
}

fn tds_packet(packet_type: u8, payload: &[u8]) -> Vec<u8> {
    let length = (8 + payload.len()) as u16;
    let mut packet = vec![packet_type, 0x01];
    packet.extend_from_slice(&length.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 1, 0]);
    packet.extend_from_slice(payload);
    packet
}

fn tds_encryption(payload: &[u8]) -> Option<u8> {
    let mut index = 0;
    let mut entries = Vec::new();
    let mut tokens = std::collections::BTreeSet::new();
    loop {
        let token = *payload.get(index)?;
        index += 1;
        if token == 0xff {
            break;
        }
        if entries.len() >= 16 || !tokens.insert(token) {
            return None;
        }
        let header = payload.get(index..index + 4)?;
        let offset = u16::from_be_bytes([header[0], header[1]]) as usize;
        let length = u16::from_be_bytes([header[2], header[3]]) as usize;
        entries.push((token, offset, length));
        index += 4;
    }
    let mut encryption = None;
    let mut spans = Vec::new();
    for (token, offset, length) in entries {
        let end = offset.checked_add(length)?;
        if offset < index
            || end > payload.len()
            || spans
                .iter()
                .any(|(start, stop)| offset < *stop && end > *start)
        {
            return None;
        }
        spans.push((offset, end));
        if token == 1 {
            if length != 1 {
                return None;
            }
            encryption = payload.get(offset).copied();
        }
    }
    encryption
}

fn classify_mssql(payload: &[u8]) -> &'static str {
    match crate::native_mssql_session::login(payload) {
        crate::native_mssql_session::Login::Accepted { .. } => "ok",
        crate::native_mssql_session::Login::Rejected => "denied",
        crate::native_mssql_session::Login::Invalid => "error",
    }
}

fn mssql_prelogin() -> Vec<u8> {
    let version = [0x10, 0, 0, 0, 0, 0];
    // Request full TLS; avoid the unsupported login-only encryption transition.
    let encryption = [0x01];
    let option_len = 11u16;
    let mut options = vec![0u8];
    options.extend_from_slice(&option_len.to_be_bytes());
    options.extend_from_slice(&6u16.to_be_bytes());
    options.push(1);
    options.extend_from_slice(&(option_len + 6).to_be_bytes());
    options.extend_from_slice(&1u16.to_be_bytes());
    options.push(0xFF);
    options.extend_from_slice(&version);
    options.extend_from_slice(&encryption);
    tds_packet(0x12, &options)
}
fn mssql_require_tls(response: &[u8]) -> Result<(), AttemptError> {
    if matches!(tds_encryption(response), Some(1 | 3)) {
        Ok(())
    } else {
        Err(AttemptError::Message(
            "MSSQL server did not agree to full TLS encryption; credentials were not sent.".into(),
        ))
    }
}

fn mssql(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
    ca_pem: &str,
    mut inventory: Option<&mut InventoryContext<'_>>,
) -> Result<bool, AttemptError> {
    if username.encode_utf16().count() > 128 || host.len() > 128 {
        return Err(AttemptError::Message("MSSQL login name or server name exceeds the supported LOGIN7 bound; no credentials sent.".into()));
    }
    if !ca_pem.is_empty() {
        crate::tls::validate_ca_certificates(ca_pem).map_err(|_| {
            AttemptError::Message("Invalid MSSQL CA certificates; no credentials sent.".into())
        })?;
    }
    let deadline = Instant::now() + timeout;
    let mut fallback = || true;
    let active = match inventory.as_mut() {
        Some(context) => &mut *context.active,
        None => &mut fallback,
    };
    if !active() {
        return Err(AttemptError::Generic);
    }
    let mut stream = connect(host, port, timeout)?;
    let control = stream.try_clone().map_err(|_| AttemptError::Generic)?;
    let response = {
        let mut io = crate::native_audit_io::Stream::new(&mut stream, &control, deadline, active);
        io.send(&mssql_prelogin())
            .map_err(|_| AttemptError::Generic)?;
        crate::native_mssql_session::message(&mut io, &mut 32768)
            .map_err(|_| AttemptError::Generic)?
    };
    mssql_require_tls(&response)?;
    let mut secured = Io::Tds(
        crate::tls::TdsTls::handshake(stream, host, ca_pem, deadline, active).map_err(|error| {
            tls_map(
                error,
                "MSSQL TLS certificate is not trusted.",
                "MSSQL TLS handshake could not be completed.",
            )
        })?,
    );
    let login_response = {
        let mut io = crate::native_audit_io::Stream::new(&mut secured, &control, deadline, active);
        io.send(&tds_packet(
            0x10,
            &mssql_login_packet(username, password, host),
        ))
        .map_err(|_| AttemptError::Generic)?;
        crate::native_mssql_session::message(&mut io, &mut 32768)
            .map_err(|_| AttemptError::Generic)?
    };
    match classify_mssql(&login_response) {
        "ok" => {}
        "denied" => return Err(AttemptError::Rejected),
        _ => {
            return Err(AttemptError::Message(
                "MSSQL login could not be completed.".into(),
            ));
        }
    }
    let supported = crate::native_mssql_session::login_supports_metadata(&login_response);
    if let Some(context) = inventory {
        if let Some(command) = context.execution_command {
            context
                .rows
                .push(crate::native_mssql_xp_cmdshell::run_on_session(
                    &mut secured,
                    &control,
                    password,
                    command,
                    deadline,
                    context.active,
                    supported,
                ));
        } else if context.secret_extraction {
            context
                .rows
                .push(crate::native_mssql_dump_hashes::run_on_session(
                    &mut secured,
                    &control,
                    password,
                    deadline,
                    context.active,
                    supported,
                ));
        } else {
            if password.is_empty() {
                context
                    .rows
                    .push(crate::native_mssql_session::empty_secret());
            }
            context.rows.extend(crate::native_mssql_session::run(
                &mut secured,
                &control,
                password,
                deadline,
                context.active,
                supported,
            ));
        }
    }
    Ok(true)
}

/// NTLM NT one-way function of a password (UTF-16LE, MD4).
pub(crate) fn nt_hash(password: &str) -> [u8; 16] {
    digest::md4(
        &password
            .encode_utf16()
            .flat_map(|unit| unit.to_le_bytes())
            .collect::<Vec<_>>(),
    )
}

fn ntlmv2_material(
    username: &str,
    nt_hash: &[u8; 16],
    domain: &str,
    server_challenge: &[u8],
    client_challenge: &[u8],
    timestamp: u64,
    target_info: &[u8],
) -> (Vec<u8>, Vec<u8>, [u8; 16]) {
    let identity = format!("{}{domain}", username.to_uppercase())
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect::<Vec<_>>();
    let response_key = digest::hmac_md5(nt_hash, &identity);
    let mut temp = vec![0x01, 0x01, 0, 0, 0, 0, 0, 0];
    temp.extend_from_slice(&timestamp.to_le_bytes());
    temp.extend_from_slice(client_challenge);
    temp.extend_from_slice(&[0, 0, 0, 0]);
    temp.extend_from_slice(target_info);
    temp.extend_from_slice(&[0, 0, 0, 0]);
    let mut proof_input = server_challenge.to_vec();
    proof_input.extend_from_slice(&temp);
    let proof = digest::hmac_md5(&response_key, &proof_input);
    let mut nt_response = proof.to_vec();
    nt_response.extend_from_slice(&temp);
    let mut lm_input = server_challenge.to_vec();
    lm_input.extend_from_slice(client_challenge);
    let mut lm_response = digest::hmac_md5(&response_key, &lm_input).to_vec();
    lm_response.extend_from_slice(client_challenge);
    let session_base = digest::hmac_md5(&response_key, &proof);
    (nt_response, lm_response, session_base)
}

fn rc4(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut state: Vec<u8> = (0..=255).collect();
    let mut mix = 0usize;
    for index in 0..256 {
        mix = (mix + usize::from(state[index]) + usize::from(key[index % key.len()])) & 255;
        state.swap(index, mix);
    }
    let (mut left, mut right) = (0usize, 0usize);
    data.iter()
        .map(|byte| {
            left = (left + 1) & 255;
            right = (right + usize::from(state[left])) & 255;
            state.swap(left, right);
            byte ^ state[(usize::from(state[left]) + usize::from(state[right])) & 255]
        })
        .collect()
}

const NTLM_FLAGS: u32 = 0xE288_8235;
const NTLM_VERSION: [u8; 8] = [10, 0, 0x61, 0x4A, 0, 0, 0, 15];

pub(crate) fn ntlm_type1() -> Vec<u8> {
    let mut message = vec![0u8; 40];
    message[..8].copy_from_slice(b"NTLMSSP\x00");
    message[8..12].copy_from_slice(&1u32.to_le_bytes());
    message[12..16].copy_from_slice(&NTLM_FLAGS.to_le_bytes());
    message[16..24].copy_from_slice(&[0, 0, 0, 0, 40, 0, 0, 0]);
    message[24..32].copy_from_slice(&[0, 0, 0, 0, 40, 0, 0, 0]);
    message[32..40].copy_from_slice(&NTLM_VERSION);
    message
}

fn ntlm_av(blob: &[u8]) -> Vec<(u16, Vec<u8>)> {
    let mut values = Vec::new();
    let mut index = 0;
    while index + 4 <= blob.len() {
        let kind = u16::from_le_bytes(blob[index..index + 2].try_into().unwrap());
        let length = u16::from_le_bytes(blob[index + 2..index + 4].try_into().unwrap()) as usize;
        index += 4;
        if kind == 0 {
            break;
        }
        let end = (index + length).min(blob.len());
        values.push((kind, blob[index..end].to_vec()));
        index = end;
    }
    values
}

#[allow(clippy::too_many_arguments)]
fn ntlm_type3(
    username: &str,
    domain: &str,
    workstation: &str,
    lm_response: &[u8],
    nt_response: &[u8],
    session_base: &[u8],
    negotiate: &[u8],
    challenge: &[u8],
    target_info: &[u8],
) -> Result<Vec<u8>, AttemptError> {
    ntlm_type3_with_key(
        username,
        domain,
        workstation,
        lm_response,
        nt_response,
        session_base,
        negotiate,
        challenge,
        target_info,
        NTLM_FLAGS,
    )
    .map(|(message, _)| message)
}
#[allow(clippy::too_many_arguments)]
fn ntlm_type3_with_key(
    username: &str,
    domain: &str,
    workstation: &str,
    lm_response: &[u8],
    nt_response: &[u8],
    session_base: &[u8],
    negotiate: &[u8],
    challenge: &[u8],
    target_info: &[u8],
    flags: u32,
) -> Result<(Vec<u8>, [u8; 16]), AttemptError> {
    let user = username
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect::<Vec<_>>();
    let domain_bytes = domain
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect::<Vec<_>>();
    let station = workstation
        .encode_utf16()
        .flat_map(|unit| unit.to_le_bytes())
        .collect::<Vec<_>>();
    let include_mic = ntlm_av(target_info).iter().any(|(kind, value)| {
        *kind == 7
            || *kind == 6
                && value.len() == 4
                && u32::from_le_bytes(value[..4].try_into().unwrap()) & 2 != 0
    });
    let exported: [u8; 16] = random_bytes(16)?
        .try_into()
        .map_err(|_| AttemptError::Generic)?;
    let encrypted = rc4(session_base, &exported);
    let header = if include_mic { 88 } else { 72 };
    let fields = [
        lm_response,
        nt_response,
        domain_bytes.as_slice(),
        user.as_slice(),
        station.as_slice(),
        encrypted.as_slice(),
    ];
    let mut message = vec![0u8; header + fields.iter().map(|field| field.len()).sum::<usize>()];
    message[..8].copy_from_slice(b"NTLMSSP\x00");
    message[8..12].copy_from_slice(&3u32.to_le_bytes());
    let mut offset = header;
    for (index, blob) in fields.iter().enumerate() {
        let slot = 12 + index * 8;
        message[slot..slot + 2].copy_from_slice(&(blob.len() as u16).to_le_bytes());
        message[slot + 2..slot + 4].copy_from_slice(&(blob.len() as u16).to_le_bytes());
        message[slot + 4..slot + 8].copy_from_slice(&(offset as u32).to_le_bytes());
        message[offset..offset + blob.len()].copy_from_slice(blob);
        offset += blob.len();
    }
    message[60..64].copy_from_slice(&flags.to_le_bytes());
    message[64..72].copy_from_slice(&NTLM_VERSION);
    if include_mic {
        let mut signed = negotiate.to_vec();
        signed.extend_from_slice(challenge);
        signed.extend_from_slice(&message);
        message[72..88].copy_from_slice(&digest::hmac_md5(&exported, &signed));
    }
    Ok((message, exported))
}

fn parse_ntlm_challenge(token: &[u8]) -> Option<(Vec<u8>, Vec<u8>, Vec<u8>)> {
    let start = token
        .windows(8)
        .position(|window| window == b"NTLMSSP\x00")?;
    if start + 32 > token.len() {
        return None;
    }
    let message = token[start..].to_vec();
    if u32::from_le_bytes(message[8..12].try_into().ok()?) != 2 {
        return None;
    }
    let challenge = message[24..32].to_vec();
    let mut info = Vec::new();
    if message.len() >= 48 {
        let length = u16::from_le_bytes(message[40..42].try_into().ok()?) as usize;
        let offset = u32::from_le_bytes(message[44..48].try_into().ok()?) as usize;
        if (1..=4096).contains(&length) && offset + length <= message.len() {
            info = message[offset..offset + length].to_vec();
        }
    }
    Some((message, challenge, info))
}

/// Fresh GUIDs and NTLM material never enter persisted inventory evidence.
pub(crate) fn smb_client_guid() -> Result<[u8; 16], crate::native_wire::Error> {
    random_bytes(16)
        .map_err(|_| crate::native_wire::Error::Crypto)?
        .try_into()
        .map_err(|_| crate::native_wire::Error::Crypto)
}
pub(crate) fn smb_ntlm_authenticate(
    username: &str,
    password: &str,
    domain: &str,
    type1: &[u8],
    security_token: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), crate::native_wire::Error> {
    if password.len() > 4096 {
        return Err(crate::native_wire::Error::InvalidResponse);
    }
    smb_ntlm_authenticate_with_hash(username, &nt_hash(password), domain, type1, security_token)
}

/// NTLMv2 response from an already derived NT hash: pass-the-hash sessions use
/// the same bounded message construction as password sessions.
pub(crate) fn smb_ntlm_authenticate_with_hash(
    username: &str,
    nt_hash: &[u8; 16],
    domain: &str,
    type1: &[u8],
    security_token: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), crate::native_wire::Error> {
    use crate::native_wire::Error;
    if username.is_empty()
        || username.len() > 256
        || domain.len() > 256
        || security_token.len() > 16384
        || type1 != ntlm_type1()
    {
        return Err(Error::InvalidResponse);
    }
    let (message, challenge, target_info) =
        parse_ntlm_challenge(security_token).ok_or(Error::InvalidResponse)?;
    if message.len() < 56 {
        return Err(Error::InvalidResponse);
    }
    let flags = u32::from_le_bytes(
        message[20..24]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    // This bounded session supports versioned NTLMv2 with key exchange. Other
    // profiles are rejected rather than guessing a signing key or server domain.
    const REQUIRED: u32 = 0x4288_0211;
    if flags & REQUIRED != REQUIRED || target_info.len() < 4 {
        return Err(Error::InvalidResponse);
    }
    for slot in [12, 40] {
        let length = u16::from_le_bytes([message[slot], message[slot + 1]]) as usize;
        let allocated = u16::from_le_bytes([message[slot + 2], message[slot + 3]]) as usize;
        let offset = u32::from_le_bytes(
            message[slot + 4..slot + 8]
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ) as usize;
        if length > allocated
            || (length > 0
                && (offset < 56
                    || offset
                        .checked_add(length)
                        .is_none_or(|end| end > message.len())))
        {
            return Err(Error::InvalidResponse);
        }
    }
    let mut position = 0usize;
    let mut timestamp = None;
    let mut kinds = std::collections::BTreeSet::new();
    loop {
        let h = target_info
            .get(position..position + 4)
            .ok_or(Error::InvalidResponse)?;
        let kind = u16::from_le_bytes([h[0], h[1]]);
        let length = u16::from_le_bytes([h[2], h[3]]) as usize;
        position += 4;
        if kind == 0 {
            if length != 0 || position != target_info.len() {
                return Err(Error::InvalidResponse);
            }
            break;
        }
        if !kinds.insert(kind) {
            return Err(Error::InvalidResponse);
        }
        let value = target_info
            .get(position..position + length)
            .ok_or(Error::InvalidResponse)?;
        if kind == 7 {
            if length != 8 {
                return Err(Error::InvalidResponse);
            }
            timestamp = Some(u64::from_le_bytes(
                value.try_into().map_err(|_| Error::InvalidResponse)?,
            ));
        }
        if kind == 6 && length != 4 {
            return Err(Error::InvalidResponse);
        }
        position += length;
    }
    let time = match timestamp {
        Some(time) => time,
        None => {
            let elapsed = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::Crypto)?;
            elapsed
                .as_secs()
                .checked_add(11644473600)
                .and_then(|seconds| seconds.checked_mul(10000000))
                .and_then(|ticks| ticks.checked_add(u64::from(elapsed.subsec_nanos() / 100)))
                .ok_or(Error::Crypto)?
        }
    };
    let client = random_bytes(8).map_err(|_| Error::Crypto)?;
    let (nt, mut lm, session_base) = ntlmv2_material(
        username,
        nt_hash,
        domain,
        &challenge,
        &client,
        time,
        &target_info,
    );
    if timestamp.is_some() {
        lm.fill(0);
    }
    ntlm_type3_with_key(
        username,
        domain,
        "CUMO",
        &lm,
        &nt,
        &session_base,
        type1,
        &message,
        &target_info,
        NTLM_FLAGS & flags,
    )
    .map_err(|_| Error::Crypto)
}

fn smb2_header(command: u16, message_id: u64, session_id: u64) -> Vec<u8> {
    let mut header = vec![0u8; 64];
    header[..4].copy_from_slice(b"\xfeSMB");
    header[4..6].copy_from_slice(&64u16.to_le_bytes());
    header[12..14].copy_from_slice(&command.to_le_bytes());
    header[14..16].copy_from_slice(&1u16.to_le_bytes());
    header[24..32].copy_from_slice(&message_id.to_le_bytes());
    header[40..48].copy_from_slice(&session_id.to_le_bytes());
    header
}

fn smb2_negotiate() -> Result<Vec<u8>, AttemptError> {
    let mut body = vec![0u8; 36];
    body[..2].copy_from_slice(&36u16.to_le_bytes());
    body[2..4].copy_from_slice(&2u16.to_le_bytes());
    body[4..6].copy_from_slice(&1u16.to_le_bytes());
    body[8..24].copy_from_slice(&random_bytes(16)?);
    body.extend_from_slice(&0x0202u16.to_le_bytes());
    body.extend_from_slice(&0x0210u16.to_le_bytes());
    Ok(body)
}

fn smb2_session(token: &[u8]) -> Vec<u8> {
    let mut body = vec![0u8; 24];
    body[..2].copy_from_slice(&25u16.to_le_bytes());
    body[3] = 1;
    let offset = 64 + 24u16;
    body[12..14].copy_from_slice(&offset.to_le_bytes());
    body[14..16].copy_from_slice(&(token.len() as u16).to_le_bytes());
    body.extend_from_slice(token);
    body
}

fn smb2_security_buffer(packet: &[u8]) -> Vec<u8> {
    if packet.len() < 72 {
        return Vec::new();
    }
    let offset = u16::from_le_bytes(packet[68..70].try_into().unwrap()) as usize;
    let length = u16::from_le_bytes(packet[70..72].try_into().unwrap()) as usize;
    packet.get(offset..offset + length).unwrap_or(&[]).to_vec()
}

fn netbios(payload: &[u8]) -> Vec<u8> {
    let mut packet = (payload.len() as u32).to_be_bytes().to_vec();
    packet.extend_from_slice(payload);
    packet
}

fn read_smb(stream: &mut impl Read) -> Result<Vec<u8>, AttemptError> {
    let length = u32::from_be_bytes(recvall(stream, 4)?.try_into().unwrap()) & 0x00FF_FFFF;
    if !(64..=1_048_576).contains(&length) {
        return Err(AttemptError::Generic);
    }
    recvall(stream, length as usize)
}

fn netbios_name(label: &str, suffix: u8) -> Vec<u8> {
    let mut padded = label.to_ascii_uppercase().into_bytes();
    padded.resize(15, b' ');
    padded.truncate(15);
    padded.push(suffix);
    let mut encoded = vec![32];
    for byte in padded {
        encoded.push(0x41 + (byte >> 4));
        encoded.push(0x41 + (byte & 0x0F));
    }
    encoded.push(0);
    encoded
}

fn filetime_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| {
            (duration.as_secs() + 11_644_473_600) * 10_000_000
                + u64::from(duration.subsec_nanos() / 100)
        })
        .unwrap_or(0)
}

fn smb(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    domain: &str,
    timeout: Duration,
) -> Result<bool, AttemptError> {
    if username.is_empty() && password.is_empty() {
        return Err(AttemptError::Message(
            "SMB anonymous authentication is not treated as a credential match.".into(),
        ));
    }
    let mut stream = Io::Tcp(connect(host, port, timeout)?);
    smb_login(&mut stream, port, username, password, domain)
}
fn smb_response(
    packet: &[u8],
    command: u16,
    message_id: u64,
    session: Option<u64>,
) -> Result<u32, AttemptError> {
    if packet.len() < 64
        || &packet[..4] != b"\xfeSMB"
        || packet[4..6] != 64u16.to_le_bytes()
        || packet[12..14] != command.to_le_bytes()
        || packet[24..32] != message_id.to_le_bytes()
        || packet[16] & 1 == 0
        || session.is_some_and(|id| packet[40..48] != id.to_le_bytes())
    {
        return Err(AttemptError::Generic);
    }
    let status = u32::from_le_bytes(packet[8..12].try_into().unwrap());
    if command == 1
        && matches!(status, 0 | 0xC000_0016)
        && (packet.len() < 72 || packet[64..66] != 9u16.to_le_bytes())
    {
        return Err(AttemptError::Generic);
    }
    Ok(u32::from_le_bytes(packet[8..12].try_into().unwrap()))
}
fn smb_login(
    stream: &mut Io,
    port: u16,
    username: &str,
    password: &str,
    domain: &str,
) -> Result<bool, AttemptError> {
    if port == 139 {
        let mut request = netbios_name("*SMBSERVER", 0x20);
        request.extend(netbios_name("CUMO", 0x00));
        let mut packet = vec![0x81, 0x00];
        packet.extend_from_slice(&(request.len() as u16).to_be_bytes());
        packet.extend_from_slice(&request);
        stream
            .write_all(&packet)
            .map_err(|_| AttemptError::Generic)?;
        let answer = recvall(stream, 4)?;
        if answer[0] != 0x82 {
            return Err(AttemptError::Message(
                "SMB port 139 did not accept a NetBIOS session.".into(),
            ));
        }
    }
    let negotiate = {
        let body = smb2_negotiate()?;
        let mut packet = smb2_header(0, 0, 0);
        packet.extend_from_slice(&body);
        packet
    };
    stream
        .write_all(&netbios(&negotiate))
        .map_err(|_| AttemptError::Generic)?;
    let response = read_smb(stream)?;
    if smb_response(&response, 0, 0, None)? != 0 {
        return Err(AttemptError::Message(
            "SMB server did not negotiate SMB2.".into(),
        ));
    }
    let type1 = ntlm_type1();
    let mut setup = smb2_header(1, 1, 0);
    setup.extend_from_slice(&smb2_session(&type1));
    stream
        .write_all(&netbios(&setup))
        .map_err(|_| AttemptError::Generic)?;
    let challenge_packet = read_smb(stream)?;
    let status = smb_response(&challenge_packet, 1, 1, None)?;
    if status != 0xC000_0016 {
        return Err(AttemptError::Message(
            "SMB authentication could not be completed.".into(),
        ));
    }
    let Some((challenge_message, server_challenge, target_info)) =
        parse_ntlm_challenge(&smb2_security_buffer(&challenge_packet))
    else {
        return Err(AttemptError::Message(
            "SMB authentication could not be completed.".into(),
        ));
    };
    let mut login = username.to_owned();
    let mut claimed = domain.to_owned();
    if let Some((domain, user)) = login.split_once('\\') {
        claimed = domain.to_owned();
        login = user.to_owned();
    }
    if claimed.is_empty()
        && let Some((_, value)) = ntlm_av(&target_info)
            .into_iter()
            .find(|(kind, _)| *kind == 2)
    {
        claimed = String::from_utf16_lossy(
            &value
                .chunks_exact(2)
                .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
                .collect::<Vec<_>>(),
        );
    }
    let client_challenge = random_bytes(8)?;
    let (nt_response, lm_response, session_base) = ntlmv2_material(
        &login,
        &nt_hash(password),
        &claimed,
        &server_challenge,
        &client_challenge,
        filetime_now(),
        &target_info,
    );
    let type3 = ntlm_type3(
        &login,
        &claimed,
        "CUMO",
        &lm_response,
        &nt_response,
        &session_base,
        &type1,
        &challenge_message,
        &target_info,
    )?;
    let session_id = u64::from_le_bytes(
        challenge_packet
            .get(40..48)
            .ok_or(AttemptError::Generic)?
            .try_into()
            .unwrap(),
    );
    let mut authenticate = smb2_header(1, 2, session_id);
    authenticate.extend_from_slice(&smb2_session(&type3));
    stream
        .write_all(&netbios(&authenticate))
        .map_err(|_| AttemptError::Generic)?;
    let result = read_smb(stream)?;
    let status = smb_response(&result, 1, 2, Some(session_id))?;
    if status == 0xC000_006D || status == 0xC000_006A {
        return Err(AttemptError::Rejected);
    }
    if status != 0 {
        return Err(AttemptError::Message(format!(
            "SMB authentication could not be completed (status 0x{status:08X})."
        )));
    }
    let flags = u16::from_le_bytes(
        result
            .get(66..68)
            .ok_or(AttemptError::Generic)?
            .try_into()
            .unwrap(),
    );
    if flags & 0x0003 != 0 {
        return Err(AttemptError::Message(
            "SMB accepted a guest or anonymous session, which is not a credential match.".into(),
        ));
    }
    if let Ok(accepted) = result
        .get(40..48)
        .ok_or(AttemptError::Generic)
        .map(|bytes| u64::from_le_bytes(bytes.try_into().unwrap()))
    {
        let mut logoff = smb2_header(2, 3, accepted);
        logoff.extend_from_slice(&4u16.to_le_bytes());
        logoff.extend_from_slice(&0u16.to_le_bytes());
        if stream.write_all(&netbios(&logoff)).is_ok() {
            let _ = read_smb(stream);
        }
    }
    Ok(true)
}

fn ber_length(length: usize) -> Vec<u8> {
    if length < 128 {
        return vec![length as u8];
    }
    let raw = length.to_be_bytes();
    let start = raw
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(raw.len() - 1);
    let raw = &raw[start..];
    let mut encoded = vec![0x80 | raw.len() as u8];
    encoded.extend_from_slice(raw);
    encoded
}

fn ber_integer(value: u64) -> Vec<u8> {
    let width = if value == 0 {
        1
    } else {
        ((u64::BITS - value.leading_zeros() + 8) / 8) as usize
    };
    let mut raw = value.to_be_bytes()[8 - width..].to_vec();
    if raw[0] & 0x80 != 0 {
        raw.insert(0, 0);
    }
    let mut encoded = vec![0x02];
    encoded.extend(ber_length(raw.len()));
    encoded.extend(raw);
    encoded
}

fn ber_string(value: &str) -> Vec<u8> {
    let mut encoded = vec![0x04];
    encoded.extend(ber_length(value.len()));
    encoded.extend_from_slice(value.as_bytes());
    encoded
}

fn ber_oid(oid: &str) -> Vec<u8> {
    let parts: Vec<u64> = oid
        .split('.')
        .filter_map(|part| part.parse().ok())
        .collect();
    let mut body = vec![(parts[0] * 40 + parts[1]) as u8];
    for mut part in parts.into_iter().skip(2) {
        let mut encoded = vec![(part & 0x7F) as u8];
        part >>= 7;
        while part > 0 {
            encoded.push(0x80 | (part & 0x7F) as u8);
            part >>= 7;
        }
        encoded.reverse();
        body.extend(encoded);
    }
    let mut encoded = vec![0x06];
    encoded.extend(ber_length(body.len()));
    encoded.extend(body);
    encoded
}

fn snmp_get(community: &str, request_id: u64) -> Vec<u8> {
    let oid = ber_oid("1.3.6.1.2.1.1.1.0");
    let mut varbind_body = oid;
    varbind_body.extend_from_slice(&[0x05, 0x00]);
    let mut varbind = vec![0x30];
    varbind.extend(ber_length(varbind_body.len()));
    varbind.extend(varbind_body);
    let mut varbinds = vec![0x30];
    varbinds.extend(ber_length(varbind.len()));
    varbinds.extend(varbind);
    let mut pdu_body = ber_integer(request_id);
    pdu_body.extend(ber_integer(0));
    pdu_body.extend(ber_integer(0));
    pdu_body.extend(varbinds);
    let mut pdu = vec![0xA0];
    pdu.extend(ber_length(pdu_body.len()));
    pdu.extend(pdu_body);
    let mut message = ber_integer(1);
    message.extend(ber_string(community));
    message.extend(pdu);
    let mut packet = vec![0x30];
    packet.extend(ber_length(message.len()));
    packet.extend(message);
    packet
}

fn ber_read(data: &[u8], offset: usize) -> Option<(u8, Vec<u8>, usize)> {
    let tag = *data.get(offset)?;
    let mut length = *data.get(offset + 1)? as usize;
    let mut cursor = offset + 2;
    if length & 0x80 != 0 {
        let count = length & 0x7F;
        if count == 0 || count > std::mem::size_of::<usize>() || cursor + count > data.len() {
            return None;
        }
        length = data[cursor..cursor + count]
            .iter()
            .fold(0usize, |value, byte| (value << 8) | usize::from(*byte));
        cursor += count;
    }
    if length > data.len().saturating_sub(cursor) {
        return None;
    }
    Some((tag, data[cursor..cursor + length].to_vec(), cursor + length))
}

fn snmp_response(packet: &[u8], request_id: u64, community: &str) -> bool {
    let Some((0x30, message, end)) = ber_read(packet, 0) else {
        return false;
    };
    if end != packet.len() {
        return false;
    }
    let Some((0x02, version, index)) = ber_read(&message, 0) else {
        return false;
    };
    if version != [1] {
        return false;
    }
    let Some((0x04, given, index)) = ber_read(&message, index) else {
        return false;
    };
    if given != community.as_bytes() {
        return false;
    }
    let Some((0xA2, pdu, end)) = ber_read(&message, index) else {
        return false;
    };
    if end != message.len() {
        return false;
    }
    let Some((0x02, id, index)) = ber_read(&pdu, 0) else {
        return false;
    };
    if id.is_empty()
        || id.len() > 8
        || id[0] & 0x80 != 0
        || id
            .iter()
            .fold(0u64, |value, byte| (value << 8) | u64::from(*byte))
            != request_id
    {
        return false;
    }
    let Some((0x02, error, index)) = ber_read(&pdu, index) else {
        return false;
    };
    if error != [0] {
        return false;
    }
    let Some((0x02, error_index, index)) = ber_read(&pdu, index) else {
        return false;
    };
    if error_index != [0] {
        return false;
    }
    let Some((0x30, bindings, end)) = ber_read(&pdu, index) else {
        return false;
    };
    if end != pdu.len() {
        return false;
    }
    let Some((0x30, binding, end)) = ber_read(&bindings, 0) else {
        return false;
    };
    if end != bindings.len() {
        return false;
    }
    let Some((0x06, oid, next)) = ber_read(&binding, 0) else {
        return false;
    };
    if oid != [43, 6, 1, 2, 1, 1, 1, 0] {
        return false;
    }
    let Some((0x04, _, end)) = ber_read(&binding, next) else {
        return false;
    };
    end == binding.len()
}

fn snmp(
    host: &str,
    port: u16,
    community: &str,
    timeout: Duration,
    inventory: Option<&mut InventoryContext<'_>>,
) -> Result<bool, AttemptError> {
    let deadline = Instant::now() + timeout;
    let address = (host, port)
        .to_socket_addrs()
        .map_err(|_| AttemptError::Generic)?
        .next()
        .ok_or(AttemptError::Generic)?;
    let bind = if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let socket = UdpSocket::bind(bind).map_err(|_| AttemptError::Generic)?;
    socket
        .set_read_timeout(Some(timeout))
        .map_err(|_| AttemptError::Generic)?;
    let random = random_bytes(2)?;
    let request_id = (u64::from(random[0]) << 8 | u64::from(random[1])) & 0x7fff;
    let request_id = request_id.max(1);
    let packet = snmp_get(community, request_id);
    socket.connect(address).map_err(|_| AttemptError::Generic)?;
    socket.send(&packet).map_err(|_| AttemptError::Generic)?;
    let mut buffer = [0u8; 2048];
    match socket.recv(&mut buffer) {
        Ok(size) if snmp_response(&buffer[..size], request_id, community) => {
            if let Some(context) = inventory {
                context.rows.extend(crate::native_snmp_inventory::run(
                    &socket,
                    community,
                    &buffer[..size],
                    request_id,
                    deadline,
                    context.active,
                ));
            }
            Ok(true)
        }
        Ok(_) => Err(AttemptError::Message(
            "SNMP response could not be authenticated.".into(),
        )),
        Err(error)
            if error.kind() == io::ErrorKind::TimedOut
                || error.kind() == io::ErrorKind::WouldBlock =>
        {
            Ok(false)
        }
        Err(_) => Err(AttemptError::Generic),
    }
}

fn mqtt_remaining(mut length: usize) -> Vec<u8> {
    let mut encoded = Vec::new();
    loop {
        let mut digit = (length % 128) as u8;
        length /= 128;
        if length > 0 {
            digit |= 0x80;
        }
        encoded.push(digit);
        if length == 0 {
            return encoded;
        }
    }
}

fn mqtt_utf8(value: &str) -> Vec<u8> {
    let mut encoded = (value.len() as u16).to_be_bytes().to_vec();
    encoded.extend_from_slice(value.as_bytes());
    encoded
}

fn mqtt_connect(username: &str, password: &str) -> Result<Vec<u8>, AttemptError> {
    mqtt_packet(Some((username, password)))
}
fn mqtt_packet(credentials: Option<(&str, &str)>) -> Result<Vec<u8>, AttemptError> {
    let mut payload = mqtt_utf8(&format!("cumo-{}", hex_bytes(&random_bytes(8)?)));
    if let Some((username, password)) = credentials {
        payload.extend(mqtt_utf8(username));
        payload.extend(mqtt_utf8(password));
    }
    let mut variable = b"\x00\x04MQTT".to_vec();
    variable.extend_from_slice(&[4, if credentials.is_some() { 0xc2 } else { 2 }, 0, 15]);
    variable.extend(payload);
    let mut packet = vec![0x10];
    packet.extend(mqtt_remaining(variable.len()));
    packet.extend(variable);
    Ok(packet)
}

fn mqtt(
    host: &str,
    port: u16,
    username: &str,
    password: &str,
    timeout: Duration,
) -> Result<bool, AttemptError> {
    mqtt_authenticate(
        |credentials| {
            let socket = connect(host, port, timeout)?;
            let mut stream = if port == 8883 {
                Io::Tls(
                    crate::tls::TlsStream::wrap_socket(socket, host, true, &[]).map_err(
                        |error| {
                            tls_map(
                                error,
                                "MQTT TLS certificate is not trusted.",
                                "MQTT TLS handshake could not be completed.",
                            )
                        },
                    )?,
                )
            } else {
                Io::Tcp(socket)
            };
            match credentials {
                Some((user, password)) => mqtt_login(&mut stream, user, password),
                None => mqtt_exchange(&mut stream, &mqtt_packet(None)?),
            }
        },
        username,
        password,
    )
}
fn mqtt_authenticate(
    mut exchange: impl FnMut(Option<(&str, &str)>) -> Result<bool, AttemptError>,
    username: &str,
    password: &str,
) -> Result<bool, AttemptError> {
    match exchange(None) {
        Ok(true) => return Err(AttemptError::Message(
            "MQTT broker accepts anonymous connections; supplied credentials were not verified."
                .into(),
        )),
        Ok(false) | Err(AttemptError::Rejected) => {}
        Err(error) => return Err(error),
    }
    exchange(Some((username, password)))
}

fn mqtt_login(stream: &mut Io, username: &str, password: &str) -> Result<bool, AttemptError> {
    mqtt_exchange(stream, &mqtt_connect(username, password)?)
}
fn mqtt_exchange(stream: &mut Io, packet: &[u8]) -> Result<bool, AttemptError> {
    stream
        .write_all(packet)
        .map_err(|_| AttemptError::Generic)?;
    if recvall(stream, 1)? != [0x20] {
        return Err(AttemptError::Message(
            "MQTT broker did not return a connection acknowledgement.".into(),
        ));
    }
    if recvall(stream, 1)? != [2] {
        return Err(AttemptError::Generic);
    }
    let ack = recvall(stream, 2)?;
    if ack[0] != 0 {
        return Err(AttemptError::Generic);
    }
    match ack[1] {
        0 => {
            let _ = stream.write_all(&[0xE0, 0x00]);
            Ok(true)
        }
        4 | 5 => Err(AttemptError::Rejected),
        code => Err(AttemptError::Message(format!(
            "MQTT broker refused the connection with return code {code}."
        ))),
    }
}

const IP: [u8; 64] = [
    58, 50, 42, 34, 26, 18, 10, 2, 60, 52, 44, 36, 28, 20, 12, 4, 62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8, 57, 49, 41, 33, 25, 17, 9, 1, 59, 51, 43, 35, 27, 19, 11, 3, 61,
    53, 45, 37, 29, 21, 13, 5, 63, 55, 47, 39, 31, 23, 15, 7,
];
const FP: [u8; 64] = [
    40, 8, 48, 16, 56, 24, 64, 32, 39, 7, 47, 15, 55, 23, 63, 31, 38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29, 36, 4, 44, 12, 52, 20, 60, 28, 35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26, 33, 1, 41, 9, 49, 17, 57, 25,
];
const EBOX: [u8; 48] = [
    32, 1, 2, 3, 4, 5, 4, 5, 6, 7, 8, 9, 8, 9, 10, 11, 12, 13, 12, 13, 14, 15, 16, 17, 16, 17, 18,
    19, 20, 21, 20, 21, 22, 23, 24, 25, 24, 25, 26, 27, 28, 29, 28, 29, 30, 31, 32, 1,
];
const PBOX: [u8; 32] = [
    16, 7, 20, 21, 29, 12, 28, 17, 1, 15, 23, 26, 5, 18, 31, 10, 2, 8, 24, 14, 32, 27, 3, 9, 19,
    13, 30, 6, 22, 11, 4, 25,
];
const PC1: [u8; 56] = [
    57, 49, 41, 33, 25, 17, 9, 1, 58, 50, 42, 34, 26, 18, 10, 2, 59, 51, 43, 35, 27, 19, 11, 3, 60,
    52, 44, 36, 63, 55, 47, 39, 31, 23, 15, 7, 62, 54, 46, 38, 30, 22, 14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
];
const PC2: [u8; 48] = [
    14, 17, 11, 24, 1, 5, 3, 28, 15, 6, 21, 10, 23, 19, 12, 4, 26, 8, 16, 7, 27, 20, 13, 2, 41, 52,
    31, 37, 47, 55, 30, 40, 51, 45, 33, 48, 44, 49, 39, 56, 34, 53, 46, 42, 50, 36, 29, 32,
];
const SHIFTS: [u32; 16] = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1];
const SBOX: [[u8; 64]; 8] = [
    [
        14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7, 0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12,
        11, 9, 5, 3, 8, 4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0, 15, 12, 8, 2, 4, 9,
        1, 7, 5, 11, 3, 14, 10, 0, 6, 13,
    ],
    [
        15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10, 3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1,
        10, 6, 9, 11, 5, 0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15, 13, 8, 10, 1, 3, 15,
        4, 2, 11, 6, 7, 12, 0, 5, 14, 9,
    ],
    [
        10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8, 13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5,
        14, 12, 11, 15, 1, 13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7, 1, 10, 13, 0, 6,
        9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12,
    ],
    [
        7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15, 13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2,
        12, 1, 10, 14, 9, 10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4, 3, 15, 0, 6, 10, 1,
        13, 8, 9, 4, 5, 11, 12, 7, 2, 14,
    ],
    [
        2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9, 14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15,
        10, 3, 9, 8, 6, 4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14, 11, 8, 12, 7, 1, 14,
        2, 13, 6, 15, 0, 9, 10, 4, 5, 3,
    ],
    [
        12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11, 10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13,
        14, 0, 11, 3, 8, 9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6, 4, 3, 2, 12, 9, 5,
        15, 10, 11, 14, 1, 7, 6, 0, 8, 13,
    ],
    [
        4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1, 13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5,
        12, 2, 15, 8, 6, 1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2, 6, 11, 13, 8, 1, 4,
        10, 7, 9, 5, 0, 15, 14, 2, 3, 12,
    ],
    [
        13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7, 1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6,
        11, 0, 14, 9, 2, 7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8, 2, 1, 14, 7, 4, 10,
        8, 13, 15, 12, 9, 0, 3, 5, 6, 11,
    ],
];

fn permute(block: u64, table: &[u8], bits: u32) -> u64 {
    let mut out = 0u64;
    for (pos, index) in table.iter().enumerate() {
        let bit = (block >> (bits - u32::from(*index))) & 1;
        out |= bit << (table.len() - 1 - pos);
    }
    out
}

#[allow(clippy::needless_range_loop)]
fn des_encrypt(block: u64, key: u64) -> u64 {
    let mut subkeys = Vec::new();
    let state = permute(key, &PC1, 64);
    let mut left = state >> 28;
    let mut right = state & ((1 << 28) - 1);
    for shift in SHIFTS {
        let mask = (1u64 << 28) - 1;
        left = ((left << shift) | (left >> (28 - shift))) & mask;
        right = ((right << shift) | (right >> (28 - shift))) & mask;
        subkeys.push(permute((left << 28) | right, &PC2, 56));
    }
    let state = permute(block, &IP, 64);
    let mut left = state >> 32;
    let mut right = state & 0xFFFF_FFFF;
    for subkey in subkeys {
        let mixed = permute(right, &EBOX, 32) ^ subkey;
        let mut substituted = 0u64;
        for sbox in 0..8 {
            let chunk = (mixed >> (42 - 6 * sbox)) & 0x3F;
            let row = ((chunk & 0x20) >> 4) | (chunk & 1);
            let col = (chunk >> 1) & 0xF;
            substituted = (substituted << 4) | u64::from(SBOX[sbox][(row * 16 + col) as usize]);
        }
        (left, right) = (right, left ^ permute(substituted, &PBOX, 32));
    }
    permute((right << 32) | left, &FP, 64)
}

fn vnc_response(password: &str, challenge: &[u8]) -> Vec<u8> {
    let mut key = [0u8; 8];
    for (index, byte) in password.as_bytes().iter().take(8).enumerate() {
        key[index] = byte.reverse_bits();
    }
    let key = u64::from_be_bytes(key);
    let mut out = Vec::new();
    for offset in [0, 8] {
        let block = u64::from_be_bytes(challenge[offset..offset + 8].try_into().unwrap());
        out.extend_from_slice(&des_encrypt(block, key).to_be_bytes());
    }
    out
}

fn vnc(host: &str, port: u16, password: &str, timeout: Duration) -> Result<bool, AttemptError> {
    let mut stream = Io::Tcp(connect(host, port, timeout)?);
    vnc_login(&mut stream, password)
}
fn vnc_login(stream: &mut Io, password: &str) -> Result<bool, AttemptError> {
    let version = recvall(stream, 12)?;
    if version != b"RFB 003.003\n" && version != b"RFB 003.007\n" && version != b"RFB 003.008\n" {
        return Err(AttemptError::Message(
            "VNC version is not supported.".into(),
        ));
    }
    stream
        .write_all(&version)
        .map_err(|_| AttemptError::Generic)?;
    if version == b"RFB 003.003\n" {
        let security = u32::from_be_bytes(recvall(stream, 4)?.try_into().unwrap());
        if security == 1 {
            return Err(AttemptError::Message(
                "VNC server does not require a password.".into(),
            ));
        }
        if security != 2 {
            return Err(AttemptError::Message(
                "VNC server did not offer classic password authentication.".into(),
            ));
        }
    } else {
        let count = recvall(stream, 1)?[0] as usize;
        let kinds = recvall(stream, count)?;
        if !kinds.contains(&2) {
            if kinds.contains(&1) {
                return Err(AttemptError::Message(
                    "VNC server does not require a password.".into(),
                ));
            }
            return Err(AttemptError::Message(
                "VNC server did not offer classic password authentication.".into(),
            ));
        }
        stream.write_all(&[2]).map_err(|_| AttemptError::Generic)?;
    }
    let challenge = recvall(stream, 16)?;
    stream
        .write_all(&vnc_response(password, &challenge))
        .map_err(|_| AttemptError::Generic)?;
    match u32::from_be_bytes(recvall(stream, 4)?.try_into().unwrap()) {
        0 => Ok(true),
        1 => Err(AttemptError::Rejected),
        _ => Err(AttemptError::Message(
            "VNC authentication could not be completed.".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn published_authentication_vectors() {
        let scramble = hex_literal("0102030405060708090a0b0c0d0e0f1011121314");
        assert_eq!(
            hex_bytes(&mysql_native_token("password", &scramble)),
            "c17d6009a5cb47e59f7483fcf05553bbbf7dd0d6"
        );
        assert!(mysql_native_token("", &scramble).is_empty());
        let packet = mysql_client_packet(
            "root",
            &mysql_native_token("password", &scramble),
            "mysql_native_password",
        );
        assert!(packet.windows(5).any(|window| window == b"root\x00"));
        assert!(
            packet
                .windows(21)
                .any(|window| window == b"mysql_native_password")
        );
        assert_eq!(
            postgres_md5("postgres", "secret", &[1, 2, 3, 4]),
            b"md5bb41a296aab6baccb36ff243a562abff"
        );
        let (proof, signature) = scram_sha256(
            "pencil",
            &digest::base64_decode("W22ZaJ0SNY7soEsUEjb6gQ==").unwrap(),
            4096,
            "n=user,r=rOprNGfwEbeRWgbNEkqO",
            "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096",
            "c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0",
        );
        assert_eq!(
            digest::base64_encode(&proof),
            "dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ="
        );
        assert_eq!(
            digest::base64_encode(&signature),
            "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4="
        );
        assert_eq!(mssql_password("a"), vec![0x4c, 0x5a]);
        let login = mssql_login_packet("sa", "Password", "db.example");
        assert_eq!(
            u32::from_le_bytes(login[..4].try_into().unwrap()) as usize,
            login.len()
        );
        assert!(!login.windows(16).any(|window| {
            window
                == "Password"
                    .encode_utf16()
                    .flat_map(|unit| unit.to_le_bytes())
                    .collect::<Vec<_>>()
                    .as_slice()
        }));
        let target =
            hex_literal("02000c0044006f006d00610069006e0001000c0053006500720076006500720000000000");
        let (nt_response, _, _) = ntlmv2_material(
            "User",
            &nt_hash("Password"),
            "Domain",
            &hex_literal("0123456789abcdef"),
            &hex_literal("aaaaaaaaaaaaaaaa"),
            0,
            &target,
        );
        assert_eq!(
            hex_bytes(&nt_response[..16]),
            "68cd0ab851e51c96aabc927bebef6a1c"
        );
        assert_eq!(smb2_header(0, 0, 0).len(), 64);
        assert_eq!(ntlm_type1().len(), 40);
        let mut session = smb2_header(1, 2, 0x1122334455667788);
        session.extend_from_slice(&smb2_session(b"NTLMSSP\x00"));
        assert_eq!(
            u64::from_le_bytes(session[40..48].try_into().unwrap()),
            0x1122334455667788
        );
        assert_eq!(u64::from_le_bytes(session[80..88].try_into().unwrap()), 0);
        let community = snmp_get("public", 7);
        assert!(community.windows(6).any(|window| window == b"public"));
        assert!(!snmp_response(&community, 7, "public"));
        let connect = mqtt_connect("guest", "guest").unwrap();
        assert_eq!(connect[0], 0x10);
        assert!(connect.windows(6).any(|window| window == b"\x00\x04MQTT"));
        assert!(connect.windows(7).any(|window| window == b"\x00\x05guest"));
        assert_eq!(
            hex_bytes(&des_encrypt(0x0123_4567_89AB_CDEF, 0x1334_5779_9BBC_DFF1).to_be_bytes()),
            "85e813540f0ab405"
        );
        assert_eq!(
            hex_bytes(&vnc_response("password", &(0..16).collect::<Vec<_>>())),
            "b866924125c8eebb9debc1db61c538e2"
        );
    }

    fn hex_literal(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn http_basic_fixture_and_closed_ports_do_not_echo_secrets() {
        use std::io::{BufRead, BufReader};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().take(8) {
                let Ok(mut stream) = stream else { continue };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut request = String::new();
                while let Ok(size) = reader.read_line(&mut request) {
                    if size <= 2 {
                        break;
                    }
                }
                let body = if request.starts_with("GET /public ")
                    || request.contains("Authorization: Basic dGVzdGVyOnByb3ZpZGVk")
                {
                    "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                } else {
                    "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"fixture\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                };
                let _ = stream.write_all(body.as_bytes());
            }
        });
        let request = serde_json::json!({"protocol":"http-basic","host":"127.0.0.1","port":port,"username":"tester","password":"provided"});
        assert!(perform(&request).unwrap());
        let wrong = serde_json::json!({"protocol":"http-basic","host":"127.0.0.1","port":port,"username":"tester","password":"wrong-secret"});
        assert!(!perform(&wrong).unwrap());
        let public = serde_json::json!({"protocol":"http-basic","host":"127.0.0.1","port":port,"username":"tester","password":"provided","path":"/public"});
        let error = perform(&public).unwrap_err();
        assert!(error.contains("challenge"));
        assert!(!error.contains("provided"));
        let closed = TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        for protocol in ["mysql", "postgres", "mssql", "smb", "mqtt", "vnc"] {
            let result = perform(&serde_json::json!({
                "protocol": protocol, "host": "127.0.0.1", "port": closed_port,
                "username": "audit", "password": "audit-secret", "domain": ""
            }));
            assert_ne!(result.as_ref().ok(), Some(&true));
            if let Err(error) = result {
                assert!(!error.contains("audit-secret"));
            }
        }
    }

    #[test]
    fn http_form_fixture_accepts_only_a_verified_protected_session() {
        use crate::web::auth_test_fixture::{Fixture, Mode};
        let fixture = Fixture::new(Mode::Verified, false);
        let accepted = serde_json::json!({"protocol":"http-form","host":"127.0.0.1","port":fixture.address.port(),"username":"tester","password":"provided","path":"/login"});
        assert!(perform(&accepted).unwrap());
        let mut rejected = accepted.clone();
        rejected["password"] = serde_json::json!("wrong-secret");
        assert!(!perform(&rejected).unwrap());
        assert_eq!(form_encode("a b"), "a+b");
        assert!(validate_form_field("user_name").is_ok());
        assert!(validate_form_field("").is_err());
        assert!(has_named_input("<input name = 'password'>", "password"));
        assert!(!has_named_input("<!--<input name=password>-->", "password"));
        assert!(!has_named_input(
            "<div data-name=password></div>",
            "password"
        ));
    }

    #[test]
    fn http_form_fixture_rejects_200_login_rerender_and_inconclusive_responses() {
        use crate::web::auth_test_fixture::{Fixture, Mode};
        for mode in [
            Mode::AnonymousCookie,
            Mode::JsonFailure,
            Mode::PublicRedirect,
            Mode::Truncated,
            Mode::Compressed,
            Mode::DuplicateLength,
            Mode::Oversize,
        ] {
            let fixture = Fixture::new(mode, false);
            let request = serde_json::json!({"protocol":"http-form","host":"127.0.0.1","port":fixture.address.port(),"username":"tester","password":"provided","path":"/login"});
            let result = perform(&request);
            assert_ne!(result.as_ref().ok(), Some(&true));
            if let Err(error) = result {
                assert!(!error.contains("provided"));
                assert!(!error.contains("wrong-secret"));
            }
        }
    }
}

#[cfg(test)]
#[path = "auth_protocol_tests.rs"]
mod protocol_tests;

#[cfg(test)]
#[path = "smb_inventory_ntlm_tests.rs"]
mod smb_inventory_ntlm_tests;
