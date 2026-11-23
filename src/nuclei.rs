// SPDX-License-Identifier: AGPL-3.0-only
//! Managed Nuclei processes, template lifecycle and evidence-only JSONL ingestion.
use crate::{
    model::{Finding, FindingEvent, Task},
    scanner::SharedStore,
    store::now,
    targets::Target,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::os::unix::{
    fs::{OpenOptionsExt, PermissionsExt},
    process::CommandExt,
};
static TEMPLATE_USE: std::sync::RwLock<()> = std::sync::RwLock::new(());
use std::{
    collections::BTreeSet,
    fs,
    io::{BufRead, BufReader},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub enabled: bool,
    pub binary_path: String,
    pub templates_path: String,
    pub extra_template_paths: Vec<String>,
    pub repositories: Vec<String>,
    pub rate_limit: u32,
    pub concurrency: u32,
    /// Hosts processed in parallel per template (`-bs`).
    pub bulk_size: u32,
    pub timeout_seconds: u32,
    /// Template request retries (`-retries`). Zero is faster; one is more reliable.
    pub retries: u32,
    /// Skip a host after this many consecutive errors (`-mhe`).
    pub max_host_errors: u32,
    pub max_minutes: u32,
    pub headless: bool,
    pub fuzzing: bool,
    pub oast: bool,
    /// Required HTTPS Interactsh/OAST server when `oast` is enabled (never the public default).
    #[serde(default)]
    pub interactsh_server: String,
    /// Lowest template severity retained (`info` keeps Nuclei's full severity set).
    #[serde(default = "default_minimum_severity")]
    pub minimum_severity: String,
    pub allow_unsigned: bool,
}
fn default_minimum_severity() -> String {
    "info".into()
}
impl Default for Config {
    fn default() -> Self {
        // Balanced defaults: faster than the original conservative set, without
        // enabling OAST, unsigned templates, DAST or headless.
        Self {
            enabled: true,
            binary_path: "/usr/local/cumo/nuclei/nuclei".into(),
            templates_path: "/usr/local/cumo/nuclei/templates".into(),
            extra_template_paths: vec![],
            repositories: vec![],
            rate_limit: 100,
            concurrency: 25,
            bulk_size: 25,
            timeout_seconds: 7,
            retries: 1,
            max_host_errors: 15,
            max_minutes: 60,
            headless: false,
            fuzzing: false,
            oast: false,
            interactsh_server: String::new(),
            minimum_severity: default_minimum_severity(),
            allow_unsigned: false,
        }
    }
}
fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 5,
        "high" => 4,
        "medium" => 3,
        "low" => 2,
        "info" | "unknown" => 1,
        _ => 0,
    }
}
fn severity_cli_list(minimum: &str) -> &'static str {
    match minimum {
        "critical" => "critical",
        "high" => "critical,high",
        "medium" => "critical,high,medium",
        "low" => "critical,high,medium,low",
        _ => "critical,high,medium,low,info",
    }
}
fn validate_interactsh_server(server: &str) -> Result<(), String> {
    if server.is_empty() {
        return Ok(());
    }
    if server.len() > 512 {
        return Err("Interactsh server URL must be at most 512 characters".into());
    }
    let lower = server.to_ascii_lowercase();
    if !(lower.starts_with("https://") || lower.starts_with("http://")) {
        return Err("Interactsh server must use http:// or https://".into());
    }
    if server.chars().any(char::is_control) || server.contains(' ') {
        return Err("Interactsh server URL is invalid".into());
    }
    let host = server
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(server)
        .split('/')
        .next()
        .unwrap_or("");
    if host.is_empty() || host.starts_with(':') || host.contains('@') {
        return Err("Interactsh server URL must not include credentials".into());
    }
    Ok(())
}
fn path_valid(value: &str) -> bool {
    let p = Path::new(value);
    p.is_absolute()
        && p.components().count() >= 3
        && value.len() <= 4096
        && !value.chars().any(char::is_control)
        && !p
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        && !value.contains(',')
}
fn repository_slug(url: &str) -> Result<String, String> {
    let path = url
        .strip_prefix("https://github.com/")
        .ok_or("Nuclei repositories must be public HTTPS GitHub URLs")?
        .trim_end_matches('/')
        .trim_end_matches(".git");
    let parts: Vec<_> = path.split('/').collect();
    if parts.len() != 2
        || parts.iter().any(|p| {
            p.is_empty()
                || *p == "."
                || *p == ".."
                || !p
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        })
    {
        return Err(
            "Use a GitHub owner/repository URL without credentials, query or fragment".into(),
        );
    }
    Ok(format!("{}--{}", parts[0], parts[1]))
}
pub fn validate(config: &Config) -> Result<(), String> {
    if !path_valid(&config.binary_path)
        || !path_valid(&config.templates_path)
        || config.extra_template_paths.len() > 20
        || config.extra_template_paths.iter().any(|p| !path_valid(p))
    {
        return Err(
            "Nuclei paths must be absolute; at most 20 additional template paths are supported"
                .into(),
        );
    }
    if config.repositories.len() > 20 {
        return Err("Select at most 20 public template repositories".into());
    }
    let mut seen = BTreeSet::new();
    for repo in &config.repositories {
        if !seen.insert(repository_slug(repo)?.to_lowercase()) {
            return Err("Duplicate Nuclei template repository".into());
        }
    }
    if !(1..=500).contains(&config.rate_limit)
        || !(1..=50).contains(&config.concurrency)
        || !(1..=50).contains(&config.bulk_size)
        || !(1..=60).contains(&config.timeout_seconds)
        || config.retries > 2
        || !(1..=50).contains(&config.max_host_errors)
        || !(1..=1440).contains(&config.max_minutes)
    {
        return Err(
            "Nuclei limits: 1–500 requests/s, 1–50 workers, 1–50 bulk size, 1–60 s request timeout, 0–2 retries, 1–50 host errors, 1–1440 minutes per task"
                .into(),
        );
    }
    if !["info", "low", "medium", "high", "critical"].contains(&config.minimum_severity.as_str()) {
        return Err("Nuclei minimum severity must be info, low, medium, high, or critical".into());
    }
    validate_interactsh_server(&config.interactsh_server)?;
    if config.oast {
        if config.interactsh_server.is_empty() {
            return Err(
                "OAST requires an explicit Interactsh server URL; the public Interactsh service is not used"
                    .into(),
            );
        }
    } else if !config.interactsh_server.is_empty() {
        return Err("Interactsh server is only used when OAST is enabled".into());
    }
    Ok(())
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub status: String,
    pub targets: usize,
    pub catalog_updated_at: Option<u64>,
    pub matches: usize,
    pub requests: u64,
    pub errors: u64,
    pub diagnostics: u64,
    pub templates: u64,
    pub percent: u64,
    pub rejected_records: usize,
    pub started_at: Option<u64>,
    pub finished_at: Option<u64>,
    pub error: Option<String>,
    /// Most recently matched template id (live progress; not proof of current execution).
    #[serde(default)]
    pub last_template_id: Option<String>,
    /// Host:port URL host from the last match line, when available.
    #[serde(default)]
    pub last_matched_host: Option<String>,
}
pub fn validate_report(report: &Report) -> Result<(), String> {
    if !matches!(
        report.status.as_str(),
        "" | "queued"
            | "running"
            | "completed"
            | "partial"
            | "failed"
            | "stopped"
            | "interrupted"
            | "no_web_targets"
    ) || report.percent > 100
        || report.matches > 10000
        || report.error.as_ref().is_some_and(|e| e.len() > 8192)
        || report
            .last_template_id
            .as_ref()
            .is_some_and(|id| id.len() > 200)
        || report
            .last_matched_host
            .as_ref()
            .is_some_and(|host| host.len() > 512)
    {
        return Err("Invalid Nuclei scan report".into());
    }
    Ok(())
}
#[derive(Clone, Default, Serialize)]
pub struct UpdateStatus {
    pub running: bool,
    pub phase: String,
    pub last_success: Option<u64>,
    pub error: Option<String>,
    pub log: Vec<String>,
}
#[derive(Clone, Default)]
pub struct Runtime(Arc<Mutex<UpdateStatus>>);
impl Runtime {
    pub fn status(&self) -> Result<UpdateStatus, String> {
        self.0
            .lock()
            .map(|s| s.clone())
            .map_err(|_| "Nuclei update lock failed".into())
    }
    pub fn running(&self) -> bool {
        self.0.lock().map_or(true, |s| s.running)
    }
    fn log(&self, message: &str) {
        if let Ok(mut s) = self.0.lock() {
            s.phase = message.into();
            s.log.push(format!("{} · {message}", now()));
            if s.log.len() > 100 {
                s.log.remove(0);
            }
        }
    }
    pub fn start(&self, config: Config) -> Result<(), String> {
        validate(&config)?;
        {
            let mut s = self.0.lock().map_err(|_| "Nuclei update lock failed")?;
            if s.running {
                return Err("A Nuclei template update is already running".into());
            }
            s.running = true;
            s.error = None;
            s.log.clear();
        }
        let runtime = self.clone();
        if let Err(error) = thread::Builder::new()
            .name("nuclei-template-update".into())
            .spawn(move || {
                let result = update_templates(&config, &runtime);
                if let Ok(mut s) = runtime.0.lock() {
                    s.running = false;
                    match result {
                        Ok(()) => {
                            s.phase = "Templates updated".into();
                            s.last_success = Some(now());
                        }
                        Err(e) => {
                            s.phase = "Template update failed".into();
                            s.error = Some(e);
                        }
                    }
                }
            })
        {
            self.0
                .lock()
                .map_err(|_| "Nuclei update lock failed")?
                .running = false;
            return Err(format!("Start Nuclei updater: {error}"));
        }
        Ok(())
    }
}
struct Scratch(PathBuf);
impl Scratch {
    fn new(parent: &Path) -> Result<Self, String> {
        static SEQUENCE: AtomicU64 = AtomicU64::new(0);
        use std::os::unix::fs::DirBuilderExt;
        for _ in 0..10 {
            let path = parent.join(format!(
                ".cumo-nuclei-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            match fs::DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(format!("Create Nuclei temporary directory: {e}")),
            }
        }
        Err("Cannot allocate Nuclei temporary directory".into())
    }
    fn write(&self, name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
        use std::io::Write;
        let path = self.0.join(name);
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .and_then(|mut f| f.write_all(bytes))
            .map_err(|e| format!("Write Nuclei input: {e}"))?;
        Ok(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("Remove Nuclei temporary directory: {e}");
        }
    }
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Control {
    Run,
    Pause,
    Stop,
}
unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}
struct Process(std::process::Child);
impl Drop for Process {
    fn drop(&mut self) {
        unsafe {
            kill(-(self.0.id() as i32), 9);
        }
        let _ = self.0.wait();
    }
}
fn run_process(
    command: &mut Command,
    deadline: Duration,
    mut control: impl FnMut() -> Control,
    mut output: impl FnMut(bool, &str) -> Result<(), String>,
) -> Result<(), String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = Process(
        command
            .spawn()
            .map_err(|e| format!("Start Nuclei dependency: {e}"))?,
    );
    let pacing = crate::scan_runtime::live::current();
    let has_live_api = command.get_args().any(|arg| arg == "-http-api-endpoint");
    let _live_control = pacing
        .as_ref()
        .filter(|_| has_live_api)
        .map(|control| control.attach_nuclei(child.0.id()));
    let stdout = child.0.stdout.take().ok_or("Missing stdout")?;
    let stderr = child.0.stderr.take().ok_or("Missing stderr")?;
    let (sender, receiver) = mpsc::sync_channel(128);
    fn reader(
        input: impl std::io::Read + Send + 'static,
        stdout: bool,
        sender: mpsc::SyncSender<(bool, Result<String, String>)>,
    ) -> thread::JoinHandle<()> {
        thread::spawn(move || {
            use std::io::Read;
            let mut reader = BufReader::new(input);
            loop {
                let mut bytes = Vec::new();
                match (&mut reader).take(262145).read_until(b'\n', &mut bytes) {
                    Ok(0) => break,
                    Ok(_) => {
                        let oversized = bytes.len() > 262144;
                        let line = if oversized {
                            Err("Nuclei output record exceeds 256 KiB".into())
                        } else {
                            String::from_utf8(bytes)
                                .map_err(|_| "Nuclei emitted invalid UTF-8".into())
                        };
                        if sender.send((stdout, line)).is_err() || oversized {
                            break;
                        }
                    }
                    Err(_) => {
                        let _ = sender.send((stdout, Err("Cannot read Nuclei output".into())));
                        break;
                    }
                }
            }
        })
    }
    let readers = [
        reader(stdout, true, sender.clone()),
        reader(stderr, false, sender.clone()),
    ];
    drop(sender);
    let start = Instant::now();
    let mut paused = false;
    let mut exited = None;
    let mut disconnected = false;
    let result = (|| {
        loop {
            let desired = control();
            if desired == Control::Stop {
                // SIGKILL the process group immediately (works even after SIGSTOP pause).
                unsafe {
                    kill(-(child.0.id() as i32), 9);
                }
                let _ = child.0.try_wait();
                return Err("Nuclei scan stopped".into());
            }
            if start.elapsed() > deadline {
                unsafe {
                    kill(-(child.0.id() as i32), 9);
                }
                let _ = child.0.try_wait();
                return Err("Nuclei execution deadline exceeded; results are partial".into());
            }
            if desired == Control::Pause && !paused {
                unsafe {
                    kill(-(child.0.id() as i32), 19);
                }
                paused = true;
            }
            if desired == Control::Run && paused {
                unsafe {
                    kill(-(child.0.id() as i32), 18);
                }
                paused = false;
            }
            if desired == Control::Run
                && has_live_api
                && let Some(pacing) = &pacing
            {
                pacing.sync_nuclei()?;
            }
            match receiver.recv_timeout(Duration::from_millis(100)) {
                Ok((stdout, line)) => output(stdout, &line?)?,
                Err(mpsc::RecvTimeoutError::Disconnected) => disconnected = true,
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
            if exited.is_none() {
                exited = child
                    .0
                    .try_wait()
                    .map_err(|e| format!("Wait for Nuclei: {e}"))?;
            }
            if disconnected && exited.is_none() {
                thread::sleep(Duration::from_millis(100));
            }
            if let Some(status) = exited
                && disconnected
            {
                return if status.success() {
                    Ok(())
                } else {
                    Err(format!(
                        "Nuclei dependency exited with {status}; results are partial"
                    ))
                };
            }
        }
    })();
    drop(child);
    drop(receiver);
    for reader in readers {
        let _ = reader.join();
    }
    result
}
/// Reject an executable that another local account controls.
///
/// The loopback HTTP listener has no local-user authentication, so a configured
/// executable path is reachable by any local user: they can write their own
/// program, point Cumo at it and get code execution as the Cumo owner. Only
/// binaries owned by the current user (or root, as `install.sh` uses) and not
/// writable by group/other are trusted.
fn require_trusted_binary(metadata: &fs::Metadata, path: &str) -> Result<(), String> {
    use std::os::unix::fs::MetadataExt;
    let mode = metadata.permissions().mode();
    if mode & 0o022 != 0 {
        return Err(format!(
            "Nuclei binary {path} is writable by group or other; install it with owner-only permissions"
        ));
    }
    // Executing another local account's binary would let that account run code as
    // the Cumo process. Accept the effective user and root, and explain how to
    // repair an installation that no longer matches the running account.
    let owner = metadata.uid();
    let euid = current_euid();
    if owner != euid && owner != 0 {
        return Err(format!(
            "Nuclei binary {path} is owned by uid {owner} but Cumo runs as uid {euid}; \
             re-run install.sh so the binary and its directory are owned by that account"
        ));
    }
    Ok(())
}

/// Effective uid, matching the identity the process actually runs as.
fn current_euid() -> u32 {
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    unsafe { geteuid() }
}

fn base_command(config: &Config, scratch: &Scratch) -> Result<Command, String> {
    let metadata = fs::metadata(&config.binary_path)
        .map_err(|_| "Nuclei binary is missing; run install.sh or configure its absolute path")?;
    if !metadata.is_file() || metadata.permissions().mode() & 0o111 == 0 {
        return Err("Nuclei binary is not executable".into());
    }
    // A configured path must not be an arbitrary executable another local account
    // can drop and point us at: the loopback listener is reachable by any local
    // user, so trusting any executable path would hand them code execution as the
    // Cumo owner. Require an owner-controlled, non-writable-by-others binary.
    require_trusted_binary(&metadata, &config.binary_path)?;
    let config_file = scratch.write("config.yaml", b"{}\n")?;
    let mut cmd = Command::new(&config.binary_path);
    cmd.env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/local/bin:/usr/bin:/bin".into()),
        )
        .env("HOME", &scratch.0)
        .env("XDG_CONFIG_HOME", &scratch.0)
        .env("XDG_CACHE_HOME", &scratch.0)
        .env("DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD", "true")
        .current_dir(&scratch.0)
        .args(["-config"])
        .arg(config_file)
        .arg("-nc");
    Ok(cmd)
}
fn update_templates(config: &Config, runtime: &Runtime) -> Result<(), String> {
    let _exclusive = TEMPLATE_USE
        .write()
        .map_err(|_| "Nuclei template-use lock failed")?;
    let destination = Path::new(&config.templates_path);
    let parent = destination
        .parent()
        .ok_or("Template directory requires a parent")?;
    fs::create_dir_all(parent).map_err(|e| format!("Create template parent: {e}"))?;
    if fs::symlink_metadata(destination).is_ok_and(|m| !m.is_dir()) {
        return Err("Managed template destination must be a real directory, not a symlink".into());
    }
    if destination.exists()
        && fs::read_dir(destination)
            .map_err(|e| e.to_string())?
            .next()
            .is_some()
    {
        let marker = destination.join(".cumo-update.json");
        if !fs::symlink_metadata(&marker).is_ok_and(|m| m.is_file() && m.len() <= 16384) {
            return Err("Existing template directory is not Cumo-managed; choose an empty directory and keep custom templates in additional paths".into());
        }
    }
    let scratch = Scratch::new(parent)?;
    let stage = scratch.0.join("templates");
    let mut command = base_command(config, &scratch)?;
    command
        .env_remove("DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD")
        .args(["-ut", "-ud"])
        .arg(&stage);
    runtime.log("Downloading official Nuclei templates");
    let mut last = Instant::now();
    run_process(
        &mut command,
        Duration::from_secs(900),
        || Control::Run,
        |_, _| {
            if last.elapsed() > Duration::from_secs(5) {
                runtime.log("Official template download is running");
                last = Instant::now();
            }
            Ok(())
        },
    )?;
    if !stage.join("http").is_dir() {
        return Err(
            "Official update produced no HTTP template directory; previous templates retained"
                .into(),
        );
    }
    for repo in &config.repositories {
        let slug = repository_slug(repo)?;
        runtime.log(&format!("Downloading community templates: {slug}"));
        let directory = stage.join("community").join(&slug);
        fs::create_dir_all(directory.parent().unwrap()).map_err(|e| e.to_string())?;
        let mut git = Command::new("git");
        git.env_clear()
            .env("PATH", "/usr/local/bin:/usr/bin:/bin")
            .env("HOME", &scratch.0)
            .env("GIT_TERMINAL_PROMPT", "0")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .args([
                "-c",
                "core.hooksPath=/dev/null",
                "-c",
                "protocol.file.allow=never",
                "clone",
                "--depth=1",
                "--no-tags",
                "--",
            ])
            .arg(repo)
            .arg(&directory);
        run_process(
            &mut git,
            Duration::from_secs(300),
            || Control::Run,
            |_, _| Ok(()),
        )?;
    }
    fs::write(
        stage.join(".cumo-update.json"),
        serde_json::to_vec(&json!({"updated_at":now(),"repositories":config.repositories}))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| format!("Write template manifest: {e}"))?;
    runtime.log("Activating downloaded templates");
    if destination.exists() {
        // Linux RENAME_EXCHANGE keeps the previous catalog available until activation.
        // On failure both directories remain in place; the scratch guard only owns staging.
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let old = CString::new(stage.as_os_str().as_bytes()).map_err(|_| "Invalid staging path")?;
        let new = CString::new(destination.as_os_str().as_bytes())
            .map_err(|_| "Invalid template path")?;
        unsafe extern "C" {
            fn renameat2(
                oldfd: i32,
                old: *const std::ffi::c_char,
                newfd: i32,
                new: *const std::ffi::c_char,
                flags: u32,
            ) -> i32;
        }
        if unsafe { renameat2(-100, old.as_ptr(), -100, new.as_ptr(), 2) } != 0 {
            return Err(format!(
                "Atomic template activation failed; previous templates retained: {}",
                std::io::Error::last_os_error()
            ));
        }
    } else {
        fs::rename(&stage, destination).map_err(|e| format!("Activate templates: {e}"))?;
    }
    Ok(())
}
#[derive(Clone, Debug)]
struct WebTarget {
    url: String,
    host: String,
    port: u16,
}
fn web_targets(task: &Task) -> Vec<WebTarget> {
    let mut seen = BTreeSet::new();
    let mut result = Vec::new();
    for asset in &task.assets {
        for service in &asset.services {
            for page in &service.web_pages {
                if crate::web::valid_page(page, &asset.host, service.port)
                    && seen.insert(page.url.clone())
                {
                    result.push(WebTarget {
                        url: page.url.clone(),
                        host: asset.host.clone(),
                        port: service.port,
                    });
                }
            }
        }
    }
    result
}
fn scan_args(config: &Config, targets: &Path, proxy: &str) -> Vec<String> {
    // Safety defaults that also improve speed on Cumo's already-probed web URLs:
    // - `-nh` skips httpx re-probing (targets came from HTTP(S) capture)
    // - `-dr` keeps redirects off (SSRF / off-scope risk)
    // - `-mhe` abandons noisy dead hosts instead of retrying templates forever
    // - `-dut` / `-ni` remain on unless the operator opts in
    let mut args = vec![
        "-l".into(),
        targets.to_string_lossy().into_owned(),
        "-t".into(),
        config.templates_path.clone(),
        "-jsonl".into(),
        "-or".into(),
        "-ot".into(),
        "-duc".into(),
        "-dr".into(),
        "-nh".into(),
        "-stats".into(),
        "-stats-json".into(),
        "-stats-interval".into(),
        "5".into(),
        "-no-stdin".into(),
        "-rate-limit".into(),
        config.rate_limit.to_string(),
        "-c".into(),
        config.concurrency.to_string(),
        "-bs".into(),
        config.bulk_size.to_string(),
        "-timeout".into(),
        config.timeout_seconds.to_string(),
        "-retries".into(),
        config.retries.to_string(),
        "-mhe".into(),
        config.max_host_errors.to_string(),
        "-rsr".into(),
        "2097152".into(),
        "-type".into(),
        if config.headless {
            "http,ssl,headless"
        } else {
            "http,ssl"
        }
        .into(),
        "-exclude-tags".into(),
        if config.fuzzing {
            "dos,bruteforce"
        } else {
            "dos,bruteforce,fuzz"
        }
        .into(),
        "-severity".into(),
        severity_cli_list(&config.minimum_severity).into(),
    ];
    if !proxy.is_empty() {
        args.extend(["-proxy".into(), proxy.to_owned()]);
    }
    for path in &config.extra_template_paths {
        args.extend(["-t".into(), path.clone()]);
    }
    for repo in &config.repositories {
        if let Ok(slug) = repository_slug(repo) {
            args.extend([
                "-t".into(),
                Path::new(&config.templates_path)
                    .join("community")
                    .join(slug)
                    .to_string_lossy()
                    .into_owned(),
            ]);
        }
    }
    if config.oast {
        args.extend(["-iserver".into(), config.interactsh_server.clone()]);
    } else {
        args.push("-ni".into());
    }
    if !config.allow_unsigned {
        args.push("-dut".into());
    }
    if config.headless {
        args.extend([
            "-headless".into(),
            "-system-chrome".into(),
            "-headc".into(),
            "2".into(),
            "-hbs".into(),
            "2".into(),
        ]);
    }
    if config.fuzzing {
        args.push("-dast".into());
    }
    args
}
fn number(value: &Value) -> u64 {
    value
        .as_u64()
        .or_else(|| {
            value.as_str().and_then(|s| {
                s.trim_end_matches('%')
                    .parse::<f64>()
                    .ok()
                    .filter(|v| v.is_finite() && *v >= 0.0)
                    .map(|v| v as u64)
            })
        })
        .unwrap_or(0)
}
fn bounded(value: &Value, max: usize) -> String {
    let mut result = String::new();
    for c in value
        .as_str()
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
    {
        if result.len() + c.len_utf8() > max {
            break;
        }
        result.push(c);
    }
    result
}
fn parse_finding(
    value: &Value,
    targets: &[WebTarget],
    minimum_severity: &str,
) -> Result<Option<Finding>, String> {
    if !matches!(value["type"].as_str(), Some("http" | "ssl" | "headless")) {
        return Err("Unsupported Nuclei result protocol".into());
    }
    let Some(id) = value["template-id"].as_str() else {
        return Ok(None);
    };
    if id.is_empty()
        || id.len() > 150
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
    {
        return Err("Invalid Nuclei template identity".into());
    }
    if value["matcher-status"] != true
        || value
            .get("error")
            .and_then(Value::as_str)
            .is_some_and(|e| !e.is_empty())
    {
        return Ok(None);
    }
    let matched = value["matched-at"]
        .as_str()
        .or_else(|| value["url"].as_str())
        .or_else(|| value["host"].as_str())
        .ok_or("Missing Nuclei target")?;
    let matched_url = if value["type"] == "ssl" && !matched.contains("://") {
        // SSL output may separate host and port instead of emitting a URL authority.
        if let Ok(host) = crate::targets::valid_host(matched) {
            let port = if value.get("port").is_none() {
                443
            } else {
                u16::try_from(number(&value["port"]))
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or("Invalid Nuclei TLS port")?
            };
            crate::targets::http_url("https", &host, port, "/")
        } else {
            format!("https://{matched}")
        }
    } else {
        matched.to_owned()
    };
    let parsed = Target::parse(&matched_url)?;
    let target = targets
        .iter()
        .find(|target| {
            Target::parse(&target.url).is_ok_and(|t| {
                t.host == parsed.host && t.port == parsed.port && t.scheme == parsed.scheme
            })
        })
        .ok_or("Nuclei result is outside discovered web targets")?;
    let info = &value["info"];
    let severity = info["severity"].as_str().unwrap_or("info");
    if !["critical", "high", "medium", "low", "info", "unknown"].contains(&severity) {
        return Err("Invalid Nuclei severity".into());
    }
    let normalized = if severity == "unknown" {
        "info"
    } else {
        severity
    };
    if severity_rank(normalized) < severity_rank(minimum_severity) {
        return Ok(None);
    }
    let matcher = bounded(&value["matcher-name"], 100);
    let rule_id = format!("nuclei-{id}");
    let extractor = bounded(&value["extractor-name"], 100);
    let extracted = value["extracted-results"].as_array().map_or(0, |values| {
        values.iter().filter(|item| item.is_string()).count()
    });
    let outcome = if extracted > 0 {
        let label = if extractor.is_empty() {
            "unnamed"
        } else {
            &extractor
        };
        format!("Extractor {label} reported {extracted} result(s); extracted values are omitted.")
    } else if !matcher.is_empty() {
        format!("Matcher {matcher} reported a match.")
    } else {
        "Engine reported a match without a matcher or extractor name.".into()
    };
    let evidence = format!(
        "Nuclei template {id}; scoped endpoint: {}. {outcome} Raw HTTP evidence is unavailable for this template observation.",
        target.url.split('?').next().unwrap_or(&target.url)
    );
    let mut references = Vec::new();
    if let Some(urls) = info["reference"].as_array() {
        for url in urls {
            if let Some(url) = url.as_str().filter(|url| {
                url.len() <= 2048 && (url.starts_with("https://") || url.starts_with("http://"))
            }) {
                references.push(url.into());
                if references.len() == 8 {
                    break;
                }
            }
        }
    }
    let cve = info["classification"]["cve-id"]
        .as_array()
        .and_then(|ids| {
            ids.iter()
                .filter_map(Value::as_str)
                .find(|id| crate::vuln_intel::valid_cve(id))
        })
        .map(str::to_owned);
    let cvss = info["classification"]["cvss-score"]
        .as_f64()
        .filter(|v| v.is_finite() && (0.0..=10.0).contains(v))
        .map(|v| v as f32);
    let identity = format!(
        "{}|{}|{id}|{matcher}",
        target.url,
        parsed.path.split('?').next().unwrap_or("/")
    );
    let hash = crate::digest::sha256(identity.as_bytes());
    let suffix = hash[..12]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    Ok(Some(Finding {
        id: format!("nuclei-{suffix}"),
        host: target.host.clone(),
        port: target.port,
        title: format!("Nuclei · {}", bounded(&info["name"], 180)),
        severity: normalized.into(),
        evidence: evidence.clone(),
        recommendation: if info["remediation"].is_string() {
            bounded(&info["remediation"], 2000)
        } else {
            "Review the template evidence and vendor advisory; validate the affected build before remediation.".into()
        },
        rule_id,
        status: "open".into(),
        history: vec![FindingEvent {
            timestamp: now(),
            action: "observed".into(),
            status: "open".into(),
            evidence,
        }],
        finding_type: "nuclei_template_match".into(),
        confidence: "template_match".into(),
        vulnerability_id: cve,
        cvss_score: cvss,
        known_exploited: false,
        epss_score: None,
        epss_percentile: None,
        description: crate::model::normalize_description(&bounded(
            &info["description"],
            crate::model::MAX_FINDING_DESCRIPTION,
        )),
        http_exchange: None,
        references,
    }))
}
pub fn scan_task(store: &SharedStore, id: &str) -> Result<(), String> {
    let _templates = TEMPLATE_USE
        .read()
        .map_err(|_| "Nuclei template-use lock failed")?;
    let (mut config, targets, proxy, full_site) = {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|t| t.id == id)
            .ok_or("Task not found")?;
        let Some(config) = task.nuclei.clone() else {
            return Ok(());
        };
        crate::net_policy::validate_http_proxy(&task.http_proxy)?;
        (
            config,
            web_targets(task),
            task.http_proxy.clone(),
            task.advanced.web_scanner.full_site,
        )
    };
    let result = (|| {
        validate(&config)?;
        let catalog_updated_at =
            status(&config, &Runtime::default())?["update"]["last_success"].as_u64();
        {
            let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
            let task = db
                .workspace
                .tasks
                .iter_mut()
                .find(|t| t.id == id)
                .ok_or("Task not found")?;
            task.nuclei_report = Report {
                status: if targets.is_empty() {
                    "no_web_targets"
                } else {
                    "running"
                }
                .into(),
                targets: targets.len(),
                catalog_updated_at,
                started_at: Some(now()),
                ..Default::default()
            };
            task.phase = "nuclei".into();
            if let Some(control) = crate::scan_runtime::live::current() {
                let tuning = control.snapshot().tuning;
                config.rate_limit = tuning.operations_per_second;
                config.concurrency = tuning.concurrency as u32;
                config.bulk_size = tuning.concurrency as u32;
            }
            db.event(format!(
                "Task {id}: Nuclei started for {} discovered web targets",
                targets.len()
            ));
            db.save()?;
        }
        if targets.is_empty() {
            return Ok(());
        }
        for path in std::iter::once(&config.templates_path).chain(&config.extra_template_paths) {
            if !Path::new(path).exists() {
                return Err(format!(
                    "Nuclei template path is missing: {path}; update templates in Settings"
                ));
            }
        }
        let scratch = Scratch::new(&std::env::temp_dir())?;
        let input = targets
            .iter()
            .map(|t| t.url.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        let path = scratch.write("targets.txt", input.as_bytes())?;
        let mut command = base_command(&config, &scratch)?;
        command.args(scan_args(&config, &path, &proxy));
        if crate::scan_runtime::live::current().is_some() {
            command.args(["-http-api-endpoint", "127.0.0.2:0"]);
        }
        let mut seen = BTreeSet::new();
        let mut saved = Instant::now();
        run_process(
            &mut command,
            Duration::from_secs(if full_site {
                u32::MAX as u64
            } else {
                u64::from(config.max_minutes) * 60
            }),
            || {
                store
                    .lock()
                    .ok()
                    .and_then(|db| {
                        db.workspace.tasks.iter().find(|t| t.id == id).map(|t| {
                            match t.status.as_str() {
                                "running" => Control::Run,
                                "paused" => Control::Pause,
                                _ => Control::Stop,
                            }
                        })
                    })
                    .unwrap_or(Control::Stop)
            },
            |stdout, line| {
                let parsed = serde_json::from_str::<Value>(line);
                let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
                let kev_ids = db.workspace.kev_ids.clone();
                let epss_scores = db.workspace.epss_scores.clone();
                let mut match_event = None;
                let mut stats_event = None;
                {
                    let task = db
                        .workspace
                        .tasks
                        .iter_mut()
                        .find(|t| t.id == id)
                        .ok_or("Task not found")?;
                    if let Ok(value) = parsed {
                        if value.get("template-id").is_some() {
                            let template_id = value
                                .get("template-id")
                                .and_then(Value::as_str)
                                .unwrap_or("")
                                .chars()
                                .take(200)
                                .collect::<String>();
                            if !template_id.is_empty() {
                                task.nuclei_report.last_template_id = Some(template_id);
                            }
                            if let Some(host) = value
                                .get("host")
                                .and_then(Value::as_str)
                                .or_else(|| value.get("matched-at").and_then(Value::as_str))
                            {
                                task.nuclei_report.last_matched_host =
                                    Some(host.chars().take(512).collect());
                            }
                            match parse_finding(&value, &targets, &config.minimum_severity) {
                                Ok(Some(mut finding)) => {
                                    if seen.insert(finding.id.clone()) {
                                        if task.findings.len() >= 10000 {
                                            return Err(
                                                "Nuclei finding limit reached; results are partial"
                                                    .into(),
                                            );
                                        }
                                        finding.known_exploited = finding
                                            .vulnerability_id
                                            .as_ref()
                                            .is_some_and(|cve| kev_ids.contains(cve));
                                        crate::epss::apply_epss(&mut finding, &epss_scores);
                                        task.findings.push(finding);
                                        task.nuclei_report.matches += 1;
                                        let template = task
                                            .nuclei_report
                                            .last_template_id
                                            .as_deref()
                                            .unwrap_or("unknown");
                                        match_event = Some(format!(
                                            "Task {id}: Nuclei match · {template} · {}% · {} matches",
                                            task.nuclei_report.percent, task.nuclei_report.matches
                                        ));
                                    }
                                }
                                Ok(None) => {}
                                Err(_) => task.nuclei_report.rejected_records += 1,
                            }
                        } else if value.get("requests").is_some() {
                            task.nuclei_report.requests = number(&value["requests"]);
                            if let Some(control) = crate::scan_runtime::live::current() {
                                control.observe_nuclei(number(&value["requests"]));
                            }
                            task.nuclei_report.errors = number(&value["errors"]);
                            task.nuclei_report.templates = number(&value["templates"]);
                            task.nuclei_report.percent = number(&value["percent"]).min(100);
                        }
                    } else if !stdout
                        && (line.contains("[ERR]")
                            || line.contains("[FTL]")
                            || line.contains("[WRN]"))
                    {
                        task.nuclei_report.diagnostics += 1;
                    } else if stdout && !line.trim().is_empty() {
                        task.nuclei_report.rejected_records += 1;
                    }
                    if match_event.is_none() && saved.elapsed() > Duration::from_secs(5) {
                        let r = &task.nuclei_report;
                        let template = r
                            .last_template_id
                            .as_deref()
                            .map(|tid| format!(" · last match {tid}"))
                            .unwrap_or_default();
                        stats_event = Some(format!(
                            "Task {id}: Nuclei · {}% · {} requests · {} matches · {} errors{template}",
                            r.percent, r.requests, r.matches, r.errors
                        ));
                    }
                }
                if let Some(message) = match_event.or(stats_event) {
                    db.event(message);
                    db.save()?;
                    saved = Instant::now();
                }
                Ok(())
            },
        )
    })();
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    if let Some(task) = db.workspace.tasks.iter_mut().find(|t| t.id == id) {
        let r = &mut task.nuclei_report;
        r.finished_at = Some(now());
        r.error = result.as_ref().err().cloned();
        r.status = if task.status == "stopped" {
            "stopped"
        } else if result.is_err() {
            "failed"
        } else if targets.is_empty() {
            "no_web_targets"
        } else if r.rejected_records > 0
            || r.errors > 0
            || r.diagnostics > 0
            || r.templates == 0
            || r.requests == 0
        {
            "partial"
        } else {
            "completed"
        }
        .into();
        let status = r.status.clone();
        db.event(format!("Task {id}: Nuclei {status}"));
    }
    db.save()?;
    result
}
pub fn status(config: &Config, runtime: &Runtime) -> Result<Value, String> {
    use std::io::Read;
    let mut update = runtime.status()?;
    let mut catalog_repositories: Vec<String> = Vec::new();
    let mut catalog_updated_at = None;
    if let Ok(file) = fs::File::open(Path::new(&config.templates_path).join(".cumo-update.json")) {
        let mut bytes = Vec::new();
        if file.take(16384).read_to_end(&mut bytes).is_ok()
            && let Ok(value) = serde_json::from_slice::<Value>(&bytes)
        {
            catalog_updated_at = value["updated_at"].as_u64();
            if update.last_success.is_none() {
                update.last_success = catalog_updated_at;
            }
            if let Some(repos) = value["repositories"].as_array() {
                for repo in repos {
                    if let Some(url) = repo.as_str() {
                        catalog_repositories.push(url.chars().take(512).collect());
                    }
                }
            }
        }
    }
    let community = config
        .repositories
        .iter()
        .map(|url| {
            let slug = repository_slug(url).unwrap_or_else(|_| "invalid".into());
            let path = Path::new(&config.templates_path)
                .join("community")
                .join(&slug);
            json!({
                "url": url,
                "slug": slug,
                "present": path.is_dir(),
                "in_last_catalog": catalog_repositories.iter().any(|saved| saved == url),
            })
        })
        .collect::<Vec<_>>();
    let extras = config
        .extra_template_paths
        .iter()
        .map(|path| {
            let p = Path::new(path);
            json!({
                "path": path,
                "present": p.is_file() || p.is_dir(),
            })
        })
        .collect::<Vec<_>>();
    Ok(json!({
        "binary_present": Path::new(&config.binary_path).is_file(),
        "templates_present": Path::new(&config.templates_path).is_dir(),
        "update": update,
        "catalog_updated_at": catalog_updated_at,
        "community": community,
        "extra_paths": extras,
    }))
}

#[cfg(test)]
#[path = "nuclei_tests.rs"]
mod tests;

/// One template on one recorded web endpoint. Distinct matcher IDs remain distinct.
pub fn verify_finding(task: &Task, finding: &Finding) -> Result<(bool, String), String> {
    let _templates = TEMPLATE_USE
        .read()
        .map_err(|_| "Nuclei template-use lock failed")?;
    let mut config = task
        .nuclei
        .clone()
        .ok_or("The source task has no Nuclei configuration")?;
    let template = finding
        .rule_id
        .strip_prefix("nuclei-")
        .ok_or("Invalid Nuclei rule")?;
    if template.is_empty()
        || template.len() > 200
        || !template
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Unsupported Nuclei template identifier".into());
    }
    config.headless = false;
    config.fuzzing = false;
    config.oast = false;
    config.allow_unsigned = false;
    config.rate_limit = config.rate_limit.min(10);
    config.concurrency = 1;
    config.bulk_size = 1;
    config.retries = config.retries.min(1);
    config.max_host_errors = config.max_host_errors.min(5);
    let candidates = web_targets(task)
        .into_iter()
        .filter(|t| t.host == finding.host && t.port == finding.port)
        .collect::<Vec<_>>();
    let target = candidates
        .iter()
        .find(|t| {
            finding.evidence.contains(&format!(
                "observed endpoint: {}.",
                t.url.split('?').next().unwrap_or(&t.url)
            ))
        })
        .or_else(|| {
            if candidates.len() == 1 {
                candidates.first()
            } else {
                None
            }
        })
        .ok_or("The exact original web endpoint is unavailable; verification is inconclusive")?
        .clone();
    let scratch = Scratch::new(&std::env::temp_dir())?;
    let input = scratch.write("target.txt", target.url.as_bytes())?;
    let mut command = base_command(&config, &scratch)?;
    command
        .args(scan_args(&config, &input, ""))
        .args(["-id", template]);
    let mut observed = None;
    let mut errors = 0u64;
    let mut templates = 0u64;
    run_process(
        &mut command,
        Duration::from_secs(90),
        || Control::Run,
        |stdout, line| {
            if let Ok(value) = serde_json::from_str::<Value>(line) {
                if value.get("template-id").is_some() {
                    if let Some(found) = parse_finding(
                        &value,
                        std::slice::from_ref(&target),
                        &config.minimum_severity,
                    )? && found.id == finding.id
                    {
                        observed = Some(found.evidence);
                    }
                } else if value.get("requests").is_some() {
                    errors = number(&value["errors"]);
                    templates = number(&value["templates"]);
                }
            } else if !stdout && (line.contains("[ERR]") || line.contains("[FTL]")) {
                errors += 1;
            }
            Ok(())
        },
    )?;
    if let Some(evidence) = observed {
        Ok((true, evidence))
    } else if errors > 0 || templates == 0 {
        Err("Nuclei did not confirm complete, error-free execution of the selected template; result is inconclusive".into())
    } else {
        Ok((false,"The original matcher did not recur during the selected-template check. No automatic resolution was applied.".into()))
    }
}
