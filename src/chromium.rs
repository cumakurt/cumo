// SPDX-License-Identifier: AGPL-3.0-only
//! Headless Chromium over the DevTools pipe. No page script is trusted.
use serde_json::{Value, json};
use std::{
    fs,
    io::{self, Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

mod capture_network;
#[cfg(test)]
mod capture_tests;
mod discovery;
mod egress;
pub(crate) mod interaction;
#[cfg(test)]
pub(crate) use discovery::Control;
#[cfg(test)]
pub(crate) use discovery::oracle_bootstrap;
pub(crate) use discovery::{
    Driver, Fulfillment, Handler, Limits, Preview, RequestData, ScriptedCommand, Snapshot, Stop,
};

const PNG_SIGNATURE: &[u8] = b"\x89PNG\r\n\x1a\n";

/// Serialize Chromium-backed tests within one process.
///
/// Each browser peaks above a gigabyte of RSS and the renderer slot tolerates
/// only one active run, so the default parallel harness makes concurrent tests
/// fail with "limited"/"unavailable" states on a loaded machine. Acquiring this
/// guard at the start of a test body keeps the suite deterministic without
/// changing product concurrency: the guard is test-only and is not used by
/// `Driver`, so a test that needs two simultaneous runs can still request them.
#[cfg(test)]
pub(crate) fn serial_test_guard() -> std::sync::MutexGuard<'static, ()> {
    static SLOT: std::sync::Mutex<()> = std::sync::Mutex::new(());
    SLOT.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

pub struct Browser {
    child: Child,
    reader: std::io::PipeReader,
    writer: std::io::PipeWriter,
    buffer: Vec<u8>,
    next_id: u64,
    dom_ready: bool,
    profile: PathBuf,
    host_guard: String,
    strict_origin: bool,
    capture_origin: Option<String>,
    authorization: Option<String>,
    allow_local: bool,
    network_isolated: bool,
    capture_network: Option<capture_network::Network>,
}

pub fn render_pdf(html: &str) -> Result<Vec<u8>, String> {
    match Browser::launch() {
        Ok(mut browser) => browser
            .print_html(html)
            .map_err(|_| "PDF rendering failed.".to_owned()),
        Err(error) if error.contains("Chromium is missing") => {
            Err("PDF rendering requires Chromium.".into())
        }
        Err(_) => Err("PDF rendering failed.".into()),
    }
}

/// Removes the throwaway browser profile if launch fails before `Browser` is
/// constructed. `Browser::drop` owns cleanup once the guard is disarmed.
struct ProfileCleanup(Option<std::path::PathBuf>);

impl ProfileCleanup {
    fn new(path: &std::path::Path) -> Self {
        Self(Some(path.to_path_buf()))
    }

    fn disarm(&mut self) {
        self.0 = None;
    }
}

impl Drop for ProfileCleanup {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = fs::remove_dir_all(path);
        }
    }
}

impl Browser {
    pub fn launch() -> Result<Self, String> {
        Self::launch_mode(true)
    }
    fn launch_discovery() -> Result<Self, String> {
        Self::launch_mode(true)
    }
    fn launch_mode(isolated: bool) -> Result<Self, String> {
        let executable = chromium_executable().ok_or_else(|| {
            "Chromium is missing; install chromium or set CUMO_CHROMIUM".to_owned()
        })?;
        let profile = std::env::temp_dir().join(format!(
            "cumo-browser-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new().mode(0o700).create(&profile)
        }
        .map_err(|error| format!("Create browser profile: {error}"))?;
        let mut profile_cleanup = ProfileCleanup::new(&profile);
        let account = unprivileged_account();
        if let Some((uid, gid)) = account {
            let path = std::ffi::CString::new(profile.to_string_lossy().as_bytes())
                .map_err(|_| "Browser profile path is not valid".to_owned())?;
            if unsafe { chown(path.as_ptr(), uid, gid) } != 0 {
                return Err("Browser profile ownership could not be changed".into());
            }
        }
        let (browser_read, our_write) =
            io::pipe().map_err(|error| format!("Browser pipe: {error}"))?;
        let (our_read, browser_write) =
            io::pipe().map_err(|error| format!("Browser pipe: {error}"))?;
        let browser_in = browser_read.as_raw_fd();
        let browser_out = browser_write.as_raw_fd();
        let parent_in = our_read.as_raw_fd();
        let parent_out = our_write.as_raw_fd();
        let mut command = Command::new(executable);
        command
            .arg("--headless=new")
            .arg("--remote-debugging-pipe")
            .arg("--ignore-certificate-errors")
            .arg("--no-proxy-server")
            .arg("--disable-background-networking")
            .arg("--disable-gpu")
            .arg("--no-first-run")
            .arg("--no-default-browser-check")
            .arg("--disable-features=Translate,BackForwardCache")
            .arg(format!("--user-data-dir={}", profile.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .env("HOME", &profile)
            .env("TMPDIR", &profile)
            .env_remove("DBUS_SESSION_BUS_ADDRESS");
        if isolated {
            command
                .arg("--host-resolver-rules=MAP * ~NOTFOUND")
                .arg("--disable-quic")
                .arg("--disable-dev-shm-usage")
                .arg("--disable-breakpad")
                .arg("--disable-crash-reporter")
                .arg("--disable-component-update")
                .arg("--disable-sync")
                .arg("--disable-extensions");
        }
        unsafe {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
            command.pre_exec(move || {
                if dup2(browser_in, 3) < 0 || dup2(browser_out, 4) < 0 {
                    return Err(io::Error::last_os_error());
                }
                // dup2(fd, fd) preserves close-on-exec when a pipe already occupies
                // descriptor 3 or 4. Both protocol descriptors must survive exec.
                if fcntl(3, 2, 0) < 0 || fcntl(4, 2, 0) < 0 {
                    return Err(io::Error::last_os_error());
                }
                for fd in [browser_in, browser_out, parent_in, parent_out] {
                    if fd > 4 {
                        close(fd);
                    }
                }
                if let Some((uid, gid)) = account
                    && (setgroups(0, std::ptr::null()) != 0
                        || setgid(gid) != 0
                        || setuid(uid) != 0
                        || geteuid() == 0)
                {
                    return Err(io::Error::other("browser privilege drop failed"));
                }
                if isolated {
                    egress::install()?;
                }
                Ok(())
            });
        }
        let child = command
            .spawn()
            .map_err(|error| format!("Start Chromium: {error}"))?;
        drop(browser_read);
        drop(browser_write);
        set_nonblocking(our_read.as_raw_fd());
        if isolated {
            set_nonblocking(our_write.as_raw_fd());
        }
        profile_cleanup.disarm();
        let mut browser = Self {
            child,
            reader: our_read,
            writer: our_write,
            buffer: Vec::new(),
            next_id: 1,
            dom_ready: false,
            profile,
            host_guard: String::new(),
            strict_origin: false,
            capture_origin: None,
            authorization: None,
            allow_local: false,
            network_isolated: isolated,
            capture_network: None,
        };
        if !isolated {
            browser
                .call(None, "Target.setDiscoverTargets", json!({"discover": true}))
                .map_err(|error| format!("Chromium DevTools pipe did not start: {error}"))?;
        }
        Ok(browser)
    }

    pub fn set_strict_capture_origin(&mut self, strict: bool) {
        self.strict_origin = strict;
    }

    pub fn capture(
        &mut self,
        url: &str,
        output: &Path,
        username: Option<&str>,
        password: Option<&str>,
    ) -> Result<(String, Option<String>), String> {
        let (scheme, host) = split_origin(url);
        if !matches!(scheme.as_str(), "http" | "https" | "data") {
            return Ok((String::new(), Some("Unsupported page URL".into())));
        }
        self.capture_network = if matches!(scheme.as_str(), "http" | "https") {
            Some(capture_network::Network::new(url)?)
        } else {
            None
        };
        // The process-wide screenshot worker is shared across tasks/workspaces.
        // A fresh context isolates cookies, storage, service workers and HTTP auth.
        let context = self.call(None, "Target.createBrowserContext", json!({}))?;
        let context_id = context
            .get("browserContextId")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .ok_or("Chromium did not create an isolated capture context")?;
        let result = (|| {
            let (target_id, session) = self.attach_in_context("about:blank", Some(context_id))?;
            self.allow_local = false;
            let result = self.capture_session(&session, url, &host, output, username, password);
            let _ = self.call(None, "Target.closeTarget", json!({"targetId": target_id}));
            result
        })();
        self.authorization = None;
        self.capture_network = None;
        self.capture_origin = None;
        self.host_guard.clear();
        // Dispose on both navigation/capture failure and success; never reuse it.
        self.call(
            None,
            "Target.disposeBrowserContext",
            json!({"browserContextId": context_id}),
        )?;
        result
    }

    fn capture_session(
        &mut self,
        session: &str,
        url: &str,
        host: &str,
        output: &Path,
        username: Option<&str>,
        password: Option<&str>,
    ) -> Result<(String, Option<String>), String> {
        self.call(Some(session), "Page.enable", json!({}))?;
        self.call(
            Some(session),
            "Fetch.enable",
            json!({"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}),
        )?;
        self.call(
            Some(session),
            "Emulation.setDeviceMetricsOverride",
            json!({"width": 1280, "height": 800, "deviceScaleFactor": 1, "mobile": false}),
        )?;
        self.authorization = match (username, password) {
            (Some(username), Some(password)) => Some(format!(
                "Basic {}",
                crate::digest::base64_encode(format!("{username}:{password}").as_bytes())
            )),
            _ => None,
        };
        self.host_guard = host.to_owned();
        self.capture_origin = network_origin(url);
        self.dom_ready = false;
        let started = self.call(Some(session), "Page.navigate", json!({"url": url}))?;
        if started.get("errorText").is_some() {
            return Ok((
                String::new(),
                Some(
                    self.capture_network
                        .as_ref()
                        .and_then(|network| network.navigation_error.clone())
                        .unwrap_or_else(|| "Navigation returned no HTTP response".into()),
                ),
            ));
        }
        if self.wait_dom(Duration::from_secs(10)).is_err() {
            return Ok((String::new(), Some("Navigation timed out".into())));
        }
        let paint = Instant::now() + Duration::from_millis(800);
        while Instant::now() < paint {
            let _ = self.pump();
            thread::sleep(Duration::from_millis(20));
        }
        let title = self
            .call(
                Some(session),
                "Runtime.evaluate",
                json!({"expression": "document.title", "returnByValue": true}),
            )
            .ok()
            .and_then(|value| {
                value
                    .pointer("/result/value")
                    .and_then(|value| value.as_str())
                    .map(|title| title.chars().take(500).collect())
            })
            .unwrap_or_default();
        let shot = self.call(
            Some(session),
            "Page.captureScreenshot",
            json!({"format": "png"}),
        )?;
        let Some(encoded) = shot.get("data").and_then(|value| value.as_str()) else {
            return Ok((title, Some("Screenshot data was missing".into())));
        };
        let bytes = crate::digest::base64_decode(encoded)
            .ok_or_else(|| "Screenshot data was not valid".to_owned())?;
        if bytes.len() > 5 * 1024 * 1024 || !bytes.starts_with(PNG_SIGNATURE) {
            return Ok((title, Some("Screenshot exceeds 5 MiB".into())));
        }
        write_private(output, &bytes)?;
        Ok((title, None))
    }

    pub fn print_html(&mut self, html: &str) -> Result<Vec<u8>, String> {
        self.capture_network = None;
        let (_target, session) = self.attach("about:blank")?;
        self.call(Some(&session), "Page.enable", json!({}))?;
        self.call(
            Some(&session),
            "Fetch.enable",
            json!({"patterns": [{"urlPattern": "*", "requestStage": "Request"}]}),
        )?;
        self.allow_local = true;
        self.host_guard.clear();
        self.strict_origin = false;
        self.capture_origin = None;
        self.authorization = None;
        let tree = self.call(Some(&session), "Page.getFrameTree", json!({}))?;
        let frame = tree
            .pointer("/frameTree/frame/id")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_owned();
        self.dom_ready = false;
        self.call(
            Some(&session),
            "Page.setDocumentContent",
            json!({"frameId": frame, "html": html}),
        )?;
        let _ = self.wait_dom(Duration::from_secs(5));
        let printed = self.call(Some(&session), "Page.printToPDF", json!({
            "paperWidth": 8.27,
            "paperHeight": 11.69,
            "marginTop": 16.0 / 25.4,
            "marginBottom": 16.0 / 25.4,
            "marginLeft": 12.0 / 25.4,
            "marginRight": 12.0 / 25.4,
            "printBackground": true,
            "displayHeaderFooter": true,
            "headerTemplate": "<div style=\"width:100%;font-size:9px;color:#5d6f66;padding:0 14mm;font-family:sans-serif;display:flex;justify-content:space-between;\"><span>Cumo · Security assessment</span><span>Local workspace</span></div>",
            "footerTemplate": "<div style=\"width:100%;font-size:9px;color:#5d6f66;padding:0 14mm;font-family:sans-serif;display:flex;justify-content:space-between;\"><span>Confidential · Assessment evidence · Cumo</span><span>Page <span class=\"pageNumber\"></span> of <span class=\"totalPages\"></span></span></div>"
        }))?;
        let encoded = printed
            .get("data")
            .and_then(|value| value.as_str())
            .ok_or("PDF rendering failed.")?;
        let bytes = crate::digest::base64_decode(encoded).ok_or("PDF rendering failed.")?;
        if !bytes.starts_with(b"%PDF") {
            return Err("PDF rendering failed.".into());
        }
        Ok(bytes)
    }

    fn attach(&mut self, url: &str) -> Result<(String, String), String> {
        self.attach_in_context(url, None)
    }

    fn attach_in_context(
        &mut self,
        url: &str,
        context: Option<&str>,
    ) -> Result<(String, String), String> {
        let mut params = json!({"url": url});
        if let Some(context) = context {
            params["browserContextId"] = json!(context);
        }
        let target = self.call(None, "Target.createTarget", params)?;
        let target_id = target
            .get("targetId")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_owned();
        let attached = self.call(
            None,
            "Target.attachToTarget",
            json!({"targetId": target_id, "flatten": true}),
        )?;
        let session = attached
            .get("sessionId")
            .and_then(|value| value.as_str())
            .unwrap_or("")
            .to_owned();
        Ok((target_id, session))
    }

    fn wait_dom(&mut self, budget: Duration) -> Result<(), String> {
        let deadline = Instant::now() + budget;
        while !self.dom_ready && Instant::now() < deadline {
            self.pump()?;
            thread::sleep(Duration::from_millis(20));
        }
        if self.dom_ready {
            Ok(())
        } else {
            Err("Navigation timed out".into())
        }
    }

    fn call(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<Value, String> {
        let id = self.next_id;
        self.next_id += 1;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        self.send(&message)?;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if Instant::now() >= deadline {
                return Err(format!("{method} timed out"));
            }
            if let Some(incoming) = self.try_recv()? {
                if incoming.get("id").and_then(|value| value.as_u64()) == Some(id) {
                    if let Some(error) = incoming.get("error") {
                        return Err(format!("{method} failed: {error}"));
                    }
                    return Ok(incoming.get("result").cloned().unwrap_or(Value::Null));
                }
                if incoming.get("id").is_none() {
                    self.handle_event(&incoming)?;
                }
            } else if Instant::now() >= deadline {
                return Err(format!("{method} timed out"));
            } else {
                thread::sleep(Duration::from_millis(15));
            }
        }
    }

    fn pump(&mut self) -> Result<(), String> {
        if let Some(message) = self.try_recv()?
            && message.get("id").is_none()
        {
            self.handle_event(&message)?;
        }
        Ok(())
    }

    fn handle_event(&mut self, message: &Value) -> Result<(), String> {
        let method = message
            .get("method")
            .and_then(|value| value.as_str())
            .unwrap_or("");
        let session = message
            .get("sessionId")
            .and_then(|value| value.as_str())
            .map(str::to_owned);
        if method == "Page.domContentEventFired" || method == "Page.loadEventFired" {
            self.dom_ready = true;
        }
        if method == "Page.javascriptDialogOpening" {
            let _ = self.dispatch(
                session.as_deref(),
                "Page.handleJavaScriptDialog",
                json!({"accept": false}),
            );
        }
        if method == "Fetch.requestPaused" {
            let request_id = message
                .pointer("/params/requestId")
                .and_then(|value| value.as_str())
                .unwrap_or("")
                .to_owned();
            let url = message
                .pointer("/params/request/url")
                .and_then(|value| value.as_str())
                .unwrap_or("");
            let (scheme, host) = split_origin(url);
            let allowed = matches!(scheme.as_str(), "http" | "https" | "data" | "blob")
                || (self.allow_local && matches!(scheme.as_str(), "about" | "file"));
            let cross_host = !self.host_guard.is_empty()
                && !host.is_empty()
                && !host.eq_ignore_ascii_case(&self.host_guard);
            let cross_origin = self.strict_origin
                && matches!(scheme.as_str(), "http" | "https")
                && network_origin(url) != self.capture_origin;
            if !allowed || cross_host || cross_origin {
                self.note_capture_block(message);
                let _ = self.dispatch(
                    session.as_deref(),
                    "Fetch.failRequest",
                    json!({"requestId": request_id, "errorReason": "BlockedByClient"}),
                );
            } else {
                if matches!(scheme.as_str(), "http" | "https") {
                    if let Some(response) = self.capture_response(message) {
                        self.dispatch(session.as_deref(), "Fetch.fulfillRequest", response)?;
                    } else {
                        self.dispatch(
                            session.as_deref(),
                            "Fetch.failRequest",
                            json!({"requestId":request_id,"errorReason":"BlockedByClient"}),
                        )?;
                    }
                } else {
                    self.dispatch(
                        session.as_deref(),
                        "Fetch.continueRequest",
                        json!({"requestId":request_id}),
                    )?;
                }
            }
        }
        Ok(())
    }

    // Event replies must not recursively read the command pipe: a nested call
    // can consume and discard the response awaited by the outer command.
    fn dispatch(
        &mut self,
        session: Option<&str>,
        method: &str,
        params: Value,
    ) -> Result<(), String> {
        let id = self.next_id;
        self.next_id += 1;
        let mut message = json!({"id": id, "method": method, "params": params});
        if let Some(session) = session {
            message["sessionId"] = json!(session);
        }
        self.send(&message)
    }

    fn send(&mut self, message: &Value) -> Result<(), String> {
        let mut bytes = serde_json::to_vec(message).map_err(|error| error.to_string())?;
        bytes.push(0);
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut sent = 0;
        while sent < bytes.len() {
            if Instant::now() >= deadline {
                return Err("Browser pipe write timed out".into());
            }
            match self.writer.write(&bytes[sent..]) {
                Ok(0) => return Err("Browser closed the DevTools pipe".into()),
                Ok(n) => sent += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    let mut chunk = [0u8; 65536];
                    match self.reader.read(&mut chunk) {
                        Ok(0) => return Err("Browser closed the DevTools pipe".into()),
                        Ok(n) => self.buffer.extend_from_slice(&chunk[..n]),
                        Err(e)
                            if matches!(
                                e.kind(),
                                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                            ) => {}
                        Err(e) => return Err(format!("Browser pipe read: {e}")),
                    }
                    if self.buffer.len() > 32 * 1024 * 1024 {
                        return Err("Browser message is too large".into());
                    }
                    thread::sleep(Duration::from_millis(1));
                }
                Err(e) => return Err(format!("Browser pipe write: {e}")),
            }
        }
        Ok(())
    }

    fn try_recv(&mut self) -> Result<Option<Value>, String> {
        let mut chunk = [0u8; 65536];
        loop {
            match self.reader.read(&mut chunk) {
                Ok(0) => return Err("Browser closed the DevTools pipe".into()),
                Ok(size) => self.buffer.extend_from_slice(&chunk[..size]),
                Err(error)
                    if error.kind() == io::ErrorKind::WouldBlock
                        || error.kind() == io::ErrorKind::Interrupted =>
                {
                    break;
                }
                Err(error) => return Err(format!("Browser pipe read: {error}")),
            }
        }
        let Some(end) = self.buffer.iter().position(|byte| *byte == 0) else {
            if self.buffer.len() > 32 * 1024 * 1024 {
                return Err("Browser message is too large".into());
            }
            return Ok(None);
        };
        let message = serde_json::from_slice(&self.buffer[..end])
            .map_err(|error| format!("Browser message: {error}"))?;
        self.buffer.drain(..=end);
        Ok(Some(message))
    }
}

impl Drop for Browser {
    fn drop(&mut self) {
        if self.network_isolated {
            // SAFETY: this browser owns the dedicated process group created before exec.
            unsafe { kill(-(self.child.id() as i32), 9) };
        } else {
            let _ = Command::new("kill")
                .args(["-TERM", "--", &format!("-{}", self.child.id())])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.profile);
    }
}

fn chromium_executable() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("CUMO_CHROMIUM") {
        let path = PathBuf::from(path);
        if path.is_file() {
            return Some(path);
        }
    }
    let path = std::env::var_os("PATH")?;
    for directory in std::env::split_paths(&path) {
        for name in [
            "chromium",
            "chromium-browser",
            "google-chrome",
            "google-chrome-stable",
        ] {
            let candidate = directory.join(name);
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn network_origin(url: &str) -> Option<String> {
    let target = crate::targets::Target::parse(url).ok()?;
    Some(crate::targets::http_url(
        target.scheme.as_deref()?,
        &target.host,
        target.port?,
        "/",
    ))
}

fn split_origin(url: &str) -> (String, String) {
    if url.starts_with("data:") {
        return ("data".into(), String::new());
    }
    if url.starts_with("about:") {
        return ("about".into(), String::new());
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return (String::new(), String::new());
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if let Some(host) = authority.strip_prefix('[') {
        host.split(']').next().unwrap_or("").to_owned()
    } else {
        authority.split(':').next().unwrap_or("").to_owned()
    };
    (scheme.to_owned(), host)
}

fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map_err(|error| format!("Save screenshot: {error}"))?;
    file.write_all(bytes)
        .map_err(|error| format!("Save screenshot: {error}"))
}

fn unprivileged_account() -> Option<(u32, u32)> {
    if unsafe { geteuid() } != 0 {
        return None;
    }
    if let Ok(uid) = std::env::var("SUDO_UID")
        && let Ok(uid) = uid.parse::<u32>()
        && uid > 0
        && let Some(account) = passwd_uid(uid)
        && account.1 > 0
    {
        return Some(account);
    }
    passwd_name("nobody").filter(|account| account.0 > 0 && account.1 > 0)
}

fn passwd_uid(uid: u32) -> Option<(u32, u32)> {
    passwd_lines()
        .find(|(_, line_uid, _)| *line_uid == uid)
        .map(|(_, uid, gid)| (uid, gid))
}

fn passwd_name(name: &str) -> Option<(u32, u32)> {
    passwd_lines()
        .find(|(line_name, _, _)| line_name == name)
        .map(|(_, uid, gid)| (uid, gid))
}

fn passwd_lines() -> impl Iterator<Item = (String, u32, u32)> {
    let text = fs::read_to_string("/etc/passwd").unwrap_or_default();
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split(':');
            let name = fields.next()?.to_owned();
            let uid = fields.nth(1)?.parse().ok()?;
            let gid = fields.next()?.parse().ok()?;
            Some((name, uid, gid))
        })
        .collect::<Vec<_>>()
        .into_iter()
}

fn set_nonblocking(fd: i32) {
    unsafe {
        let flags = fcntl(fd, 3, 0);
        if flags >= 0 {
            fcntl(fd, 4, flags | 0o4000);
        }
    }
}

unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn dup2(oldfd: i32, newfd: i32) -> i32;
    fn close(fd: i32) -> i32;
    fn fcntl(fd: i32, cmd: i32, arg: i32) -> i32;
    fn setgroups(size: usize, list: *const u32) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
    fn geteuid() -> u32;
    fn chown(path: *const i8, uid: u32, gid: u32) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn capture_origins_distinguish_ports_and_canonicalize_ipv6() {
        assert_eq!(
            network_origin("http://[::1]:8080/path?q=1").unwrap(),
            "http://[::1]:8080/"
        );
        assert_eq!(
            network_origin("https://example.test/"),
            network_origin("https://EXAMPLE.test:443/app")
        );
        assert_ne!(
            network_origin("http://127.0.0.1:80/"),
            network_origin("http://127.0.0.1:8080/")
        );
        assert!(network_origin("data:text/html,fixture").is_none());
    }
    #[test]
    fn strict_screenshot_blocks_cross_origin_subresources() {
        assert_screenshot_scope(true, "127.0.0.1");
    }
    #[test]
    fn screenshot_blocks_cross_host_subresources_without_strict_mode() {
        assert_screenshot_scope(false, "127.0.0.2");
    }
    fn assert_screenshot_scope(strict: bool, foreign_host: &str) {
        use std::net::TcpListener;
        let foreign = TcpListener::bind((foreign_host, 0)).unwrap();
        foreign.set_nonblocking(true).unwrap();
        let origin = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", origin.local_addr().unwrap());
        let body = format!(
            "<title>ScopedFixture</title><img src='http://{}/outside.png'>",
            foreign.local_addr().unwrap()
        );
        let server = thread::spawn(move || {
            let (mut stream, _) = origin.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut request = [0; 4096];
            let _ = stream.read(&mut request);
            write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()).unwrap();
        });
        let output =
            std::env::temp_dir().join(format!("cumo-scoped-shot-{}.png", std::process::id()));
        let mut browser = Browser::launch().expect("chromium");
        browser.set_strict_capture_origin(strict);
        let (title, error) = browser.capture(&url, &output, None, None).unwrap();
        server.join().unwrap();
        assert!(error.is_none(), "{error:?}");
        assert_eq!(title, "ScopedFixture");
        assert!(
            foreign.accept().is_err(),
            "screenshot contacted a foreign origin"
        );
        let _ = fs::remove_file(output);
    }
    #[test]
    fn screenshot_and_pdf_use_chromium_directly() {
        let mut browser = Browser::launch().expect("chromium");
        let directory = std::env::temp_dir().join(format!("cumo-shot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).unwrap();
        let output = directory.join("page.png");
        let (title, error) = browser
            .capture(
                "data:text/html,<title>CumoFixture</title><p>ok</p>",
                &output,
                None,
                None,
            )
            .unwrap();
        assert!(error.is_none(), "{error:?}");
        assert_eq!(title, "CumoFixture");
        let bytes = fs::read(&output).unwrap();
        assert!(bytes.starts_with(PNG_SIGNATURE));
        let pdf = browser
            .print_html("<html><body><h1>Cumo</h1></body></html>")
            .unwrap();
        assert!(pdf.starts_with(b"%PDF"));
        let _ = fs::remove_dir_all(&directory);
    }
}
