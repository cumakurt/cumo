// SPDX-License-Identifier: AGPL-3.0-only
//! Live loopback identity fixture: CSRF, cookie rotation, role scope and secret lifetime.
use crate::{smoke::App, util::Temporary};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};
#[derive(Default)]
struct Records {
    requests: Vec<(String, String, String)>,
    posts: usize,
    csrf: usize,
}
struct Identity {
    port: u16,
    records: Arc<Mutex<Records>>,
    stop: Arc<AtomicBool>,
    worker: Option<thread::JoinHandle<Result<(), String>>>,
}
impl Identity {
    fn start() -> Result<Self, String> {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        let records = Arc::new(Mutex::new(Records::default()));
        let stop = Arc::new(AtomicBool::new(false));
        let state = records.clone();
        let stopping = stop.clone();
        let worker = thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((peer, _)) => handle(peer, port, &state)?,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5))
                    }
                    Err(e) => return Err(e.to_string()),
                }
            }
            Ok(())
        });
        Ok(Self {
            port,
            records,
            stop,
            worker: Some(worker),
        })
    }
    fn count(&self) -> usize {
        self.records.lock().unwrap().requests.len()
    }
    fn posts(&self) -> usize {
        self.records.lock().unwrap().posts
    }
    fn finish(mut self) -> Result<(), String> {
        self.stop.store(true, Ordering::SeqCst);
        self.worker
            .take()
            .unwrap()
            .join()
            .map_err(|_| "Identity fixture panicked")?
    }
}
impl Drop for Identity {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}
fn header<'a>(head: &'a str, name: &str) -> &'a str {
    head.lines()
        .skip(1)
        .find_map(|line| {
            line.split_once(':')
                .filter(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, v)| v.trim())
        })
        .unwrap_or("")
}
fn decode(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => out.push(b' '),
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("Invalid fixture form escape".into());
                }
                out.push(u8::from_str_radix(&value[i + 1..i + 3], 16).map_err(|e| e.to_string())?);
                i += 2;
            }
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8(out).map_err(|e| e.to_string())
}
fn handle(mut peer: TcpStream, port: u16, records: &Mutex<Records>) -> Result<(), String> {
    peer.set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    peer.set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut byte = [0];
        peer.read_exact(&mut byte).map_err(|e| e.to_string())?;
        head.push(byte[0]);
        if head.len() > 16384 {
            return Err("Oversized fixture headers".into());
        }
    }
    let head = String::from_utf8(head).map_err(|e| e.to_string())?;
    let mut line = head
        .lines()
        .next()
        .ok_or("Missing fixture request")?
        .split_whitespace();
    let method = line.next().ok_or("Missing method")?;
    let path = line.next().ok_or("Missing path")?;
    let authorization = header(&head, "Authorization");
    let cookie = header(&head, "Cookie");
    let mut records = records.lock().map_err(|e| e.to_string())?;
    records
        .requests
        .push((path.into(), authorization.into(), cookie.into()));
    let (mut status, mut media, mut set_cookie) = (200, "text/plain", String::new());
    let body: String;
    if method == "GET" && path == "/app/login" {
        records.csrf += 1;
        let csrf = format!("CLI_CSRF_{}_PRIVATE_SAMPLE", records.csrf);
        body = format!(
            "<form id='login' method='post' action='/app/login-commit'><input id='user' name='user'><input id='password' name='password' type='password'><input name='csrf' type='hidden' value='{csrf}'><button type='submit'>Sign in</button></form>"
        );
        media = "text/html";
        set_cookie = format!("login_csrf={csrf}; Path=/app; SameSite=Strict");
    } else if method == "GET" && path == "/app/browser-me" {
        let allowed = cookie
            .split("; ")
            .any(|v| v == "browser_session=CLI_BROWSER_COOKIE_SAMPLE");
        status = if allowed { 200 } else { 401 };
        body = if allowed {
            "identity:browser_admin"
        } else {
            "denied"
        }
        .into();
    } else if method == "GET" {
        let allowed = authorization == "Bearer CLI_PRIVATE_SAMPLE";
        status = if allowed { 200 } else { 401 };
        body = if allowed {
            if path == "/app/me" {
                "identity:admin"
            } else {
                "role content"
            }
        } else {
            "denied"
        }
        .into();
        media = "application/json";
    } else if method == "POST" {
        assert_eq!(path, "/app/login-commit");
        assert!(authorization.is_empty());
        assert_eq!(
            header(&head, "Content-Type"),
            "application/x-www-form-urlencoded"
        );
        assert_eq!(header(&head, "Origin"), format!("http://127.0.0.1:{port}"));
        let length = header(&head, "Content-Length")
            .parse::<usize>()
            .map_err(|e| e.to_string())?;
        assert!((1..=8192).contains(&length));
        let mut bytes = vec![0; length];
        peer.read_exact(&mut bytes).map_err(|e| e.to_string())?;
        let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
        let mut fields = std::collections::BTreeMap::<String, Vec<String>>::new();
        for field in text.split('&') {
            let (key, value) = field.split_once('=').ok_or("Invalid fixture form")?;
            fields.entry(decode(key)?).or_default().push(decode(value)?);
        }
        let csrf = format!("CLI_CSRF_{}_PRIVATE_SAMPLE", records.csrf);
        assert_eq!(
            fields,
            std::collections::BTreeMap::from([
                ("user".into(), vec!["CLI_BROWSER_USER_SAMPLE".into()]),
                (
                    "password".into(),
                    vec!["CLI_BROWSER_PASSWORD_SAMPLE".into()]
                ),
                ("csrf".into(), vec![csrf.clone()])
            ])
        );
        assert_eq!(cookie, format!("login_csrf={csrf}"));
        records.posts += 1;
        body = "<h1>Ready</h1>".into();
        media = "text/html";
        set_cookie =
            "browser_session=CLI_BROWSER_COOKIE_SAMPLE; Path=/app; HttpOnly; SameSite=Strict"
                .into();
    } else {
        return Err("Unexpected fixture method".into());
    }
    let cookie = if set_cookie.is_empty() {
        String::new()
    } else {
        format!("Set-Cookie: {set_cookie}\r\n")
    };
    peer.write_all(format!("HTTP/1.1 {status} Fixture\r\nContent-Type: {media}\r\n{cookie}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).map_err(|e|e.to_string())
}
fn no_secrets(app: &mut App, directory: &Path, markers: &[&str]) -> Result<(), String> {
    let mut contents = vec![
        app.request("GET", "/api/export", Value::Null, true)?
            .to_string(),
        app.request("GET", "/api/state", Value::Null, true)?
            .to_string(),
        app.request("GET", "/api/native/web-sessions", Value::Null, true)?
            .to_string(),
    ];
    fn visit(path: &Path, out: &mut Vec<String>) -> Result<(), String> {
        for item in fs::read_dir(path).map_err(|e| e.to_string())? {
            let path = item.map_err(|e| e.to_string())?.path();
            if path.is_dir() {
                visit(&path, out)?;
            } else if path.file_name().is_some_and(|v| v == "workspace.json") {
                out.push(fs::read_to_string(path).map_err(|e| e.to_string())?);
            }
        }
        Ok(())
    }
    visit(directory, &mut contents)?;
    for content in contents {
        for marker in markers {
            assert!(
                !content.contains(marker),
                "Private session marker persisted: {marker}"
            );
        }
    }
    Ok(())
}
pub fn run(root: &Path, binary: &Path) -> Result<(), String> {
    let identity = Identity::start()?;
    let port = identity.port;
    let directory = Temporary::new("cumo-session-cli")?;
    let mut app = App::start(binary, &directory.0)?;
    let example: Value = serde_json::from_slice(
        &fs::read(root.join("examples/sample-tasks.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut task = example["tasks"][0].clone();
    let mut service = task["assets"][0]["services"][0].clone();
    for (key, value) in [
        ("port", json!(port)),
        ("protocol", json!("tcp")),
        ("name", json!("http")),
        ("basis", json!("Controlled fixture")),
        ("evidence", json!("Controlled loopback identity")),
        ("fingerprint", json!({})),
        ("desktop_captures", json!([])),
        ("exposure_observations", json!([])),
        ("web_probe_error", Value::Null),
    ] {
        service[key] = value;
    }
    service["web_pages"] = json!([{"url":format!("http://127.0.0.1:{port}/"),"scheme":"http","status_code":200,"content_type":"application/json","title":"","screenshot":null,"screenshot_error":null,"authenticated":false}]);
    for (key, value) in [
        ("targets", json!("127.0.0.1")),
        ("exclusions", json!("")),
        ("ports", json!(port.to_string())),
        ("status", json!("imported")),
        ("checked", json!(0)),
        ("total", json!(1)),
        ("findings", json!([])),
        ("advanced", json!({})),
        ("http_proxy", json!("")),
        ("network_interface", json!("")),
        ("custom_rule_snapshot", json!([])),
        ("rule_ids", Value::Null),
        ("assets", json!([{"host":"127.0.0.1","services":[service]}])),
    ] {
        task[key] = value;
    }
    assert_eq!(
        app.request(
            "POST",
            "/api/import",
            json!({"version":1,"tasks":[task]}),
            true
        )?["imported"],
        1
    );
    let task_id = app.request("GET", "/api/state", Value::Null, true)?["tasks"][0]["id"].clone();
    let config = json!({"task_id":task_id,"host":"127.0.0.1","port":port,"scheme":"http","root":"/app","ttl_seconds":300,"role":{"name":"admin","authorization":"Bearer CLI_PRIVATE_SAMPLE","cookie":"cli_session=CLI_COOKIE_SAMPLE"},"browser_storage":[{"area":"local","key":"access_token","value":{"source":"literal","value":"CLI_STORAGE_SAMPLE"}}],"browser_journey":{"initial":{"path":"/app/","element":{"selector":"#ready"}},"steps":[{"action":{"type":"fill","element":{"selector":"#search"},"value":{"source":"literal","value":"CLI_JOURNEY_PRIVATE"}},"expect":{"path":"/app/","element":{"selector":"#ready"}}}]},"assertion":{"path":"/app/me","status":200,"contains":"identity:admin"}});
    let created = app.request(
        "POST",
        "/api/native/web-sessions/create",
        config.clone(),
        true,
    )?;
    assert_eq!(created["session"]["state"], "ready");
    assert_eq!(created["network_requests"], 1);
    assert_eq!(created["session"]["browser_journey_steps"], 1);
    let session_id = created["session"]["id"].clone();
    let sessions = app.request("GET", "/api/native/web-sessions", Value::Null, true)?;
    assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);
    assert_eq!(sessions["sessions"][0]["id"], session_id);
    let role_config = json!({"task_id":task_id,"host":"127.0.0.1","port":port,"scheme":"http","roles":[{"name":"admin","session_id":session_id}],"routes":[{"path":"/app/data","denied_roles":["anonymous"]}]});
    let report = app.request(
        "POST",
        "/api/detection/web/assess",
        role_config.clone(),
        true,
    )?;
    assert_eq!(report["transport"], "native-pinned-verified-v1");
    assert_eq!(report["requests"], 3);
    assert_eq!(report["checks"][0]["outcome"], "checked");
    assert_eq!(report["checks"][1]["outcome"], "observed");
    assert_eq!(report["checks"][1]["session_id"], session_id);
    assert!(
        app.request(
            "POST",
            "/api/native/web-sessions/refresh",
            json!({"id":session_id}),
            false
        )?
        .as_str()
        .unwrap()
        .contains("No explicit refresh")
    );
    assert_eq!(
        app.request("GET", "/api/native/web-sessions", Value::Null, true)?["sessions"][0]["state"],
        "ready"
    );
    no_secrets(
        &mut app,
        &directory.0,
        &[
            "CLI_PRIVATE_SAMPLE",
            "CLI_COOKIE_SAMPLE",
            "CLI_STORAGE_SAMPLE",
            "CLI_JOURNEY_PRIVATE",
            "identity:admin",
            "role content",
        ],
    )?;
    {
        let records = identity.records.lock().unwrap();
        assert!(
            records
                .requests
                .iter()
                .all(|(path, _, _)| path.starts_with("/app/"))
        );
        assert!(
            records
                .requests
                .iter()
                .filter(|(_, auth, _)| !auth.is_empty())
                .all(|(_, _, cookie)| cookie == "cli_session=CLI_COOKIE_SAMPLE")
        );
    }
    let native_config = json!({"enabled":true,"sessions":[{"id":session_id,"role":"admin"}]});
    let native_task = json!({"name":"Scoped session discovery","targets":format!("http://127.0.0.1:{port}/app/"),"ports":port.to_string(),"assessments":true,"nuclei":false,"advanced":{"web_scanner":native_config}});
    assert_eq!(
        app.request("POST", "/api/scan/preview", native_task.clone(), true)?["resolved"],
        false
    );
    for kind in 0..3 {
        let mut invalid = native_task.clone();
        match kind {
            0 => invalid["ports"] = json!(format!("{port},1")),
            1 => invalid["advanced"]["udp"] = json!(true),
            _ => {
                invalid["advanced"]["web_scanner"]["browser"] =
                    json!({"enabled":true,"max_states":1})
            }
        };
        app.request("POST", "/api/scan/preview", invalid, false)?;
    }
    let mut browser_task = native_task.clone();
    browser_task["advanced"]["web_scanner"]["browser"] = json!({"enabled":true});
    assert_eq!(
        app.request("POST", "/api/scan/preview", browser_task.clone(), true)?["resolved"],
        false
    );
    let browser_id = app.request("POST", "/api/tasks", browser_task, true)?["id"].clone();
    let queued_id = app.request("POST", "/api/tasks", native_task, true)?["id"].clone();
    let state = app.request("GET", "/api/state", Value::Null, true)?;
    let queued = state["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == queued_id)
        .unwrap();
    assert_eq!(
        queued["advanced"]["web_scanner"]["sessions"],
        native_config["sessions"]
    );
    assert!(!queued.to_string().contains("CLI_PRIVATE_SAMPLE"));
    app.close()?;
    let mut app = App::start(binary, &directory.0)?;
    assert!(
        app.request("GET", "/api/native/web-sessions", Value::Null, true)?["sessions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let state = app.request("GET", "/api/state", Value::Null, true)?;
    for id in [&queued_id, &browser_id] {
        let task = state["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["id"] == *id)
            .unwrap();
        assert_eq!(
            task["advanced"]["web_scanner"]["sessions"],
            native_config["sessions"]
        );
        if *id == browser_id {
            assert_eq!(task["advanced"]["web_scanner"]["browser"]["enabled"], true);
        }
        app.request(
            "POST",
            &format!("/api/tasks/{}/delete", id.as_str().unwrap()),
            json!({}),
            true,
        )?;
    }
    let before = identity.count();
    let report = app.request("POST", "/api/detection/web/assess", role_config, true)?;
    assert_eq!(report["requests"], 1);
    assert_eq!(identity.count(), before + 1);
    assert_eq!(report["checks"][1]["outcome"], "not_tested");
    assert!(report["checks"][1]["status_code"].is_null());
    let mut invalid = config.clone();
    invalid["scheme"] = json!("https");
    assert!(
        app.request("POST", "/api/native/web-sessions/create", invalid, false)?
            .as_str()
            .unwrap()
            .contains("not observed")
    );
    let created = app.request("POST", "/api/native/web-sessions/create", config, true)?;
    assert_eq!(
        app.request(
            "POST",
            "/api/native/web-sessions/revoke",
            json!({"id":created["session"]["id"]}),
            true
        )?["session"]["state"],
        "revoked"
    );
    let browser = json!({"task_id":task_id,"host":"127.0.0.1","port":port,"scheme":"http","root":"/app","ttl_seconds":300,"role":{"name":"browser_admin"},"assertion":{"path":"/app/browser-me","status":200,"contains":"identity:browser_admin"},"browser_login":{"start":"/app/login","steps":[{"type":"fill","element":{"selector":"#user"},"value":{"source":"literal","value":"CLI_BROWSER_USER_SAMPLE"}},{"type":"fill","element":{"selector":"#password"},"value":{"source":"literal","value":"CLI_BROWSER_PASSWORD_SAMPLE"}},{"type":"submit","element":{"selector":"#login"},"permit":{"path":"/app/login-commit","encoding":"form","fields":{"user":null,"password":null,"csrf":null}}}]}});
    let before = identity.count();
    for kind in 0..4 {
        let mut invalid = browser.clone();
        match kind {
            0 => invalid["browser_login"]["start"] = json!("/outside/login"),
            1 => invalid["browser_login"]["steps"][2]["permit"]["path"] = json!("/outside/commit"),
            2 => invalid["browser_login"]["steps"][2]["permit"]["fields"] = json!({}),
            _ => {
                invalid["browser_login"]["steps"][2]["permit"]["encoding"] =
                    json!("unsupported-encoding")
            }
        };
        app.request("POST", "/api/native/web-sessions/create", invalid, false)?;
        assert_eq!(identity.count(), before);
        assert_eq!(identity.posts(), 0);
    }
    let created = app.request("POST", "/api/native/web-sessions/create", browser, true)?;
    let session = &created["session"];
    assert_eq!(session["state"], "ready");
    assert_eq!(session["browser_login_steps"], 3);
    assert_eq!(created["network_requests"], 3);
    assert_eq!(identity.count(), before + 3);
    assert_eq!(identity.posts(), 1);
    {
        let records = identity.records.lock().unwrap();
        let last = records.requests.last().unwrap();
        assert_eq!(last.0, "/app/browser-me");
        assert!(last.2.contains("browser_session=CLI_BROWSER_COOKIE_SAMPLE"));
    }
    let sessions = app.request("GET", "/api/native/web-sessions", Value::Null, true)?;
    assert!(
        sessions["sessions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v["id"] == session["id"] && v["browser_login_steps"] == 3)
    );
    no_secrets(
        &mut app,
        &directory.0,
        &[
            "CLI_BROWSER_USER_SAMPLE",
            "CLI_BROWSER_PASSWORD_SAMPLE",
            "CLI_CSRF_",
            "CLI_BROWSER_COOKIE_SAMPLE",
            "identity:browser_admin",
            "#password",
            "/app/login-commit",
        ],
    )?;
    assert_eq!(
        app.request(
            "POST",
            "/api/native/web-sessions/revoke",
            json!({"id":session["id"]}),
            true
        )?["session"]["state"],
        "revoked"
    );
    app.close()?;
    let mut app = App::start(binary, &directory.0)?;
    assert!(
        app.request("GET", "/api/native/web-sessions", Value::Null, true)?["sessions"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    app.close()?;
    identity.finish()?;
    println!(
        "Passed web sessions CLI: protected assertions, role references, current CSRF/cookie rotation, invalid scope before I/O, ephemeral secrets and restart"
    );
    Ok(())
}
