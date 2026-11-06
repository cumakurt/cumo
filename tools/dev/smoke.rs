// SPDX-License-Identifier: AGPL-3.0-only
//! Compiled stdio API contracts. Stdio does not start scheduler or scan workers.
use crate::{process::OwnedChild, util::Temporary};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::mpsc,
    time::Duration,
};
pub struct App {
    process: OwnedChild,
    responses: mpsc::Receiver<Result<Value, String>>,
}
impl App {
    pub fn start(binary: &Path, directory: &Path) -> Result<Self, String> {
        let mut command = Command::new(binary);
        command
            .args(["--stdio", "--data-dir"])
            .arg(directory)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        let mut process = OwnedChild::spawn(&mut command).map_err(|e| e.to_string())?;
        let stdout = process.child().stdout.take().ok_or("No stdio output")?;
        let (tx, responses) = mpsc::channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stdout).lines() {
                let response = line
                    .map_err(|e| e.to_string())
                    .and_then(|line| serde_json::from_str(&line).map_err(|e| e.to_string()));
                if tx.send(response).is_err() {
                    break;
                }
            }
        });
        Ok(Self { process, responses })
    }
    pub fn raw(&mut self, request: &Value) -> Result<Value, String> {
        let stdin = self
            .process
            .child()
            .stdin
            .as_mut()
            .ok_or("App input closed")?;
        writeln!(stdin, "{request}").map_err(|e| e.to_string())?;
        stdin.flush().map_err(|e| e.to_string())?;
        self.responses
            .recv_timeout(Duration::from_secs(30))
            .map_err(|e| format!("API response unavailable: {e}"))?
    }
    pub fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Value,
        success: bool,
    ) -> Result<Value, String> {
        let response = self.raw(&json!({"method":method,"path":path,"body":body}))?;
        if response["ok"] != success {
            return Err(format!("Unexpected {method} {path}: {response}"));
        }
        Ok(response[if success { "result" } else { "error" }].clone())
    }
    pub fn close(mut self) -> Result<(), String> {
        drop(self.process.child().stdin.take());
        if !self
            .process
            .wait(Duration::from_secs(10))
            .map_err(|e| e.to_string())?
            .success()
        {
            return Err("Stdio app exited unsuccessfully".into());
        }
        Ok(())
    }
}
pub fn binary(root: &Path, args: &[String]) -> Result<PathBuf, String> {
    let path = crate::option(args, "--binary")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("CUMO_TEST_BINARY").map(PathBuf::from))
        .unwrap_or_else(|| root.join("target/release/cumo"));
    path.canonicalize()
        .map_err(|e| format!("{}: {e}", path.display()))
}
fn expand(value: &Value, symbols: &BTreeMap<String, String>) -> Value {
    match value {
        Value::String(value) => {
            let mut result = value.clone();
            for (key, value) in symbols {
                result = result.replace(&format!("{{{{{key}}}}}"), value);
            }
            json!(result)
        }
        Value::Array(values) => Value::Array(values.iter().map(|v| expand(v, symbols)).collect()),
        Value::Object(values) => Value::Object(
            values
                .iter()
                .map(|(k, v)| (k.clone(), expand(v, symbols)))
                .collect(),
        ),
        _ => value.clone(),
    }
}
fn matches(
    expected: &Value,
    actual: &Value,
    symbols: &mut BTreeMap<String, String>,
    path: &str,
) -> Result<(), String> {
    let fail = || {
        format!(
            "API contract mismatch at {path}: expected {}, received {}",
            truncate(expected),
            truncate(actual)
        )
    };
    if let Some(kind) = expected.get("$type").and_then(Value::as_str) {
        return if match kind {
            "string" => actual.is_string(),
            "number" => actual.is_number(),
            "boolean" => actual.is_boolean(),
            "array" => actual.is_array(),
            _ => false,
        } {
            Ok(())
        } else {
            Err(fail())
        };
    }
    if let Some(values) = expected.get("$one_of").and_then(Value::as_array) {
        return if values.contains(actual) {
            Ok(())
        } else {
            Err(fail())
        };
    }
    if let Some(key) = expected.get("$bind").and_then(Value::as_str) {
        let value = actual.as_str().ok_or_else(fail)?;
        let prefix = expected["prefix"]
            .as_str()
            .ok_or("Binding prefix missing")?;
        let parts = value
            .strip_prefix(prefix)
            .ok_or_else(fail)?
            .split('-')
            .collect::<Vec<_>>();
        if parts.len() != 3 || parts.iter().any(|v| v.parse::<u64>().is_err()) {
            return Err(fail());
        }
        if let Some(old) = symbols.insert(key.into(), value.into())
            && old != value
        {
            return Err(fail());
        }
        return Ok(());
    }
    if let Some(subset) = expected.get("$subset").and_then(Value::as_object) {
        for (key, value) in subset {
            matches(
                value,
                actual.get(key).ok_or_else(fail)?,
                symbols,
                &format!("{path}/{key}"),
            )?;
        }
        return Ok(());
    }
    match (expected, actual) {
        (Value::Object(left), Value::Object(right)) => {
            if left.len() != right.len() {
                return Err(fail());
            }
            for (key, value) in left {
                matches(
                    value,
                    right.get(key).ok_or_else(fail)?,
                    symbols,
                    &format!("{path}/{key}"),
                )?;
            }
        }
        (Value::Array(left), Value::Array(right)) => {
            if left.len() != right.len() {
                return Err(fail());
            }
            for (i, (left, right)) in left.iter().zip(right).enumerate() {
                matches(left, right, symbols, &format!("{path}/{i}"))?;
            }
        }
        _ => {
            if expand(expected, symbols) != *actual {
                return Err(fail());
            }
        }
    }
    Ok(())
}
fn truncate(value: &Value) -> String {
    let text = value.to_string();
    text.chars().take(400).collect()
}
fn scenario(root: &Path, binary: &Path, name: &str) -> Result<(), String> {
    let doc: Value = serde_json::from_slice(
        &fs::read(root.join(format!("tests/contracts/{name}.json"))).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let directory = Temporary::new("cumo-stdio-contract")?;
    let mut app = None;
    let mut symbols = BTreeMap::new();
    let mut requests = 0;
    for (index, step) in doc["steps"]
        .as_array()
        .ok_or("Missing contract steps")?
        .iter()
        .enumerate()
    {
        if step["start"] == true {
            if let Some(previous) = app.take() {
                App::close(previous)?;
            }
            app = Some(App::start(binary, &directory.0)?);
            continue;
        }
        let request = expand(&step["request"], &symbols);
        let response = app
            .as_mut()
            .ok_or("Contract app not started")?
            .raw(&request)?;
        matches(
            &step["expected"],
            &response,
            &mut symbols,
            &format!("{name}/step{index}/{}", request["path"]),
        )?;
        requests += 1;
    }
    if let Some(app) = app {
        app.close()?;
    }
    println!(
        "Passed {name}: {requests} API contracts, including restart where declared; no scan workers"
    );
    Ok(())
}
pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    let binary = binary(root, args)?;
    let name = args.first().map(String::as_str).unwrap_or("all");
    for suite in [
        "native_discovery",
        "auxiliary_discovery",
        "scan_selection",
        "task_log",
        "web_findings",
    ] {
        if name == "all" || name == suite {
            scenario(root, &binary, suite)?;
        }
    }
    match name {
        "all" => {
            credential(root, &binary)?;
            crate::web_smoke::run(root, &binary)?;
            crate::session_smoke::run(root, &binary)?;
        }
        "credential" => credential(root, &binary)?,
        "web_scanner" => crate::web_smoke::run(root, &binary)?,
        "web_sessions" => crate::session_smoke::run(root, &binary)?,
        "native_discovery"
        | "auxiliary_discovery"
        | "scan_selection"
        | "task_log"
        | "web_findings" => {}
        _ => return Err(format!("Unknown smoke suite: {name}")),
    }
    Ok(())
}
pub fn credential(root: &Path, binary: &Path) -> Result<(), String> {
    let bytes = fs::read(binary).map_err(|e| e.to_string())?;
    let js = fs::read(root.join("ui/app.js")).map_err(|e| e.to_string())?;
    assert!(bytes.windows(js.len()).any(|window| window == js));
    let directory = Temporary::new("cumo-askpass")?;
    let secret = directory.0.join("askpass");
    crate::util::atomic_write(&secret, "synthetic-fixture-only\n")?;
    let prompt = "fixture@fixture.invalid's password: ";
    for explicit in [false, true] {
        let mut command = Command::new(binary);
        if explicit {
            command.arg("--ssh-askpass");
        }
        let output = command
            .arg(prompt)
            .env("CUMO_ASKPASS_FILE", &secret)
            .env("CUMO_ASKPASS_PROMPT", prompt)
            .output()
            .map_err(|e| e.to_string())?;
        assert!(output.status.success());
        assert_eq!(output.stdout, b"synthetic-fixture-only\n");
    }
    for denied in [
        "Enter new password: ",
        "Retype new password: ",
        "other@fixture.invalid's password: ",
    ] {
        let output = Command::new(binary)
            .arg(denied)
            .env("CUMO_ASKPASS_FILE", &secret)
            .env("CUMO_ASKPASS_PROMPT", prompt)
            .output()
            .map_err(|e| e.to_string())?;
        assert!(!output.status.success());
        assert!(!String::from_utf8_lossy(&output.stdout).contains("synthetic-fixture-only"));
        assert!(!String::from_utf8_lossy(&output.stderr).contains("synthetic-fixture-only"));
    }
    fs::write(&secret, "x".repeat(1026)).map_err(|e| e.to_string())?;
    let output = Command::new(binary)
        .arg(prompt)
        .env("CUMO_ASKPASS_FILE", &secret)
        .env("CUMO_ASKPASS_PROMPT", prompt)
        .output()
        .map_err(|e| e.to_string())?;
    assert!(!output.status.success() && output.stdout.is_empty());
    let mut app = App::start(binary, &directory.0.join("workspace"))?;
    let state = app.request("GET", "/api/state", Value::Null, true)?;
    assert_eq!(state["settings"]["nuclei"]["enabled"], true);
    assert_eq!(
        state["settings"]["nuclei"]["binary_path"],
        "/usr/local/cumo/nuclei/nuclei"
    );
    assert!(state.get("nuclei_status").is_some());
    assert_eq!(
        state["factory_credentials"]["profiles"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert!(!state["factory_credentials"].to_string().contains("calvin"));
    app.request("POST","/api/tasks",json!({"name":"Offline audit settings","targets":"127.0.0.1","ports":"15672","audit":{"enabled":true}}),true)?;
    let export = app.request("GET", "/api/export", Value::Null, true)?;
    let task = &export["tasks"][0];
    assert_eq!(task["nuclei"]["enabled"], true);
    assert_eq!(task["audit"]["enabled"], true);
    assert_eq!(task["audit"]["factory_defaults"], true);
    assert_eq!(task["status"], "queued");
    assert!(task["assets"].as_array().unwrap().is_empty());
    app.close()?;
    println!(
        "Passed credential CLI: askpass prompt/input bounds, redacted factory profiles, opt-in queued auditing"
    );
    Ok(())
}
