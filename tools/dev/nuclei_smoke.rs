// SPDX-License-Identifier: AGPL-3.0-only
//! Real Nuclei CLI/template validation; optional target is an isolated loopback fixture.
use crate::util;
use std::{
    fs,
    io::{Read, Write},
    net::TcpListener,
    path::Path,
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<Result<(), String>>>,
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
pub fn run(args: &[String]) -> Result<(), String> {
    let engine = Path::new(
        args.first()
            .ok_or("Usage: cumo-dev nuclei-smoke ENGINE [--loopback]")?,
    )
    .canonicalize()
    .map_err(|e| e.to_string())?;
    if args.iter().skip(1).any(|v| v != "--loopback") {
        return Err("Unknown nuclei-smoke option".into());
    }
    let directory = util::Temporary::new("cumo-nuclei-smoke")?;
    let config = directory.0.join("config.yaml");
    fs::write(&config, "{}\n").map_err(|e| e.to_string())?;
    let template = directory.0.join("fixture.yaml");
    fs::write(&template,"id: cumo-local-fixture\ninfo:\n  name: Cumo synthetic fixture\n  author: cumo\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - '{{BaseURL}}/cumo-fixture'\n    matchers:\n      - type: word\n        words:\n          - cumo-local-fixture-only\n").map_err(|e|e.to_string())?;
    let base = || {
        let mut command = Command::new(&engine);
        command
            .env_clear()
            .env(
                "PATH",
                std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
            )
            .env("HOME", &directory.0)
            .env("XDG_CONFIG_HOME", &directory.0)
            .env("DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD", "true")
            .current_dir(&directory.0);
        command
    };
    let help = util::capture(base().arg("-h"), Duration::from_secs(20))?;
    assert!(help.status.success());
    let help = String::from_utf8_lossy(&help.stdout);
    for flag in [
        "-jsonl",
        "-omit-raw",
        "-omit-template",
        "-disable-redirects",
        "-stats-json",
        "-no-stdin",
        "-system-chrome",
        "-dast",
        "-disable-unsigned-templates",
    ] {
        assert!(help.contains(flag), "Nuclei CLI flag missing: {flag}");
    }
    let scan = || {
        let mut command = base();
        command
            .arg("-config")
            .arg(&config)
            .arg("-t")
            .arg(&template)
            .args(["-duc", "-ni", "-nc"]);
        command
    };
    let output = util::capture(scan().arg("-validate"), Duration::from_secs(30))?;
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
        .contains("All templates validated successfully")
    );
    println!("Real Nuclei CLI and fixture validation passed; no target scan performed.");
    if args.iter().any(|v| v == "--loopback") {
        let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string())?;
        let port = listener.local_addr().map_err(|e| e.to_string())?.port();
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let thread = std::thread::spawn(move || {
            while !stopping.load(Ordering::SeqCst) {
                let mut peer = match listener.accept() {
                    Ok((p, _)) => p,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => return Err(e.to_string()),
                };
                peer.set_read_timeout(Some(Duration::from_secs(2)))
                    .map_err(|e| e.to_string())?;
                peer.set_write_timeout(Some(Duration::from_secs(2)))
                    .map_err(|e| e.to_string())?;
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0];
                    if peer.read_exact(&mut byte).is_err() {
                        break;
                    }
                    head.push(byte[0]);
                    if head.len() > 16384 {
                        return Err("Oversized Nuclei fixture request".into());
                    }
                }
                let body = if head.starts_with(b"GET /cumo-fixture ") {
                    "cumo-local-fixture-only"
                } else {
                    "fixture"
                };
                peer.write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .map_err(|e| e.to_string())?;
            }
            Ok(())
        });
        let mut server = Server {
            stop,
            thread: Some(thread),
        };
        let output = util::capture(
            scan().args([
                "-u",
                &format!("http://127.0.0.1:{port}"),
                "-jsonl",
                "-or",
                "-ot",
                "-dr",
                "-stats",
                "-sj",
                "-si",
                "1",
                "-type",
                "http,ssl",
                "-no-stdin",
            ]),
            Duration::from_secs(45),
        )?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let records = String::from_utf8_lossy(&output.stdout)
            .lines()
            .filter(|v| v.starts_with('{'))
            .map(serde_json::from_str::<serde_json::Value>)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        assert!(
            records
                .iter()
                .any(|v| v["template-id"] == "cumo-local-fixture" && v["matcher-status"] == true)
        );
        assert!(
            records
                .iter()
                .all(|v| v.get("response").is_none() && v.get("request").is_none())
        );
        server.stop.store(true, Ordering::SeqCst);
        server
            .thread
            .take()
            .unwrap()
            .join()
            .map_err(|_| "Nuclei fixture panicked")??;
        println!("Actual Nuclei loopback match and raw-response omission passed.");
    }
    Ok(())
}
