// SPDX-License-Identifier: AGPL-3.0-only
mod advanced;
mod api;
mod assurance;
#[cfg(test)]
mod assurance_tests;
mod auth;
mod auth_attempt;
mod backup;
mod backup_crypto;
mod builtin_rules;
mod chromium;
mod comparison;
mod coverage;
mod digest;
mod engine;
mod epss;
mod factory_credentials;
mod fingerprint;
mod identification;
mod import_migrate;
mod integrations;
mod model;
mod net_policy;
mod nuclei;
mod nvd_mirror;
mod operations;
#[cfg(test)]
mod operations_tests;
mod operations_worker;
mod osv;
mod pcap_scan;
mod poc;
#[cfg(test)]
mod poc_callback_tests;
mod poc_rules;
mod poc_transport;
mod report;
mod rules;
mod scan_policy;
mod scanner;
mod store;
mod targets;
mod task_log;
mod tls;
mod vuln_intel;
mod vulnerability;
mod web;

use std::{
    io::{BufRead, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, Mutex, mpsc},
    thread,
    time::Duration,
};

const MAX_BODY: usize = {
    let nvd = crate::vuln_intel::MAX_IMPORT_BYTES;
    let epss = crate::epss::MAX_IMPORT_BYTES;
    if epss > nvd { epss } else { nvd }
};
const HTML: &str = include_str!("../ui/index.html");
const CSS: &str = include_str!("../ui/style.css");
const JS: &str = include_str!("../ui/app.js");
const UX_JS: &str = include_str!("../ui/ux.js");
const ASSURANCE_JS: &str = include_str!("../ui/assurance.js");
const OPERATIONS_JS: &str = include_str!("../ui/operations.js");
const ANALYSIS_JS: &str = include_str!("../ui/analysis.js");
const ICON_CATALOG: &str = concat!(
    "const technologyIconCatalog=",
    include_str!("../ui/catalog/brands.json"),
    ";"
);
const ICON_JS: &str = include_str!("../ui/technology-icons.js");

fn main() {
    if let Err(error) = run() {
        eprintln!("Cumo: {error}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), String> {
    let first_argument = std::env::args().nth(1);
    let expected_prompt = std::env::var("CUMO_ASKPASS_PROMPT").ok();
    if first_argument.as_deref() == Some("--ssh-askpass")
        || (expected_prompt.is_some() && std::env::var_os("CUMO_ASKPASS_FILE").is_some())
    {
        let prompt = if first_argument.as_deref() == Some("--ssh-askpass") {
            std::env::args().nth(2)
        } else {
            first_argument
        };
        if !prompt
            .as_deref()
            .zip(expected_prompt.as_deref())
            .is_some_and(|(prompt, expected)| auth_attempt::askpass_allowed(prompt, expected))
        {
            return Err(
                "SSH credential helper rejected an unexpected or password-change prompt.".into(),
            );
        }
        let path = std::env::var("CUMO_ASKPASS_FILE")
            .map_err(|_| "SSH credential helper input is unavailable")?;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(1026).read_to_end(&mut bytes))
            .map_err(|_| "SSH credential helper input is unavailable")?;
        if bytes.len() > 1025 {
            return Err("SSH credential helper input exceeds its limit".into());
        }
        std::io::stdout()
            .write_all(&bytes)
            .and_then(|_| std::io::stdout().flush())
            .map_err(|_| "SSH credential helper output failed")?;
        return Ok(());
    }
    let mut port = 8362u16;
    let mut directory = PathBuf::from("/usr/local/cumo");
    let mut stdio = false;
    let mut open = false;
    let mut update_nvd = false;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--port" => {
                port = args
                    .next()
                    .ok_or("Missing port")?
                    .parse()
                    .map_err(|_| "Invalid port")?
            }
            "--data-dir" => directory = PathBuf::from(args.next().ok_or("Missing data directory")?),
            "--stdio" => stdio = true,
            "--open" => open = true,
            "--update-nvd" => update_nvd = true,
            "--version" | "-V" => {
                println!(
                    "Cumo {} · {} · AGPL-3.0-only\nhttps://github.com/cumakurt/cumo",
                    env!("CARGO_PKG_VERSION"),
                    env!("CARGO_PKG_AUTHORS")
                );
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "Cumo 0.1\nUsage: cumo [--port 8362] [--data-dir /usr/local/cumo] [--open] [--stdio] [--update-nvd]\nBinds only 127.0.0.1. --open launches your browser. --stdio accepts JSON API requests without starting scans, updates or a server. --update-nvd refreshes the complete NVD mirror and exits. Normal server startup refreshes NVD in the background."
                );
                return Ok(());
            }
            _ => return Err(format!("Unknown argument: {arg}; use --help")),
        }
    }
    if stdio && update_nvd {
        return Err("--stdio and --update-nvd cannot be combined".into());
    }
    let engine = engine::Engine::open(&directory)?;
    if update_nvd {
        let status = engine.nvd().update_blocking()?;
        println!(
            "NVD complete: {} source CVEs, {} indexed CVEs, {} product/version ranges across {} years",
            status.source_cves, status.indexed_cves, status.ranges, status.cached_years
        );
        return Ok(());
    }
    if stdio {
        for line in std::io::stdin().lock().lines() {
            let result = (|| -> Result<serde_json::Value, String> {
                let line = line.map_err(|e| e.to_string())?;
                if line.len() > MAX_BODY {
                    return Err("Request exceeds 16 MiB".into());
                }
                let request: serde_json::Value =
                    serde_json::from_str(&line).map_err(|e| e.to_string())?;
                let workspace = request["workspace"].as_str();
                dispatch_request(
                    &engine,
                    request["method"].as_str().ok_or("Missing method")?,
                    request["path"].as_str().ok_or("Missing path")?,
                    &serde_json::to_vec(&request["body"]).map_err(|e| e.to_string())?,
                    workspace,
                )
            })();
            println!(
                "{}",
                match result {
                    Ok(v) => serde_json::json!({"ok":true,"result":v}),
                    Err(e) => serde_json::json!({"ok":false,"error":e}),
                }
            );
        }
        return Ok(());
    }
    let listener = TcpListener::bind(("127.0.0.1", port))
        .map_err(|e| format!("Listen on 127.0.0.1:{port}: {e}"))?;
    let port = listener.local_addr().map_err(|e| e.to_string())?.port();
    let host = format!("127.0.0.1:{port}");
    let mut secret = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut secret))
        .map_err(|e| format!("Generate session token: {e}"))?;
    let token = Arc::new(
        secret
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    );
    if let Err(error) = engine.nvd().start() {
        eprintln!("Automatic NVD update: {error}");
    }
    engine.start_workers();
    println!(
        "Cumo is ready: http://{host}\nData directory: {}",
        directory.display()
    );
    if open {
        std::process::Command::new("xdg-open")
            .arg(format!("http://{host}"))
            .spawn()
            .map_err(|e| format!("Open browser (server URL shown above): {e}"))?;
    }
    let (sender, receiver) = mpsc::sync_channel::<TcpStream>(16);
    let receiver = Arc::new(Mutex::new(receiver));
    for _ in 0..4 {
        let receiver = receiver.clone();
        let engine = engine.clone();
        let token = token.clone();
        let host = host.clone();
        thread::spawn(move || {
            loop {
                let stream = match receiver.lock() {
                    Ok(receiver) => receiver.recv(),
                    Err(_) => {
                        eprintln!("HTTP worker stopped: connection queue lock poisoned");
                        return;
                    }
                };
                let Ok(mut stream) = stream else {
                    return;
                };
                if let Err(error) = serve(&mut stream, &engine, &host, &token) {
                    eprintln!("HTTP connection: {error}");
                }
            }
        });
    }
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = sender.try_send(s) {
                    eprintln!("Connection queue full: {e}");
                }
            }
            Err(e) => eprintln!("Accept connection: {e}"),
        }
    }
    Ok(())
}

fn respond_attachment(
    stream: &mut TcpStream,
    mime: &str,
    filename: &str,
    body: &[u8],
) -> std::io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nContent-Disposition: attachment; filename=\"{filename}\"\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)
}

fn respond(stream: &mut TcpStream, status: u16, mime: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        _ => "Internal Server Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)
}

fn dispatch_request(
    engine: &engine::Engine,
    method: &str,
    path: &str,
    body: &[u8],
    workspace: Option<&str>,
) -> Result<serde_json::Value, String> {
    if method == "GET" && path == "/api/workspaces" {
        return engine.list();
    }
    if method == "POST" && path == "/api/workspaces" {
        let value: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| format!("Invalid request: {e}"))?;
        return engine.create(value["name"].as_str().unwrap_or(""));
    }
    if method == "POST" && path == "/api/workspaces/select" {
        let value: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| format!("Invalid request: {e}"))?;
        return engine.select(value["id"].as_str().ok_or("Missing workspace id")?);
    }
    if method == "POST"
        && let Some(rest) = path.strip_prefix("/api/workspaces/")
        && let Some(id) = rest.strip_suffix("/delete")
    {
        return engine.delete(id);
    }
    let (entry, store) = engine.resolve(workspace)?;
    let mut value = api::dispatch(&store, method, path, body)?;
    if method == "GET" && path == "/api/state" {
        value["workspace"] = serde_json::json!({
            "id": entry.id,
            "name": entry.name,
            "slug": entry.slug,
        });
        value["workspaces"] = engine.list()?["workspaces"].clone();
    }
    Ok(value)
}

fn serve(
    stream: &mut TcpStream,
    engine: &engine::Engine,
    host: &str,
    token: &str,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let mut request = Vec::new();
    let mut buffer = [0u8; 8192];
    let header_end = loop {
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            return Ok(());
        }
        request.extend_from_slice(&buffer[..n]);
        if let Some(index) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            break index + 4;
        }
        if request.len() > 16384 {
            return respond(stream, 413, "text/plain", b"Headers too large");
        }
    };
    if header_end > 16384 {
        return respond(stream, 413, "text/plain", b"Headers too large");
    }
    let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
    let mut lines = headers.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let fields: Vec<_> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim()))
        .collect();
    let field = |name: &str| fields.iter().find(|(k, _)| k == name).map(|(_, v)| *v);
    if field("host") != Some(host)
        || field("origin").is_some_and(|o| o != format!("http://{host}"))
        || field("sec-fetch-site") == Some("cross-site")
    {
        return respond(
            stream,
            403,
            "text/plain",
            b"Local same-origin access required",
        );
    }
    if field("transfer-encoding").is_some()
        || fields.iter().filter(|(k, _)| k == "content-length").count() > 1
    {
        return respond(stream, 400, "text/plain", b"Unsupported request framing");
    }
    let body_limit = if path == "/api/operations/backups/upload" {
        96 * 1024 * 1024
    } else {
        MAX_BODY
    };
    let length = match field("content-length").unwrap_or("0").parse::<usize>() {
        Ok(n) if n <= body_limit => n,
        _ => {
            let message = format!(
                "Invalid content length or body exceeds {} MiB",
                body_limit / (1024 * 1024)
            );
            return respond(stream, 413, "text/plain", message.as_bytes());
        }
    };
    if method == "POST"
        && (field("x-cumo-token") != Some(token)
            || !field("content-type")
                .unwrap_or("")
                .starts_with("application/json"))
    {
        return respond(
            stream,
            403,
            "text/plain",
            b"JSON and a valid session token are required",
        );
    }
    let path_for_auth = path.split_once('?').map(|(base, _)| base).unwrap_or(path);
    // Dictionary documents include full credential rows; require the session token.
    if method == "GET"
        && path_for_auth.starts_with("/api/dictionaries/")
        && path_for_auth != "/api/dictionaries/"
        && field("x-cumo-token") != Some(token)
    {
        return respond(
            stream,
            403,
            "text/plain",
            b"A valid session token is required for dictionary contents",
        );
    }
    while request.len() < header_end + length {
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            return respond(stream, 400, "text/plain", b"Incomplete body");
        }
        request.extend_from_slice(&buffer[..n]);
    }
    let workspace_query = path
        .split_once('?')
        .map(|(_, query)| query)
        .and_then(|query| {
            query.split('&').find_map(|part| {
                let (key, value) = part.split_once('=')?;
                (key == "workspace").then_some(value)
            })
        });
    let workspace_header = field("x-cumo-workspace").or(workspace_query);
    let path_base = path.split_once('?').map(|(base, _)| base).unwrap_or(path);
    if method == "GET"
        && (path_base.starts_with("/api/report.html") || path_base.starts_with("/api/report.pdf"))
    {
        stream.set_write_timeout(Some(Duration::from_secs(180)))?;
        let pdf = path_base.starts_with("/api/report.pdf");
        let store = match engine.resolve(workspace_header) {
            Ok((_, store)) => store,
            Err(error) => {
                return respond(stream, 400, "text/plain; charset=utf-8", error.as_bytes());
            }
        };
        let rendered = if pdf {
            report::pdf_report(&store, path).map(|bytes| {
                (
                    "application/pdf".to_owned(),
                    "cumo-assessment.pdf".to_owned(),
                    bytes,
                )
            })
        } else {
            report::html_report(&store, path).map(|html| {
                (
                    "text/html; charset=utf-8".to_owned(),
                    "cumo-assessment.html".to_owned(),
                    html.into_bytes(),
                )
            })
        };
        return match rendered {
            Ok((mime, filename, bytes)) => respond_attachment(stream, &mime, &filename, &bytes),
            Err(error) => respond(stream, 400, "text/plain; charset=utf-8", error.as_bytes()),
        };
    }
    if method == "GET"
        && let Some(id) = path_base.strip_prefix("/backups/")
    {
        let result = engine.resolve(workspace_header).and_then(|(_, store)| {
            store
                .lock()
                .map_err(|_| "Workspace lock failed".to_string())
                .and_then(|db| backup::download(&db, id))
        });
        return match result {
            Ok(bytes) => respond_attachment(stream, "application/octet-stream", id, &bytes),
            Err(error) => respond(stream, 400, "text/plain", error.as_bytes()),
        };
    }
    if path_base.starts_with("/api/") {
        let (status, value) = match dispatch_request(
            engine,
            method,
            path,
            &request[header_end..header_end + length],
            workspace_header,
        ) {
            Ok(v) => (200, v),
            Err(e) => (400, serde_json::json!({"error":e})),
        };
        return respond(
            stream,
            status,
            "application/json; charset=utf-8",
            value.to_string().as_bytes(),
        );
    }
    if method != "GET" {
        return respond(stream, 400, "text/plain", b"Use GET");
    }
    match path {
        _ if path_base.starts_with("/screenshots/") => {
            let name = path_base.trim_start_matches("/screenshots/");
            match engine.resolve(workspace_header).and_then(|(_, store)| {
                store
                    .lock()
                    .map_err(|_| "Workspace lock failed".to_string())
                    .and_then(|db| db.read_screenshot(name))
            }) {
                Ok(bytes) => respond(stream, 200, "image/png", &bytes),
                Err(_) => respond(stream, 404, "text/plain", b"Screenshot not found"),
            }
        }
        "/"=>respond(stream,200,"text/html; charset=utf-8",HTML.replace("__SESSION_TOKEN__",token).as_bytes()),
        "/license"=>respond(stream,200,"text/plain; charset=utf-8",include_bytes!("../LICENSE")),
        "/style.css"=>respond(stream,200,"text/css; charset=utf-8",CSS.as_bytes()),
        "/assurance.js"=>respond(stream,200,"text/javascript; charset=utf-8",ASSURANCE_JS.as_bytes()),
        "/operations.js"=>respond(stream,200,"text/javascript; charset=utf-8",OPERATIONS_JS.as_bytes()),
        "/analysis.js"=>respond(stream,200,"text/javascript; charset=utf-8",ANALYSIS_JS.as_bytes()),
        "/app.js"=>respond(stream,200,"text/javascript; charset=utf-8",JS.as_bytes()),
        "/ux.js"=>respond(stream,200,"text/javascript; charset=utf-8",UX_JS.as_bytes()),
        "/icon-catalog.js"=>respond(stream,200,"text/javascript; charset=utf-8",ICON_CATALOG.as_bytes()),
        "/technology-icons.js"=>respond(stream,200,"text/javascript; charset=utf-8",ICON_JS.as_bytes()),
        "/icon-attribution"=>respond(stream,200,"text/plain; charset=utf-8",concat!("Simple Icons\n",include_str!("../ui/catalog/LICENSE-SIMPLE-ICONS.md"),"\n",include_str!("../ui/catalog/TRADEMARKS.md"),"\nDashboard Icons\n",include_str!("../ui/catalog/LICENSE-DASHBOARD-ICONS.txt")).as_bytes()),
        "/favicon.svg"=>respond(stream,200,"image/svg+xml",br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><rect width="40" height="40" rx="12" fill="#167861"/><path d="M28 12a11 11 0 1 0 0 16" fill="none" stroke="white" stroke-width="3"/></svg>"##),
        _=>respond(stream,404,"text/plain",b"Not found"),
    }
}
