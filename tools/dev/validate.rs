// SPDX-License-Identifier: AGPL-3.0-only
//! Reproducible offline validation with explicit optional local fixture groups.
use crate::process::OwnedChild;
use serde_json::Value;
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::Duration,
};
fn stage(
    root: &Path,
    logs: &Path,
    name: &str,
    arguments: &[String],
    seconds: u64,
    env: &[(String, String)],
) -> Result<String, String> {
    let log = logs.join(format!("{name}.log"));
    println!("Running {name}");
    let file = fs::File::create(&log).map_err(|e| e.to_string())?;
    let mut command = Command::new(arguments.first().ok_or("Missing stage executable")?);
    command
        .args(&arguments[1..])
        .current_dir(root)
        .stdout(file.try_clone().map_err(|e| e.to_string())?)
        .stderr(file);
    for (key, value) in env {
        command.env(key, value);
    }
    let status = OwnedChild::spawn(&mut command)
        .and_then(|mut process| process.wait(Duration::from_secs(seconds)))
        .map_err(|e| format!("{name} could not complete: {e}. Log: {}", log.display()))?;
    let text = fs::read_to_string(&log).map_err(|e| e.to_string())?;
    if !status.success() {
        eprintln!("{text}");
        return Err(format!("{name} failed ({status}). Log: {}", log.display()));
    }
    let summary = text.lines().rev().find(|v| v.contains("test result:"));
    println!(
        "Passed {name}{}",
        summary.map(|v| format!(": {v}")).unwrap_or_default()
    );
    Ok(text)
}
fn words(args: &[&str]) -> Vec<String> {
    args.iter().map(|v| v.to_string()).collect()
}
pub fn scanners(root: &Path) -> Result<(), String> {
    crate::process::signals();
    let logs = root
        .join("target/scanner-validation")
        .join(crate::util::nonce()?);
    fs::create_dir_all(&logs).map_err(|error| error.to_string())?;
    println!("Validation logs: {}", logs.display());
    let fixture = std::env::current_exe().map_err(|error| error.to_string())?;
    let env = [("CUMO_DEV_BINARY".into(), fixture.display().to_string())];
    let mut failures = Vec::new();
    for (name, test, ignored) in [
        (
            "smb",
            "smb_scan::tests::private_samba_scan_records_and_downloads_named_evidence",
            true,
        ),
        (
            "web",
            "web_scanner::tests::loopback_crawl_is_bounded_redacted_and_reuses_passive_controls",
            false,
        ),
        (
            "network-tcp",
            "scanner::tests::socket_discovery_records_real_loopback_outcomes",
            false,
        ),
        (
            "network-udp",
            "advanced::tests::udp_loopback_fixture_returns_actual_datagram_evidence",
            false,
        ),
        (
            "ad",
            "ad_healthcheck::tests::a_failed_collection_never_reports_compliance",
            false,
        ),
    ] {
        let mut args = words(&[
            "cargo",
            "test",
            "--offline",
            "--locked",
            "--bin",
            "cumo",
            test,
            "--",
            "--exact",
        ]);
        if ignored {
            args.push("--ignored".into());
        }
        match stage(root, &logs, name, &args, 300, &env) {
            Ok(output) if output.contains("test result: ok. 1 passed;") => {}
            Ok(_) => failures.push(format!("{name}: expected one passing test")),
            Err(error) => failures.push(error),
        }
    }
    println!(
        "AD uses synthetic directory evidence. Live domain controller validation was not run."
    );
    if failures.is_empty() {
        Ok(())
    } else {
        Err(failures.join("\n"))
    }
}

pub fn run(root: &Path, args: &[String]) -> Result<(), String> {
    crate::process::signals();
    let supported = [
        "--desktop",
        "--tls",
        "--ssh",
        "--rmi",
        "--smb",
        "--webdav",
        "--ipp",
        "--saved-analysis-browser",
        "--autoindex",
        "--snmp",
        "--mysql",
        "--mqtt",
        "--no-release",
        "--target-dir",
        "--logs",
    ];
    let mut i = 0;
    while i < args.len() {
        if !supported.contains(&args[i].as_str()) {
            return Err(format!("Unknown validation option: {}", args[i]));
        }
        if ["--target-dir", "--logs"].contains(&args[i].as_str()) {
            i += 1;
            if i >= args.len() {
                return Err("Validation option needs a path".into());
            }
        }
        i += 1;
    }
    let has = |key: &str| args.iter().any(|v| v == key);
    let logs = crate::option(args, "--logs")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("target/native-validation"));
    fs::create_dir_all(&logs).map_err(|e| e.to_string())?;
    let logs = logs.canonicalize().map_err(|e| e.to_string())?;
    let executable = std::env::current_exe()
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .into_owned();
    stage(
        root,
        &logs,
        "format",
        &words(&["cargo", "fmt", "--check"]),
        300,
        &[],
    )?;
    stage(
        root,
        &logs,
        "runner-contract",
        &[executable.clone(), "process-contract".into()],
        30,
        &[],
    )?;
    stage(
        root,
        &logs,
        "dev-contracts",
        &words(&[
            "cargo",
            "test",
            "--offline",
            "--locked",
            "--bin",
            "cumo-dev",
        ]),
        60,
        &[],
    )?;
    stage(
        root,
        &logs,
        "rust-tests",
        &words(&["cargo", "test", "--offline", "--locked", "--bin", "cumo"]),
        300,
        &[],
    )?;
    stage(
        root,
        &logs,
        "clippy",
        &words(&[
            "cargo",
            "clippy",
            "--offline",
            "--locked",
            "--all-targets",
            "--",
            "-D",
            "warnings",
        ]),
        300,
        &[],
    )?;
    for contract in ["ui", "analysis", "ad_analysis", "surface"] {
        stage(
            root,
            &logs,
            &format!("{contract}-contract"),
            &["node".into(), format!("tests/{contract}_contract.cjs")],
            60,
            &[],
        )?;
    }
    if has("--saved-analysis-browser") {
        for (name, path) in [
            ("saved-analysis-browser", "native_saved_analysis_browser"),
            ("evidence-browser", "evidence_browser"),
            ("target-planner-browser", "native_target_planner_browser"),
            ("geolocation-browser", "native_geo_export_browser"),
            (
                "inventory-options-browser",
                "native_inventory_options_browser",
            ),
        ] {
            stage(
                root,
                &logs,
                name,
                &["node".into(), format!("tests/{path}.cjs")],
                120,
                &[],
            )?;
        }
    }
    let groups: Value = serde_json::from_str(include_str!(
        "../../resources/native-validation-groups.json"
    ))
    .map_err(|e| e.to_string())?;
    let mut selected = Vec::new();
    for group in [
        "desktop",
        "tls",
        "ssh",
        "rmi",
        "smb",
        "webdav",
        "ipp",
        "autoindex",
        "snmp",
        "mqtt",
        "mysql",
    ] {
        if has(&format!("--{group}")) {
            for name in groups[group]
                .as_array()
                .ok_or("Missing validation fixture group")?
            {
                selected.push(
                    name.as_str()
                        .ok_or("Invalid validation test name")?
                        .to_string(),
                );
            }
        }
    }
    if !selected.is_empty() {
        let build = stage(
            root,
            &logs,
            "local-test-build",
            &words(&[
                "cargo",
                "test",
                "--offline",
                "--locked",
                "--bin",
                "cumo",
                "--no-run",
                "--message-format=json",
            ]),
            300,
            &[],
        )?;
        let mut binaries = BTreeSet::new();
        for line in build.lines() {
            if let Ok(artifact) = serde_json::from_str::<Value>(line)
                && artifact["reason"] == "compiler-artifact"
                && artifact["target"]["name"] == "cumo"
                && artifact["profile"]["test"] == true
                && let Some(binary) = artifact["executable"].as_str()
            {
                binaries.insert(binary.to_string());
            }
        }
        if binaries.len() != 1 {
            return Err("Could not identify one compiled local test executable".into());
        }
        let mut command = vec![
            binaries.into_iter().next().unwrap(),
            "--ignored".into(),
            "--exact".into(),
            "--test-threads=1".into(),
        ];
        command.extend(selected.iter().cloned());
        let tests = stage(
            root,
            &logs,
            "local-handshakes",
            &command,
            180,
            &[("CUMO_DEV_BINARY".into(), executable.clone())],
        )?;
        if !tests.contains(&format!(
            "test result: ok. {} passed; 0 failed;",
            selected.len()
        )) {
            return Err("The complete explicit local handshake fixture set did not execute".into());
        }
    }
    if !has("--no-release") {
        let mut command = words(&[
            "cargo",
            "build",
            "--offline",
            "--locked",
            "--release",
            "--bin",
            "cumo",
        ]);
        if let Some(path) = crate::option(args, "--target-dir") {
            command.extend(["--target-dir".into(), path.into()]);
        }
        stage(root, &logs, "release-build", &command, 1800, &[])?;
        let target = crate::option(args, "--target-dir")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("CARGO_TARGET_DIR").map(PathBuf::from))
            .unwrap_or_else(|| root.join("target"));
        let binary = target
            .join("release/cumo")
            .canonicalize()
            .map_err(|e| e.to_string())?;
        let binary = binary.to_string_lossy().into_owned();
        stage(
            root,
            &logs,
            "release-api",
            &[
                executable,
                "smoke".into(),
                "all".into(),
                "--binary".into(),
                binary.clone(),
            ],
            120,
            &[],
        )?;
        if has("--saved-analysis-browser") {
            stage(
                root,
                &logs,
                "operations-browser",
                &words(&["node", "tests/operations_browser.cjs"]),
                120,
                &[("CUMO_TEST_BINARY".into(), binary)],
            )?;
        }
    }
    println!(
        "Native validation batch passed. Stage logs: {}",
        logs.display()
    );
    Ok(())
}
