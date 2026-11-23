// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn target() -> WebTarget {
    WebTarget {
        url: "https://fixture.invalid:8443/".into(),
        host: "fixture.invalid".into(),
        port: 8443,
    }
}
fn matched() -> Value {
    json!({"template-id":"fixture-cve","type":"http","matcher-status":true,"matched-at":"https://fixture.invalid:8443/check?token=synthetic-secret","matcher-name":"version","info":{"name":"Fixture match","severity":"high","reference":["https://example.invalid/advisory","javascript:bad"],"classification":{"cve-id":["CVE-2024-12345"],"cvss-score":8.1}},"request":"synthetic-secret","response":"synthetic-secret","extracted-results":["synthetic-secret"],"curl-command":"synthetic-secret"})
}
#[test]
fn validation_and_cli_keep_settings_typed_and_bounded() {
    let mut config = Config::default();
    validate(&config).unwrap();
    assert!(config.enabled);
    let args = scan_args(&config, Path::new("/tmp/input with spaces"), "");
    for flag in [
        "-dut",
        "-ni",
        "-duc",
        "-dr",
        "-nh",
        "-or",
        "-ot",
        "-stats-json",
    ] {
        assert!(args.iter().any(|s| s == flag));
    }
    assert!(args.windows(2).any(|w| w == ["-bs", "25"]));
    assert!(args.windows(2).any(|w| w == ["-mhe", "15"]));
    assert!(args.windows(2).any(|w| w == ["-retries", "1"]));
    assert!(args.windows(2).any(|w| w == ["-rate-limit", "100"]));
    assert!(args.windows(2).any(|w| w == ["-c", "25"]));
    assert!(args.iter().any(|s| s == "/tmp/input with spaces"));
    assert!(!args.iter().any(|s| s == "-code"));
    config.bulk_size = 0;
    assert!(validate(&config).is_err());
    config.bulk_size = 25;
    config.retries = 3;
    assert!(validate(&config).is_err());
    config.retries = 1;
    config.headless = true;
    config.oast = true;
    config.interactsh_server = "https://oast.example".into();
    config.fuzzing = true;
    config.allow_unsigned = true;
    config.minimum_severity = "medium".into();
    validate(&config).unwrap();
    let args = scan_args(&config, Path::new("/tmp/input"), "http://127.0.0.1:8080");
    assert!(args.contains(&"-headless".into()));
    assert!(args.contains(&"-dast".into()));
    assert!(
        args.windows(2)
            .any(|w| w == ["-proxy", "http://127.0.0.1:8080"])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["-iserver", "https://oast.example"])
    );
    assert!(
        args.windows(2)
            .any(|w| w == ["-severity", "critical,high,medium"])
    );
    assert!(!args.contains(&"-dut".into()));
    assert!(!args.contains(&"-ni".into()));
    config.interactsh_server.clear();
    assert!(validate(&config).unwrap_err().contains("Interactsh"));
    config.oast = false;
    config.interactsh_server = "https://oast.example".into();
    assert!(
        validate(&config)
            .unwrap_err()
            .contains("only used when OAST")
    );
    config.interactsh_server.clear();
    config.minimum_severity = "info".into();
    for url in [
        "file:///tmp/repo",
        "https://github.com/user/repo?x",
        "https://user:pass@github.com/user/repo",
        "https://github.com/../repo",
        "--upload-pack=evil",
    ] {
        config.repositories = vec![url.into()];
        assert!(validate(&config).is_err());
    }
    config.repositories = vec!["https://github.com/owner/templates".into()];
    validate(&config).unwrap();
    config.rate_limit = 0;
    assert!(validate(&config).is_err());
    config.rate_limit = 50;
    config.binary_path = "nuclei; command".into();
    assert!(validate(&config).is_err());
}
#[test]
fn evidence_is_scoped_redacted_and_deduplicable() {
    let mut record = matched();
    record["extractor-name"] = json!("contact");
    record["extracted-results"] = json!(["synthetic-secret"]);
    let finding = parse_finding(&record, &[target()], "info")
        .unwrap()
        .unwrap();
    assert!(
        parse_finding(&record, &[target()], "critical")
            .unwrap()
            .is_none()
    );
    assert_eq!(finding.finding_type, "nuclei_template_match");
    assert_eq!(finding.port, 8443);
    assert!(
        finding
            .evidence
            .contains("Extractor contact reported 1 result")
    );
    assert!(finding.http_exchange.is_none());
    assert_eq!(finding.vulnerability_id.as_deref(), Some("CVE-2024-12345"));
    assert_eq!(finding.references.len(), 1);
    assert!(
        !serde_json::to_string(&finding)
            .unwrap()
            .contains("synthetic-secret")
    );
    assert_eq!(
        finding.id,
        parse_finding(&record, &[target()], "info")
            .unwrap()
            .unwrap()
            .id
    );
    for endpoint in [
        "https://other.invalid:8443/",
        "https://fixture.invalid:443/",
        "http://fixture.invalid:8443/",
        "file:///tmp/a",
    ] {
        let mut altered = record.clone();
        altered["matched-at"] = endpoint.into();
        assert!(parse_finding(&altered, &[target()], "info").is_err());
    }
    let mut denied = record.clone();
    denied["matcher-status"] = false.into();
    assert!(
        parse_finding(&denied, &[target()], "info")
            .unwrap()
            .is_none()
    );
    denied["matcher-status"] = Value::Null;
    assert!(
        parse_finding(&denied, &[target()], "info")
            .unwrap()
            .is_none()
    );
    let mut tls = record;
    tls["type"] = "ssl".into();
    tls["matched-at"] = "fixture.invalid:8443".into();
    assert!(parse_finding(&tls, &[target()], "info").unwrap().is_some());
    tls["matched-at"] = "fixture.invalid".into();
    tls["port"] = "8443".into();
    assert!(parse_finding(&tls, &[target()], "info").unwrap().is_some());
    tls["port"] = "443".into();
    assert!(parse_finding(&tls, &[target()], "info").is_err());
    tls["port"] = "invalid".into();
    assert!(parse_finding(&tls, &[target()], "info").is_err());
    tls["type"] = "code".into();
    assert!(parse_finding(&tls, &[target()], "info").is_err());
    assert!(bounded(&Value::String("ü".repeat(300)), 180).len() <= 180);
}
#[test]
fn process_streams_both_pipes_and_reports_failure_deadline_and_stop() {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "printf 'first\\n'; printf 'second\\n' >&2"]);
    let mut output = Vec::new();
    run_process(
        &mut cmd,
        Duration::from_secs(3),
        || Control::Run,
        |stdout, line| {
            output.push((stdout, line.trim().to_owned()));
            Ok(())
        },
    )
    .unwrap();
    assert!(output.contains(&(true, "first".into())));
    assert!(output.contains(&(false, "second".into())));
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "exit 7"]);
    assert!(
        run_process(
            &mut cmd,
            Duration::from_secs(3),
            || Control::Run,
            |_, _| Ok(())
        )
        .unwrap_err()
        .contains("exit status: 7")
    );
    let begin = Instant::now();
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 30 & wait"]);
    assert!(
        run_process(
            &mut cmd,
            Duration::from_millis(150),
            || Control::Run,
            |_, _| Ok(())
        )
        .unwrap_err()
        .contains("deadline")
    );
    assert!(begin.elapsed() < Duration::from_secs(3));
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "sleep 30"]);
    assert!(
        run_process(
            &mut cmd,
            Duration::from_secs(3),
            || Control::Stop,
            |_, _| Ok(())
        )
        .unwrap_err()
        .contains("stopped")
    );
}
#[test]
fn huge_output_is_rejected_without_waiting_for_a_newline() {
    let mut cmd = Command::new("/bin/sh");
    cmd.args(["-c", "head -c 300000 /dev/zero"]);
    assert!(
        run_process(
            &mut cmd,
            Duration::from_secs(3),
            || Control::Run,
            |_, _| Ok(())
        )
        .unwrap_err()
        .contains("256 KiB")
    );
}
fn script(scratch: &Scratch, name: &str, body: &str) -> PathBuf {
    let path = scratch
        .write(name, format!("#!/bin/sh\n{body}\n").as_bytes())
        .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    path
}
#[test]
fn failed_update_preserves_previous_templates_and_success_activates_manifest() {
    let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
    let templates = scratch.0.join("managed");
    fs::create_dir(&templates).unwrap();
    fs::write(templates.join("sentinel"), "previous").unwrap();
    let bad = script(&scratch, "bad-engine", "exit 4");
    let mut config = Config {
        binary_path: bad.to_string_lossy().into_owned(),
        templates_path: templates.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let runtime = Runtime::default();
    assert!(
        update_templates(&config, &runtime)
            .unwrap_err()
            .contains("not Cumo-managed")
    );
    fs::write(templates.join(".cumo-update.json"), "{}").unwrap();
    assert!(update_templates(&config, &runtime).is_err());
    assert!(templates.join("sentinel").exists());
    let good = script(
        &scratch,
        "good-engine",
        "while [ $# -gt 0 ]; do if [ \"$1\" = '-ud' ]; then shift; mkdir -p \"$1/http\"; printf 'fixture' > \"$1/http/check.yaml\"; fi; shift; done",
    );
    config.binary_path = good.to_string_lossy().into_owned();
    update_templates(&config, &runtime).unwrap();
    assert!(templates.join("http/check.yaml").exists());
    assert!(!templates.join("sentinel").exists());
    assert!(
        status(&config, &runtime).unwrap()["update"]["last_success"]
            .as_u64()
            .is_some()
    );
}
#[test]
fn task_integration_snapshots_configuration_imports_results_and_reports_partial() {
    let scratch = Scratch::new(&std::env::temp_dir()).unwrap();
    let templates = scratch.0.join("templates");
    fs::create_dir(&templates).unwrap();
    let record = serde_json::to_string(&matched()).unwrap();
    let body = format!(
        "cat <<'RESULT'\n{record}\n{record}\n{{\"templates\":\"10\",\"requests\":\"30\",\"errors\":\"0\",\"percent\":\"100\"}}\nRESULT"
    );
    let binary = script(&scratch, "engine", &body);
    let store = Arc::new(Mutex::new(
        crate::store::Store::open(&scratch.0.join("workspace")).unwrap(),
    ));
    let config = Config {
        binary_path: binary.to_string_lossy().into_owned(),
        templates_path: templates.to_string_lossy().into_owned(),
        ..Default::default()
    };
    crate::api::dispatch(
        &store,
        "POST",
        "/api/nuclei/settings",
        &serde_json::to_vec(&config).unwrap(),
    )
    .unwrap();
    let created = crate::api::dispatch(
        &store,
        "POST",
        "/api/tasks",
        br#"{"name":"Fixture","targets":"fixture.invalid","ports":"8443"}"#,
    )
    .unwrap();
    let id = created["id"].as_str().unwrap().to_owned();
    {
        let mut db = store.lock().unwrap();
        let task = &mut db.workspace.tasks[0];
        assert!(task.nuclei.is_some());
        task.status = "running".into();
        task.assets=serde_json::from_value(json!([{"host":"fixture.invalid","services":[{"port":8443,"protocol":"TCP","name":"HTTPS","evidence":"fixture","basis":"fixture","web_pages":[{"url":"https://fixture.invalid:8443/","scheme":"https","status_code":200,"content_type":"text/html"}]}]}])).unwrap();
    }
    assert!(crate::api::dispatch(&store, "POST", "/api/nuclei/templates/update", b"{}").is_err());
    scan_task(&store, &id).unwrap();
    {
        let db = store.lock().unwrap();
        let task = &db.workspace.tasks[0];
        assert_eq!(task.nuclei_report.status, "completed");
        assert_eq!(task.nuclei_report.matches, 1);
        assert_eq!(task.findings.len(), 1);
        assert_eq!(task.nuclei_report.requests, 30);
    }
    // A successful process exit is not clean coverage when engine diagnostics report errors.
    fs::write(&binary,"#!/bin/sh\nprintf '%s\\n' '{\"templates\":\"10\",\"requests\":\"30\",\"errors\":\"1\",\"percent\":\"100\"}'\n").unwrap();
    scan_task(&store, &id).unwrap();
    assert_eq!(
        store.lock().unwrap().workspace.tasks[0]
            .nuclei_report
            .status,
        "partial"
    );
    // Backups preserve evidence but must never activate a supplied local executable.
    {
        let mut db = store.lock().unwrap();
        db.workspace.tasks[0].status = "completed".into();
    }
    let backup = crate::api::dispatch(&store, "GET", "/api/export", b"").unwrap();
    crate::api::dispatch(
        &store,
        "POST",
        "/api/import",
        &serde_json::to_vec(&backup).unwrap(),
    )
    .unwrap();
    assert!(store.lock().unwrap().workspace.tasks[0].nuclei.is_none());
    let disabled = crate::api::dispatch(
        &store,
        "POST",
        "/api/tasks",
        br#"{"name":"No Nuclei","targets":"fixture.invalid","ports":"443","nuclei":false}"#,
    )
    .unwrap();
    assert!(disabled["id"].is_string());
    assert!(store.lock().unwrap().workspace.tasks[0].nuclei.is_none());
}

#[test]
fn untrusted_executable_paths_are_refused() {
    use std::os::unix::fs::PermissionsExt;
    let directory = std::env::temp_dir().join(crate::operations::id("nuclei-trust"));
    fs::create_dir_all(&directory).unwrap();
    let binary = directory.join("nuclei");
    fs::write(&binary, b"#!/bin/sh\nexit 0\n").unwrap();
    let path = binary.to_string_lossy().into_owned();

    // Group/other-writable executables are never trusted.
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o777)).unwrap();
    let metadata = fs::metadata(&binary).unwrap();
    let error = require_trusted_binary(&metadata, &path).unwrap_err();
    assert!(
        error.contains("writable by group or other"),
        "unexpected error: {error}"
    );

    // An owner-only executable owned by this user is accepted.
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o700)).unwrap();
    let metadata = fs::metadata(&binary).unwrap();
    require_trusted_binary(&metadata, &path).unwrap();

    fs::remove_dir_all(directory).unwrap();
}

/// A root-owned installation is valid only while the process runs as root or as
/// that same owner; the diagnostic must name both uids and the remedy.
#[test]
fn ownership_diagnostic_names_the_running_uid_and_the_remedy() {
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::fs::PermissionsExt;
    let directory = std::env::temp_dir().join(crate::operations::id("nuclei-owner"));
    fs::create_dir_all(&directory).unwrap();
    let binary = directory.join("nuclei");
    fs::write(&binary, b"#!/bin/sh\nexit 0\n").unwrap();
    fs::set_permissions(&binary, fs::Permissions::from_mode(0o755)).unwrap();
    let path = binary.to_string_lossy().into_owned();
    let metadata = fs::metadata(&binary).unwrap();
    let owner = metadata.uid();
    let euid = current_euid();

    if owner == euid || owner == 0 {
        require_trusted_binary(&metadata, &path).unwrap();
    } else {
        let error = require_trusted_binary(&metadata, &path).unwrap_err();
        assert!(
            error.contains(&format!("uid {owner}")),
            "unexpected: {error}"
        );
        assert!(
            error.contains(&format!("uid {euid}")),
            "unexpected: {error}"
        );
        assert!(error.contains("install.sh"), "unexpected: {error}");
    }
    fs::remove_dir_all(directory).unwrap();
}
