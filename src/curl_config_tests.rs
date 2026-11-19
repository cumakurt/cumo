// SPDX-License-Identifier: AGPL-3.0-only
//! Check optional online-command construction without allowing any network request.
use std::{
    io::Write,
    os::unix::fs::PermissionsExt,
    process::{Command, Stdio},
};

fn check_first_argument(mode: &str, test_name: &str) {
    if std::env::var_os("CUMO_CURL_ARGV_TEST_CHILD").is_some() {
        match mode {
            "epss" => assert!(!crate::epss::fetch_epss_csv().unwrap().is_empty()),
            "intel" => assert!(!crate::vuln_intel::fetch_cisa_kev().unwrap().is_empty()),
            "fofa" => assert!(
                crate::integrations::fofa_search(crate::integrations::FofaRequest {
                    email: "audit@example.invalid".into(),
                    key: "SYNTHETIC_CANARY".into(),
                    query: "fixture".into(),
                    size: 1,
                })
                .unwrap()["results"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            ),
            _ => unreachable!(),
        }
        return;
    }
    let directory = std::env::temp_dir().join(crate::operations::id("curl-argv-regression"));
    std::fs::create_dir(&directory).unwrap();
    let curl = directory.join("curl");
    std::fs::write(&curl, "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CUMO_CURL_ARGV_LOG\"\nexec /usr/bin/cat \"$CUMO_CURL_REPLY\"\n").unwrap();
    std::fs::set_permissions(&curl, std::fs::Permissions::from_mode(0o700)).unwrap();
    let body = directory.join("reply");
    if mode == "epss" {
        let mut compressor = Command::new("gzip")
            .arg("-c")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        compressor
            .stdin
            .take()
            .unwrap()
            .write_all(b"cve,epss,percentile\nCVE-2026-1111,0.1,0.2\n")
            .unwrap();
        let result = compressor.wait_with_output().unwrap();
        assert!(result.status.success());
        std::fs::write(&body, result.stdout).unwrap();
    } else {
        std::fs::write(&body, br#"{"error":false,"results":[]}"#).unwrap();
    }
    let log = directory.join("argv");
    let search_path = std::env::join_paths(
        std::iter::once(directory.clone())
            .chain(std::env::split_paths(&std::env::var_os("PATH").unwrap())),
    )
    .unwrap();
    let status = Command::new(std::env::current_exe().unwrap())
        .args([test_name, "--exact", "--nocapture"])
        .env("CUMO_CURL_ARGV_TEST_CHILD", "1")
        .env("CUMO_CURL_ARGV_LOG", &log)
        .env("CUMO_CURL_REPLY", &body)
        .env("PATH", search_path)
        .status()
        .unwrap();
    let argv = std::fs::read_to_string(log).unwrap();
    let _ = std::fs::remove_dir_all(directory);
    assert!(status.success(), "mock response positive control failed");
    println!(
        "operation={mode} network_transport=mock first_argument={:?}",
        argv.lines().next()
    );
    assert_eq!(
        argv.lines().next(),
        Some("--disable"),
        "curlrc suppression must be the first argument"
    );
}
#[test]
fn epss_suppresses_ambient_configuration_before_other_arguments() {
    check_first_argument(
        "epss",
        "curl_config_tests::epss_suppresses_ambient_configuration_before_other_arguments",
    );
}
#[test]
fn intelligence_suppresses_ambient_configuration_before_other_arguments() {
    check_first_argument(
        "intel",
        "curl_config_tests::intelligence_suppresses_ambient_configuration_before_other_arguments",
    );
}
#[test]
fn enrichment_suppresses_ambient_configuration_before_other_arguments() {
    check_first_argument(
        "fofa",
        "curl_config_tests::enrichment_suppresses_ambient_configuration_before_other_arguments",
    );
}
