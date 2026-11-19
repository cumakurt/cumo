// SPDX-License-Identifier: AGPL-3.0-only
//! Ambient curl configuration must not add requests or headers to selected probes.
use super::auth_test_fixture::{Fixture, Mode};
use super::*;

fn check_curlrc(mode: &str, test_name: &str) {
    if let Ok(encoded) = std::env::var("CUMO_CURLRC_TEST_PEER") {
        let (host, address) = encoded.split_once('|').unwrap();
        let address: SocketAddr = address.parse().unwrap();
        if mode == "get" {
            assert!(
                http_get(host, address, "http", "/public", Duration::from_secs(1), "").is_some()
            );
        } else {
            let mut service: Service = serde_json::from_value(serde_json::json!({
                "port":address.port(),"protocol":"TCP","name":"HTTP","evidence":"","basis":"fixture"
            }))
            .unwrap();
            let url = crate::targets::http_url("http", host, address.port(), "/public");
            discover(&mut service, address, &url, Duration::from_secs(1), "");
            assert_eq!(
                service.web_pages.len(),
                1,
                "selected probe must return HTTP metadata"
            );
        }
        return;
    }
    // Isolate CURL_HOME in a subprocess, never mutate the test process environment.
    for host in ["127.0.0.1", "localhost"] {
        let selected = Fixture::new(Mode::Verified, false);
        let foreign = Fixture::new(Mode::Verified, false);
        let directory = std::env::temp_dir().join(crate::operations::id("curlrc-regression"));
        std::fs::create_dir(&directory).unwrap();
        std::fs::write(
            directory.join(".curlrc"),
            format!(
                "url = \"http://{}/public\"\nheader = \"X-Audit-Ambient: AMBIENT_CANARY\"\n",
                foreign.address
            ),
        )
        .unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([test_name, "--exact", "--nocapture"])
            .env("CURL_HOME", &directory)
            .env(
                "CUMO_CURLRC_TEST_PEER",
                format!("{host}|{}", selected.address),
            )
            .status()
            .unwrap();
        let _ = std::fs::remove_dir_all(&directory);
        assert!(
            status.success(),
            "isolated selected-probe positive control failed"
        );
        let requests = selected.requests();
        let outside = foreign.requests();
        assert!(
            !requests.is_empty(),
            "selected loopback fixture must receive traffic"
        );
        println!(
            "probe={mode} host={host} selected_requests={} ambient_extra_requests={}",
            requests.len(),
            outside.len()
        );
        assert!(
            outside.is_empty(),
            "ambient curlrc added an unselected request"
        );
        assert!(
            requests.iter().all(|r| !r.contains("AMBIENT_CANARY")),
            "ambient curlrc header reached selected target"
        );
    }
}
#[test]
fn discovery_ignores_ambient_curlrc_for_names_and_addresses() {
    check_curlrc(
        "discover",
        "web::curlrc_tests::discovery_ignores_ambient_curlrc_for_names_and_addresses",
    );
}
#[test]
fn exposure_get_ignores_ambient_curlrc_for_names_and_addresses() {
    check_curlrc(
        "get",
        "web::curlrc_tests::exposure_get_ignores_ambient_curlrc_for_names_and_addresses",
    );
}
