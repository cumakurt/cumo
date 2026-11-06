// SPDX-License-Identifier: AGPL-3.0-only
//! Loopback integration for the passive response observations.
use super::m2_tests::{Reply, Site, config};
use super::*;

fn served(path: &str) -> Reply {
    match path {
        "/" => Reply {
            status: 200,
            headers: "Content-Type: text/html\r\nAccess-Control-Allow-Origin: null\r\nAccess-Control-Allow-Credentials: true\r\n".into(),
            body: concat!(
                "<html><h1>fixture</h1>",
                "<meta http-equiv=\"Content-Security-Policy\" content=\"frame-ancestors https://fixture.invalid\">",
                "<script src=\"https://fixture.invalid/app.js\"></script>",
                "<link rel=\"stylesheet\" href=\"https://fixture.invalid/app.css\">",
                "<a href=\"/.env\">env</a><a href=\"/boom\">boom</a><a href=\"/cors\">cors</a><a href=\"/untyped\">untyped</a>",
                "<a href=\"/boom?PHPSESSID=fixture-session-secret\">session link</a>",
                "<a href=\"/boom;jsessionid=fixture-path-secret\">session path</a>",
                "<form method=\"post\" action=\"/profile\">",
                "<input name=\"display_name\"><input type=\"submit\">",
                "</form>",
                "<form method=\"post\" action=\"/settings\">",
                "<input name=\"csrf_token\" value=\"fixture-token\">",
                "</form><form><input type=\"password\" name=\"passfield\"></form></html>"
            )
            .into(),
        },
        "/.env" => Reply {
            status: 200,
            headers: "Content-Type: text/plain\r\n".into(),
            body:
                "APP_ENV=production\nAPP_KEY=base64:private-fixture-key\nDB_PASSWORD=fixture-pass\n"
                    .into(),
        },
        "/boom" => Reply {
            status: 500,
            headers: "Content-Type: text/html\r\n".into(),
            body:
                "<html><h1>Whitelabel Error Page</h1><p>There was an unexpected error.</p></html>"
                    .into(),
        },
        "/cors" => Reply {
            status: 200,
            headers: "Content-Type: application/json\r\nAccess-Control-Allow-Origin: https://fixture.example\r\nCache-Control: s-maxage=60\r\n".into(),
            body: "{}".into(),
        },
        "/untyped" => Reply {
            status: 200,
            headers: String::new(),
            body: "fixture-untyped-body".into(),
        },
        _ => Reply {
            status: 404,
            headers: "Content-Type: text/html\r\n".into(),
            body: "<html>not found</html>".into(),
        },
    }
}

#[test]
fn passive_observations_flow_into_checks_and_findings() {
    let site = Site::new(|path, _| served(path));
    let mut settings = config();
    settings.discover_robots = false;
    settings.discover_sitemap = false;
    settings.soft404_checks = false;
    let report = site.run("/", &settings);
    report.validate().unwrap();

    let rows: Vec<&ResultRow> = report
        .pages
        .iter()
        .flat_map(|page| page.checks.iter())
        .collect();
    assert!(
        rows.iter()
            .any(|row| row.id == "native-web-sensitive-file-exposure"),
        "exposed .env must be reported: {rows:?}"
    );
    assert!(
        rows.iter()
            .any(|row| row.id == "native-web-debug-error-exposure"),
        "framework error page must be reported"
    );
    assert!(rows.iter().any(|row| {
        row.id == "native-web-content-type-missing"
            && row.status == "observed"
            && !row.evidence.contains("fixture-untyped-body")
    }));
    assert!(rows.iter().any(|row| {
        row.id == "native-web-script-integrity-absent"
            && row.status == "observed"
            && !row.evidence.contains("fixture.invalid")
    }));
    assert!(rows.iter().any(|row| {
        row.id == "native-web-stylesheet-integrity-absent"
            && row.status == "observed"
            && !row.evidence.contains("fixture.invalid")
    }));
    let token_row = rows
        .iter()
        .find(|row| row.id == "native-web-form-token-absence")
        .expect("state-changing form without a token field");
    assert!(token_row.evidence.contains("1 of 2"));
    assert!(!token_row.evidence.contains("display_name"));
    // The rendered report never carries the fixture secrets.
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("private-fixture-key"));
    assert!(!encoded.contains("fixture-pass"));
    assert!(!encoded.contains("fixture-token"));
    assert!(!encoded.contains("fixture-session-secret"));
    assert!(!encoded.contains("fixture-path-secret"));

    let port = site.address().port();
    let requests = site.finish();
    assert!(
        requests
            .iter()
            .all(|path| !path.contains("fixture-path-secret"))
    );
    let mut service: crate::model::Service = serde_json::from_value(serde_json::json!({
        "port": port, "protocol":"TCP", "name":"HTTP", "basis":"observed", "evidence":"fixture"
    }))
    .unwrap();
    service.fingerprint.web_scans.push(report);
    let findings = findings("localhost", &service);
    let secret = findings
        .iter()
        .find(|finding| finding.finding_type == "web_exposure_indicator")
        .expect("sensitive artifact finding");
    assert_eq!(secret.severity, "high");
    assert_eq!(secret.confidence, "observed_sensitive_artifact");
    assert!(!secret.evidence.contains("private-fixture-key"));
    assert!(
        findings
            .iter()
            .any(|finding| finding.finding_type == "web_policy_indicator"
                && finding.title.contains("debug or error"))
    );
    assert!(findings.iter().any(|finding| {
        finding.finding_type == "web_policy_indicator"
            && finding.title.contains("null origin")
            && finding
                .evidence
                .contains("exploitability remain unassessed")
    }));
    assert!(findings.iter().any(|finding| {
        finding.finding_type == "web_policy_indicator"
            && finding.title.contains("ineffective frame-ancestors")
            && !finding.evidence.contains("fixture.invalid")
    }));
    assert!(findings.iter().any(|finding| {
        finding.finding_type == "web_policy_indicator"
            && finding.title.contains("session-named URL parameters")
            && !finding.evidence.contains("fixture-session-secret")
    }));
    assert!(findings.iter().any(|finding| {
        finding.finding_type == "web_policy_indicator"
            && finding
                .title
                .contains("Password form declares the GET method")
            && !finding.evidence.contains("passfield")
    }));
    assert!(findings.iter().any(|finding| {
        finding.finding_type == "web_policy_indicator"
            && finding.title.contains("does not vary by Origin")
            && !finding.evidence.contains("fixture.example")
    }));
}

#[test]
fn selected_jsonp_is_observed_without_persisting_callback_or_payload() {
    let site = Site::new(|_, _| Reply {
        status: 200,
        headers: "Content-Type: application/javascript\r\n".into(),
        body: "fixtureCallback({\"key\":\"private-value\"});".into(),
    });
    let mut settings = config();
    settings.discover_robots = false;
    settings.discover_sitemap = false;
    settings.soft404_checks = false;
    let report = site.run("/api?callback=fixtureCallback", &settings);
    report.validate().unwrap();
    assert!(
        report
            .pages
            .iter()
            .flat_map(|page| &page.checks)
            .any(|row| row.id == "native-http-jsonp-wrapper" && row.status == "observed")
    );
    let encoded = serde_json::to_string(&report).unwrap();
    assert!(!encoded.contains("fixtureCallback"));
    assert!(!encoded.contains("private-value"));
    site.finish();
}
