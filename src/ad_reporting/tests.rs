// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::{ad::PasswordPolicy, store::Store};
use std::sync::{Arc, Mutex};

fn fixture() -> Report {
    let finding = Finding {
        check_id: "domain|policy".into(),
        title: "Case <review>".into(),
        description: "Description".into(),
        severity: "high".into(),
        severity_reason: "Observed default".into(),
        domain: "example.test".into(),
        controller: "dc=1\nother".into(),
        affected_object: "  =1+1".into(),
        evidence: "Observed x & \"y\" <script>alert(1)</script>".into(),
        readonly_check: "Read domain defaults".into(),
        impact: "Impact".into(),
        remediation: "Review password policy".into(),
        status: "risk_indicator".into(),
    };
    let mut unassessed = finding.clone();
    unassessed.status = "not_assessed".into();
    unassessed.title = "Incomplete observation".into();
    Report {
        id: "ad-export-fixture".into(),
        name: String::new(),
        task_id: String::new(),
        created_at: 1_700_000_000,
        domains: vec!["example.test".into()],
        scope: "192.0.2.9".into(),
        controllers: vec![DcReport {
            address: "192.0.2.9".into(),
            hostname: "dc.example.test".into(),
            password_policy: Some(PasswordPolicy {
                minimum_length: Some(14),
                lockout_threshold: Some(0),
                complexity_enabled: Some(false),
                ..Default::default()
            }),
            inventory_metrics: [(
                "disabled_users".into(),
                crate::ad::InventoryMetric {
                    matched: 2,
                    readable: 10,
                },
            )]
            .into(),
            coverage: [(
                "VisibleUsers".into(),
                Coverage {
                    entries: 12,
                    complete: false,
                    limit_reason: "Limit & visibility".into(),
                    ..Default::default()
                },
            )]
            .into(),
            ..Default::default()
        }],
        findings: vec![finding, unassessed],
        truncated: true,
        omitted_findings: 2,
    }
}

#[test]
fn published_views_preserve_assessment_provenance_without_active_content() {
    let report = fixture();
    let technical = html(&report, Language::Tr, true).unwrap();
    assert!(technical.contains("<html lang=\"tr\">"));
    assert!(technical.contains("ad-export-fixture"));
    assert!(technical.contains("En kısa parola uzunluğu</dt><dd>14"));
    assert!(technical.contains("Hesap kilitleme eşiği</dt><dd>0"));
    assert!(technical.contains("Parola karmaşıklığı</dt><dd>Devre dışı"));
    assert!(technical.contains("Devre dışı kullanıcılar</dt><dd>2 / 10 okunabilir"));
    assert!(technical.contains("Tamamlanan / kayıtlı dizin sorguları</dt><dd>0 / 1"));
    assert!(technical.contains("Kısmi Limit &amp; visibility"));
    assert!(technical.contains("Incomplete observation"));
    assert!(technical.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(!technical.contains("<script>"));

    let executive = html(&report, Language::En, false).unwrap();
    assert!(executive.contains("Not assessed</dt><dd>1</dd>"));
    assert!(executive.contains("Omitted findings</dt><dd>2</dd>"));
    assert!(executive.contains("Case &lt;review&gt;"));
    assert!(!executive.contains("Incomplete observation"));
    assert!(!executive.contains("alert(1)"));

    let word = docx::render(&report, Language::Tr, true).unwrap();
    assert!(word.starts_with(b"PK\x03\x04"));
    let contents = String::from_utf8_lossy(&word);
    assert!(contents.contains("word/document.xml"));
    assert!(contents.contains("Kısmi Limit &amp; visibility"));
    assert!(contents.contains("En kısa parola uzunluğu"));
    assert!(contents.contains("2 / 10 okunabilir"));
    assert!(contents.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
}

#[test]
fn integration_exports_use_structured_metadata_and_safe_escaping() {
    let report = fixture();
    let csv = csv(&report, Language::En).unwrap();
    assert!(csv.starts_with("\"Report ID\",\"Recorded at UTC\","));
    assert!(csv.contains("\"'  =1+1\""));
    assert!(csv.contains("\"\"y\"\""));
    let xml = xml(&report).unwrap();
    assert!(xml.contains("truncated=\"true\" omitted-findings=\"2\""));
    assert!(xml.contains("<minimum-length>14</minimum-length>"));
    assert!(xml.contains("<complexity-enabled>false</complexity-enabled>"));
    assert!(
        xml.contains("<inventory-metric name=\"disabled_users\" matched=\"2\" readable=\"10\"/>")
    );
    assert!(xml.contains("complete=\"false\"><reason>Limit &amp; visibility</reason>"));
    assert!(xml.contains("Case &lt;review&gt;"));
    assert!(!xml.contains("<script>"));

    let lines = json_lines(&report).unwrap();
    let items: Vec<Value> = lines
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(items.len(), 4);
    assert_eq!(items[0]["omitted_findings"], 2);
    assert_eq!(
        items[1]["controller"]["password_policy"]["minimum_length"],
        14
    );
    assert_eq!(items[3]["finding"]["status"], "not_assessed");
    assert_eq!(
        items[1]["controller"]["inventory_metrics"]["disabled_users"]["readable"],
        10
    );
    let cef = cef(&report).unwrap();
    assert_eq!(cef.lines().count(), 2);
    assert!(cef.contains("domain\\|policy|Case <review>|8|rt=1700000000000"));
    assert!(cef.contains("dhost=dc\\=1\\nother"));
    assert!(cef.contains("Incomplete observation|0|"));
    assert!(!cef.contains("alert(1)"));
}

#[test]
fn resolves_report_exports_inside_active_workspace_without_modifying_records() {
    let dir = std::env::temp_dir().join(crate::operations::id("cumo-ad-export-test"));
    let mut db = Store::open(&dir).unwrap();
    db.workspace.ad_reports.push(fixture());
    let store = Arc::new(Mutex::new(db));
    let basename = "/api/ad/reports/ad-export-fixture/export/";

    for format in [
        "technical-html",
        "executive-html",
        "csv",
        "jsonl",
        "cef",
        "xml",
    ] {
        let path = format!("{basename}{format}?language=tr");
        let response = crate::ad_api::dispatch(&store, "GET", &path, b"").unwrap();
        assert!(
            response["filename"]
                .as_str()
                .is_some_and(|name| name.starts_with("cumo-ad-"))
        );
        assert!(
            response["document"]
                .as_str()
                .is_some_and(|document| !document.is_empty())
        );
        assert!(!binary_route(&path));
    }
    let word = format!("{basename}executive-docx?language=tr");
    assert!(binary_route(&word));
    assert!(crate::ad_api::dispatch(&store, "GET", &word, b"").is_err());
    assert!(
        binary_export(&store, &word)
            .unwrap()
            .bytes
            .starts_with(b"PK\x03\x04")
    );
    assert!(
        crate::ad_api::dispatch(&store, "GET", &format!("{basename}csv?language=de"), b"").is_err()
    );
    assert!(
        crate::ad_api::dispatch(
            &store,
            "GET",
            "/api/ad/reports/not-in-this-workspace/export/csv",
            b""
        )
        .is_err()
    );
    assert_eq!(store.lock().unwrap().workspace.ad_reports.len(), 1);
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn exports_saved_inventory_in_separate_excel_sheets() {
    use crate::ad::{DirectoryUser, DomainAdminMembership, NamedInventory};

    let dir = std::env::temp_dir().join(crate::operations::id("cumo-ad-xlsx-test"));
    let mut db = Store::open(&dir).unwrap();
    let mut report = fixture();
    report.controllers[0].named_inventory = Some(NamedInventory {
        users: vec![DirectoryUser {
            account: "=1+1<&".into(),
            display_name: None,
            principal_name: None,
            enabled: Some(true),
        }],
        domain_admins: Some(DomainAdminMembership {
            group_dn: "CN=Renamed admins,DC=example,DC=test".into(),
            direct_members: vec!["CN=Example member,DC=example,DC=test".into()],
            omitted_members: 1,
            complete: false,
        }),
        ..Default::default()
    });
    db.workspace.ad_reports.push(report);
    let store = Arc::new(Mutex::new(db));
    let path = "/api/ad/reports/ad-export-fixture/export/xlsx?language=tr";
    assert!(binary_route(path));
    let attachment = binary_export(&store, path).unwrap();
    assert_eq!(attachment.filename, "cumo-ad-inventory.xlsx");
    assert_eq!(attachment.mime, xlsx::MIME);
    assert!(attachment.bytes.starts_with(b"PK\x03\x04"));
    let parts = String::from_utf8_lossy(&attachment.bytes);
    for sheet in [
        "Users",
        "Groups",
        "Domain Admins",
        "Enterprise Admins",
        "Healthcheck",
        "Coverage",
    ] {
        assert!(parts.contains(&format!("name=\"{sheet}\"")), "{sheet}");
    }
    assert!(
        parts
            .contains(r#"<c t="inlineStr"><is><t xml:space="preserve">=1+1&lt;&amp;</t></is></c>"#)
    );
    assert!(!parts.contains("<f>"));
    assert!(parts.contains("CN=Example member,DC=example,DC=test"));
    assert!(parts.contains("Kısmi"));
    assert!(parts.contains("Değerlendirilmedi"));
    drop(store);
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn exports_healthcheck_rules_with_scores_and_coverage_notes() {
    use crate::ad_healthcheck::{RuleResult, Summary};

    let mut report = fixture();
    report.controllers[0].healthcheck = Some(Summary {
        score: 30,
        maturity: 2,
        assessed: 2,
        risky: 1,
        not_assessed: 1,
        categories: [("anomalies".into(), 30)].into(),
        rules: vec![
            RuleResult {
                id: "A-Krbtgt".into(),
                title: "Rotate the krbtgt password".into(),
                category: "anomalies".into(),
                model: "GoldenTicket".into(),
                status: "risk".into(),
                points: 30,
                value: Some(900),
                threshold: Some(732),
                maturity: 2,
                source: "directory".into(),
                details: vec!["object-aaaaaaaaaaaa".into()],
                note: "The krbtgt password was last set 900 day(s) before the assessment".into(),
            },
            RuleResult {
                id: "A-LDAPSigningDisabled".into(),
                title: "LDAP signing".into(),
                category: "anomalies".into(),
                model: "NetworkSniffing".into(),
                status: "not_assessed".into(),
                maturity: 2,
                source: "gpo".into(),
                note: "Requires group policy file parsing from SYSVOL".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    });
    let html = super::html(&report, Language::En, true).unwrap();
    assert!(html.contains("PingCastle-compatible healthcheck"));
    assert!(html.contains("A-Krbtgt"));
    assert!(html.contains("object-aaaaaaaaaaaa"));
    assert!(html.contains("Requires group policy file parsing from SYSVOL"));
    let csv = super::csv(&report, Language::En).unwrap();
    assert!(csv.contains("A-Krbtgt"));
    assert!(csv.contains("30 point(s) at maturity level 2"));
    let xml = super::xml(&report).unwrap();
    assert!(xml.contains("<healthcheck score=\"30\""));
    assert!(xml.contains("<rule id=\"A-Krbtgt\""));
    let jsonl = super::json_lines(&report).unwrap();
    assert!(jsonl.contains("\"healthcheck\""));
    let bytes = xlsx::render(&report, Language::En).unwrap();
    let parts = String::from_utf8_lossy(&bytes);
    assert!(parts.contains("name=\"Healthcheck\""));
    assert!(parts.contains("A-Krbtgt"));
}
