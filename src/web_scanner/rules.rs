// SPDX-License-Identifier: AGPL-3.0-only
//! Typed native rule scheduling. Catalog declarations cannot introduce executable code.
use super::Config;
use serde::Serialize;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum Phase {
    DiscoveredInput,
    DeclaredFixture,
}

/// Only these compiled implementations can enter the active verification loop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Detector {
    Reflection,
    Markup,
    Sql,
    SqlBoolean,
    SqlTiming,
    Traversal,
    Template,
    Nosql,
    Ssrf,
    XssExecution,
    Command,
    Crlf,
    Redirect,
    Ldap,
    Xpath,
    Xxe,
    StoredXss,
}
impl Detector {
    // Preserve the established order; expensive timing is still explicitly opt-in.
    pub const ALL: [Self; 17] = [
        Self::Reflection,
        Self::Markup,
        Self::Sql,
        Self::SqlBoolean,
        Self::SqlTiming,
        Self::Traversal,
        Self::Template,
        Self::Nosql,
        Self::Ssrf,
        Self::XssExecution,
        Self::Command,
        Self::Crlf,
        Self::Redirect,
        Self::Ldap,
        Self::Xpath,
        Self::Xxe,
        Self::StoredXss,
    ];
    pub fn id(self) -> &'static str {
        match self {
            Self::Reflection => "reflection",
            Self::Markup => "markup",
            Self::Sql => "sql",
            Self::SqlBoolean => "sql_diff",
            Self::SqlTiming => "sql_timing",
            Self::Traversal => "traversal",
            Self::Template => "template",
            Self::Nosql => "nosql",
            Self::Ssrf => "ssrf",
            Self::XssExecution => "xss_execution",
            Self::Command => "command",
            Self::Crlf => "crlf",
            Self::Redirect => "redirect",
            Self::Ldap => "ldap",
            Self::Xpath => "xpath",
            Self::Xxe => "xxe",
            Self::StoredXss => "stored_xss",
        }
    }
    pub fn live_id(self) -> &'static str {
        if self == Self::SqlTiming {
            "sql_diff"
        } else {
            self.id()
        }
    }
    pub fn phase(self) -> Phase {
        match self {
            Self::Xxe | Self::StoredXss => Phase::DeclaredFixture,
            _ => Phase::DiscoveredInput,
        }
    }
    pub fn enabled(self, config: &Config) -> bool {
        match self {
            Self::Reflection => config.reflection_checks,
            Self::Markup => config.markup_checks,
            Self::Sql => config.sql_checks,
            Self::SqlBoolean => config.sql_diff_checks,
            Self::SqlTiming => config.sql_timing_checks,
            Self::Traversal => config.traversal_checks,
            Self::Template => config.template_checks,
            Self::Nosql => config.nosql_checks,
            Self::Ssrf => config.ssrf_checks,
            Self::XssExecution => config.xss_execution_checks,
            Self::Command => config.command_checks,
            Self::Crlf => config.crlf_checks,
            Self::Redirect => config.redirect_checks,
            Self::Ldap => config.ldap_checks,
            Self::Xpath => config.xpath_checks,
            Self::Xxe => config.xxe_checks,
            Self::StoredXss => config.stored_xss_checks,
        }
    }
    /// Validation and each executor still own their detailed budgets and permits.
    /// This common gate must never turn a role transport into anonymous probes.
    pub fn runnable(self, config: &Config, authenticated_transport: bool) -> bool {
        self.enabled(config)
            && !authenticated_transport
            && config.sessions.is_empty()
            && config.resume.is_none()
            && match self {
                Self::Xxe => !config.xxe_fixtures.is_empty(),
                Self::StoredXss => !config.stored_xss_fixtures.is_empty(),
                _ => true,
            }
    }
    fn stage(self) -> &'static str {
        match self {
            Self::XssExecution => "browser_verification",
            Self::Xxe | Self::StoredXss => "declared_fixture",
            _ => "input_verification",
        }
    }
    fn inputs(self) -> &'static [&'static str] {
        match self {
            Self::Xxe => &["declared_xml_body"],
            Self::StoredXss => &["declared_write_field", "declared_readback"],
            _ => &["observed_query_parameter"],
        }
    }
    fn claim(self) -> &'static str {
        match self {
            Self::Reflection => "Marker reflection is not executable XSS.",
            Self::Markup => "Reproduced HTML markup reflection is not script execution.",
            Self::Sql => "Reproduced SQL error signatures do not prove SQL exploitation.",
            Self::SqlBoolean | Self::SqlTiming => {
                "Two-round controlled response separation; not data extraction or a complete exploitation claim."
            }
            Self::Traversal => {
                "Controlled traversal-shaped response evidence; no unrestricted file read claim."
            }
            Self::Template => {
                "Controlled template-expression response evidence; no arbitrary server execution claim."
            }
            Self::Nosql => "Controlled NoSQL-shaped response evidence; no database access claim.",
            Self::Ssrf => {
                "Controlled URL-input response evidence; no external callback or internal-network access claim."
            }
            Self::XssExecution => {
                "Execution requires the isolated browser marker oracle, not reflection alone."
            }
            Self::Command => {
                "Controlled command-shaped response evidence; no arbitrary OS command execution claim."
            }
            Self::Crlf => {
                "Controlled response-header marker evidence; no downstream cache or victim impact claim."
            }
            Self::Redirect => {
                "Controlled redirect-target evidence; no victim impact or authentication-bypass claim."
            }
            Self::Ldap | Self::Xpath => {
                "Controlled parser/error response evidence; no directory or document data access claim."
            }
            Self::Xxe => {
                "Only the explicitly declared XML fixture and bounded entity controls are exercised."
            }
            Self::StoredXss => {
                "Only declared writes/readback and isolated marker execution are assessed; restoration has its own ledger."
            }
        }
    }
    fn descriptor(self) -> Value {
        json!({
            "id": self.id(), "config_flag": format!("{}_checks", self.id()),
            "stage": self.stage(), "phase": self.phase(), "inputs": self.inputs(),
            "executor": "compiled_native_detector", "implementation": "independent_cumo",
            "prerequisites": {
                "anonymous": true, "fresh_scan": true,
                "browser_oracle": matches!(self, Self::XssExecution | Self::StoredXss),
                "declared_fixture": self.phase() == Phase::DeclaredFixture,
                "validated_config": true, "executor_budgets_and_controls": true,
            },
            "claim_boundary": self.claim(),
        })
    }
}

/// A pure inventory of compiled rules and separately owned evaluators. It does
/// not accept a vendor script name, payload or executable body from a caller.
pub(crate) fn catalog() -> Value {
    let mut rules: Vec<Value> = Detector::ALL
        .into_iter()
        .map(Detector::descriptor)
        .collect();
    for (id, inputs, boundary) in [
        (
            "passive_policy",
            vec!["response_headers", "response_cookies"],
            "Observed response policy is not complete application coverage.",
        ),
        (
            "http_exposure",
            vec!["response_status", "response_body"],
            "Path/status/content markers are exposure observations, not confirmed CVE exploitation.",
        ),
        (
            "modern_metadata",
            vec!["response_body", "response_cookies", "response_links"],
            "API credential, unsigned-JWT and OAuth advertisements do not prove server acceptance or authorization bypass.",
        ),
        (
            "response_hygiene",
            vec!["response_body", "response_headers", "response_status"],
            "Debug error pages, version-bearing headers, wildcard CORS and advertised methods are observations; none of them establishes exploitability.",
        ),
        (
            "form_token_observation",
            vec!["rendered_form_method", "rendered_form_field_names"],
            "A missing token field is inventory; cookie-only protection, SameSite, origin checks and middleware are unassessed.",
        ),
        (
            "sensitive_file_exposure",
            vec!["observed_path", "response_body", "response_status"],
            "A known sensitive artifact is served only when both its path and a structural format marker match; the values are discarded and credential validity is not tested.",
        ),
    ] {
        rules.push(json!({"id":id,"stage":"http_response","inputs":inputs,
            "executor":"response_evaluator","implementation":"independent_cumo",
            "selection":"evaluated_on_eligible_collected_responses","claim_boundary":boundary}));
    }
    rules.push(json!({"id":"api_inventory","stage":"api_operation","inputs":["observed_api_contract"],
        "executor":"api_inventory_scheduler","implementation":"independent_cumo",
        "prerequisites":{"eligible_bound_same_origin_get":true},
        "claim_boundary":"Declared operations are inventory; unsupported methods and required inputs are not guessed."}));
    for (id, flag, expectation) in [
        (
            "authorization",
            "authorization_checks",
            "authorization_expectations",
        ),
        ("bfla", "bfla_checks", "bfla_expectations"),
    ] {
        rules.push(json!({"id":id,"config_flag":flag,"stage":"role_authorization",
            "inputs":["declared_role_resource_expectation"],"executor":"session_orchestrator",
            "implementation":"independent_cumo",
            "prerequisites":{"minimum_session_references":2,"declared_expectations":expectation,"live_identity_checks":true},
            "claim_boundary":"Only explicit role/object/function expectations and validated live identities are compared; business logic is not inferred."}));
    }
    json!({"version":1,"active_detector_order":Detector::ALL.map(Detector::id),"rules":rules,
    "notes":[
        "Only compiled detectors enter the native verification pipeline. Metadata cannot add executable rules.",
        "Configuration validation, scope, identity, cancellation, request/byte/deadline limits and per-fixture permits remain authoritative.",
        "This is Cumo's implemented rule structure, not an assertion that every third-party catalog declaration was reconstructed."
    ]})
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selection_uses_real_flags_and_rejects_role_or_resumed_probe_contexts() {
        let mut config = Config {
            enabled: true,
            reflection_checks: true,
            sql_diff_checks: true,
            sql_timing_checks: true,
            ..Default::default()
        };
        let selected = || {
            Detector::ALL
                .into_iter()
                .filter(|rule| rule.runnable(&config, false))
                .map(Detector::id)
                .collect::<Vec<_>>()
        };
        assert_eq!(selected(), vec!["reflection", "sql_diff", "sql_timing"]);
        assert!(
            Detector::ALL
                .into_iter()
                .all(|rule| !rule.runnable(&config, true))
        );
        config.reflection_checks = false;
        config.sql_diff_checks = false;
        config.sql_timing_checks = false;
        assert!(
            Detector::ALL
                .into_iter()
                .all(|rule| !rule.runnable(&config, false))
        );
    }
    #[test]
    fn declared_rules_do_not_execute_from_a_flag_without_a_fixture() {
        let config = Config {
            enabled: true,
            xxe_checks: true,
            stored_xss_checks: true,
            ..Default::default()
        };
        for rule in [Detector::Xxe, Detector::StoredXss] {
            assert!(rule.enabled(&config));
            assert_eq!(rule.phase(), Phase::DeclaredFixture);
            assert!(!rule.runnable(&config, false));
        }
        assert_eq!(Detector::SqlTiming.live_id(), "sql_diff");
    }
    #[test]
    fn inventory_is_unique_explicit_and_does_not_register_vendor_names_as_executors() {
        let catalog = catalog();
        let mut ids = std::collections::BTreeSet::new();
        for rule in catalog["rules"].as_array().unwrap() {
            assert!(ids.insert(rule["id"].as_str().unwrap()));
            assert!(!rule["claim_boundary"].as_str().unwrap().is_empty());
        }
        assert_eq!(
            catalog["active_detector_order"].as_array().unwrap().len(),
            17
        );
        assert!(ids.contains("authorization"));
        assert!(ids.contains("modern_metadata"));
        assert!(!ids.contains("Unknown.script"));
        assert_eq!(
            Detector::ALL
                .into_iter()
                .filter(|rule| rule.phase() == Phase::DiscoveredInput)
                .count(),
            15
        );
    }
}
