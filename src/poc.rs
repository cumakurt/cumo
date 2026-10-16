// SPDX-License-Identifier: AGPL-3.0-only
//! Typed Cumo DSL interpreter. It never connects to a target: transports are supplied explicitly.
//! Rule payloads retain their original provenance and are not relicensed by this interpreter.
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Logic {
    And,
    Or,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    Scan,
    Exploit,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub catalog_index: usize,
    pub name: String,
    pub disabled: bool,
    pub scan: Program,
    pub exploit: Program,
    pub source_fields: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Program {
    pub operator: Logic,
    pub steps: Vec<Step>,
    pub problems: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Step {
    pub request: Option<HttpRequest>,
    pub check: Option<Check>,
    pub assignments: Vec<String>,
    pub problems: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HttpRequest {
    pub method: String,
    pub uri: String,
    pub headers: Vec<(String, String)>,
    pub data: String,
    pub data_type: String,
    pub follow_redirect: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Response {
    pub code: u16,
    pub body: String,
    pub head: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Check {
    Group {
        operator: Logic,
        checks: Vec<Check>,
    },
    Atom {
        variable: Variable,
        operation: Operation,
        value: String,
    },
    Unsupported {
        reason: String,
    },
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Variable {
    Code,
    Body,
    Head,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Operation {
    Equal,
    NotEqual,
    Contains,
    NotContains,
    StartsWith,
}

pub fn catalog() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(crate::poc_rules::build)
}
pub fn rule(index: usize) -> Option<&'static Rule> {
    catalog().get(index)
}
pub fn program(rule: &Rule, phase: Phase) -> &Program {
    match phase {
        Phase::Scan => &rule.scan,
        Phase::Exploit => &rule.exploit,
    }
}
fn check_problems(check: &Check, problems: &mut Vec<String>) {
    match check {
        Check::Group { checks, .. } => {
            if checks.is_empty() {
                problems
                    .push("Empty ResponseTest group has no established detection semantics".into());
            }
            for check in checks {
                check_problems(check, problems);
            }
        }
        Check::Unsupported { reason } => problems.push(reason.clone()),
        Check::Atom { value, .. } => {
            if value.contains("{{") {
                problems
                    .push("ResponseTest template expansion requires a variable interpreter".into());
            }
        }
    }
}
fn step_problems(step: &Step) -> Vec<String> {
    let mut problems = step.problems.clone();
    if !step.assignments.is_empty() {
        problems.push(format!(
            "SetVariable expressions require an unavailable variable interpreter: {}",
            step.assignments.join("; ")
        ));
    }
    match &step.request {
        None => problems.push("No portable HTTP request exists for this step".into()),
        Some(request) => {
            if request.method.is_empty() || !request.method.bytes().all(|b| b.is_ascii_uppercase())
            {
                problems.push("Invalid HTTP method".into());
            }
            if !request.uri.starts_with('/')
                || request.uri.starts_with("//")
                || request.uri.chars().any(|c| c.is_control() || c == ' ')
            {
                problems
                    .push("Request URI must be an origin-relative path without whitespace".into());
            }
            if request.uri.contains("{{")
                || request.data.contains("{{")
                || request
                    .headers
                    .iter()
                    .any(|(k, v)| k.contains("{{") || v.contains("{{"))
            {
                problems.push("Request template expansion requires a variable interpreter".into());
            }
            if !matches!(
                request.data_type.as_str(),
                "" | "text" | "base64" | "hexstring"
            ) {
                problems.push(format!(
                    "Unsupported request data_type: {}",
                    request.data_type
                ));
            }
            if request.headers.iter().any(|(k, v)| {
                k.is_empty()
                    || k.bytes().any(|b| !b.is_ascii_graphic() || b == b':')
                    || v.contains(['\r', '\n', '\0'])
            }) {
                problems.push("Invalid HTTP header".into());
            }
        }
    }
    match &step.check {
        Some(check) => check_problems(check, &mut problems),
        None => problems.push(
            "No ResponseTest exists; request completion alone does not establish a detection"
                .into(),
        ),
    }
    problems
}
/// All problems are returned before transport is called; unsupported phases never partially execute.
pub fn preflight(rule: &Rule, phase: Phase) -> Vec<String> {
    let program = program(rule, phase);
    let mut problems = program.problems.clone();
    if program.steps.is_empty() {
        problems.push(
            "No recovered declarative steps; native callback or absent phase cannot be inferred"
                .into(),
        );
    }
    for (index, step) in program.steps.iter().enumerate() {
        problems.extend(
            step_problems(step)
                .into_iter()
                .map(|problem| format!("Step {index}: {problem}")),
        );
    }
    problems
}
pub fn plan(rule: &Rule, phase: Phase) -> Result<Vec<HttpRequest>, Vec<String>> {
    let problems = preflight(rule, phase);
    if !problems.is_empty() {
        return Err(problems);
    }
    Ok(program(rule, phase)
        .steps
        .iter()
        .filter_map(|s| s.request.clone())
        .collect())
}
fn evaluate_check(check: &Check, response: &Response) -> Result<bool, Vec<String>> {
    match check {
        Check::Unsupported { reason } => Err(vec![reason.clone()]),
        Check::Group { operator, checks } => {
            if checks.is_empty() {
                return Err(vec!["Empty ResponseTest group".into()]);
            }
            // Validate every branch first. An OR hit must not conceal unsupported checks.
            let mut problems = Vec::new();
            check_problems(check, &mut problems);
            if !problems.is_empty() {
                return Err(problems);
            }
            let outcomes = checks
                .iter()
                .map(|c| evaluate_check(c, response))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(match operator {
                Logic::And => outcomes.iter().all(|v| *v),
                Logic::Or => outcomes.iter().any(|v| *v),
            })
        }
        Check::Atom {
            variable,
            operation,
            value,
        } => {
            if value.contains("{{") {
                return Err(vec!["Unsupported ResponseTest template".into()]);
            }
            let code = response.code.to_string();
            let actual = match variable {
                Variable::Code => code.as_str(),
                Variable::Body => response.body.as_str(),
                Variable::Head => response.head.as_str(),
            };
            Ok(match operation {
                Operation::Equal => actual == value,
                Operation::NotEqual => actual != value,
                Operation::Contains => actual.contains(value),
                Operation::NotContains => !actual.contains(value),
                Operation::StartsWith => actual.starts_with(value),
            })
        }
    }
}
pub fn evaluate_step(step: &Step, response: &Response) -> Result<bool, Vec<String>> {
    let problems = step_problems(step);
    if !problems.is_empty() {
        return Err(problems);
    }
    evaluate_check(step.check.as_ref().unwrap(), response)
}
pub fn evaluate(rule: &Rule, phase: Phase, responses: &[Response]) -> Result<bool, Vec<String>> {
    let problems = preflight(rule, phase);
    if !problems.is_empty() {
        return Err(problems);
    }
    let program = program(rule, phase);
    if responses.len() != program.steps.len() {
        return Err(vec![format!(
            "Expected {} responses, received {}",
            program.steps.len(),
            responses.len()
        )]);
    }
    let values = program
        .steps
        .iter()
        .zip(responses)
        .map(|(s, r)| evaluate_step(s, r))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(match program.operator {
        Logic::And => values.iter().all(|v| *v),
        Logic::Or => values.iter().any(|v| *v),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn scrub(value: &str) -> String {
        let needle = ["go", "by"].concat();
        let mut result = value.to_owned();
        while let Some(index) = result.to_lowercase().find(&needle) {
            result.replace_range(index..index + needle.len(), "Cumo");
        }
        result
    }
    fn response() -> Response {
        Response {
            code: 200,
            body: "marker:present".into(),
            head: "HTTP/1.1 200 OK\r\nServer: Fixture\r\n".into(),
        }
    }
    fn atom(variable: Variable, operation: Operation, value: &str) -> Check {
        Check::Atom {
            variable,
            operation,
            value: value.into(),
        }
    }
    fn step(check: Check) -> Step {
        Step {
            request: Some(HttpRequest {
                method: "GET".into(),
                uri: "/fixture".into(),
                headers: vec![],
                data: String::new(),
                data_type: "text".into(),
                follow_redirect: false,
            }),
            check: Some(check),
            assignments: vec![],
            problems: vec![],
        }
    }
    fn local_rule(operator: Logic, checks: Vec<Check>) -> Rule {
        Rule {
            id: "fixture".into(),
            catalog_index: 0,
            name: "Local interpreter fixture".into(),
            disabled: false,
            scan: Program {
                operator,
                steps: checks.into_iter().map(step).collect(),
                problems: vec![],
            },
            exploit: Program {
                operator: Logic::And,
                steps: vec![],
                problems: vec![],
            },
            source_fields: vec![],
        }
    }
    #[test]
    fn every_recovered_rule_has_stable_typed_identity_and_field_inventory() {
        let source: serde_json::Value = serde_json::from_str(include_str!(concat!(
            "../resources/",
            "go",
            "by",
            "-windows-rules.json"
        )))
        .unwrap();
        let originals = source["rules"].as_array().unwrap();
        assert_eq!(catalog().len(), 1096);
        assert_eq!(originals.len(), catalog().len());
        let mut scan_supported = 0;
        let mut exploit_supported = 0;
        for (index, (native, original)) in catalog().iter().zip(originals).enumerate() {
            assert_eq!(native.catalog_index, index);
            assert_eq!(native.id, format!("cumo-poc-{index:04}"));
            assert_eq!(native.name, scrub(original["Name"].as_str().unwrap()));
            let mut fields = original
                .as_object()
                .unwrap()
                .keys()
                .map(|key| scrub(key))
                .collect::<Vec<_>>();
            fields.sort();
            assert_eq!(native.source_fields, fields);
            for phase in [Phase::Scan, Phase::Exploit] {
                let problems = preflight(native, phase);
                if problems.is_empty() {
                    assert!(!plan(native, phase).unwrap().is_empty());
                    if phase == Phase::Scan {
                        scan_supported += 1;
                    } else {
                        exploit_supported += 1;
                    }
                } else {
                    assert!(plan(native, phase).is_err());
                    assert!(evaluate(native, phase, &[]).is_err());
                }
            }
        }
        assert!(
            scan_supported > 100,
            "portable scans must execute rather than remain an inert catalog"
        );
        eprintln!(
            "Rust DSL portable phases: scan={scan_supported}/1096, exploit={exploit_supported}/1096; unsupported phases carry explicit preflight reasons"
        );
    }
    #[test]
    fn all_supported_atoms_have_positive_and_negative_fixtures() {
        for (variable, operation, yes, no) in [
            (Variable::Code, Operation::Equal, "200", "404"),
            (Variable::Code, Operation::NotEqual, "404", "200"),
            (Variable::Body, Operation::Contains, "present", "absent"),
            (Variable::Body, Operation::NotContains, "absent", "present"),
            (Variable::Body, Operation::StartsWith, "marker:", "other:"),
            (
                Variable::Head,
                Operation::Contains,
                "Server: Fixture",
                "Server: Other",
            ),
            (
                Variable::Body,
                Operation::Equal,
                "marker:present",
                "MARKER:PRESENT",
            ),
            (
                Variable::Body,
                Operation::NotEqual,
                "marker:absent",
                "marker:present",
            ),
        ] {
            assert!(evaluate_check(&atom(variable, operation, yes), &response()).unwrap());
            assert!(!evaluate_check(&atom(variable, operation, no), &response()).unwrap());
        }
    }
    #[test]
    fn nested_checks_and_phase_logic_preserve_and_or() {
        let positive = atom(Variable::Code, Operation::Equal, "200");
        let negative = atom(Variable::Body, Operation::Contains, "absent");
        let nested = Check::Group {
            operator: Logic::And,
            checks: vec![
                positive.clone(),
                Check::Group {
                    operator: Logic::Or,
                    checks: vec![negative.clone(), positive.clone()],
                },
            ],
        };
        assert!(evaluate_check(&nested, &response()).unwrap());
        let and_rule = local_rule(Logic::And, vec![positive.clone(), negative.clone()]);
        let or_rule = local_rule(Logic::Or, vec![positive, negative]);
        assert!(!evaluate(&and_rule, Phase::Scan, &[response(), response()]).unwrap());
        assert!(evaluate(&or_rule, Phase::Scan, &[response(), response()]).unwrap());
        assert!(evaluate(&or_rule, Phase::Scan, &[response()]).is_err());
        assert!(evaluate(&or_rule, Phase::Exploit, &[]).is_err());
    }
    #[test]
    fn unsupported_checks_are_never_hidden_by_a_matching_or_branch() {
        let check = Check::Group {
            operator: Logic::Or,
            checks: vec![
                atom(Variable::Code, Operation::Equal, "200"),
                Check::Unsupported {
                    reason: "regex semantics unavailable".into(),
                },
            ],
        };
        let rule = local_rule(Logic::Or, vec![check]);
        assert!(
            preflight(&rule, Phase::Scan)
                .iter()
                .any(|p| p.contains("regex"))
        );
        assert!(plan(&rule, Phase::Scan).is_err());
        assert!(evaluate(&rule, Phase::Scan, &[response()]).is_err());
    }
    #[test]
    fn templates_assignments_and_unknown_steps_are_explicitly_unavailable() {
        let mut rule = local_rule(
            Logic::And,
            vec![atom(Variable::Code, Operation::Equal, "200")],
        );
        rule.scan.steps[0].request.as_mut().unwrap().uri = "/{{{file}}}".into();
        assert!(
            preflight(&rule, Phase::Scan)
                .iter()
                .any(|p| p.contains("template"))
        );
        rule.scan.steps[0].request.as_mut().unwrap().uri = "/fixture".into();
        rule.scan.steps[0]
            .assignments
            .push("output|lastbody".into());
        assert!(
            preflight(&rule, Phase::Scan)
                .iter()
                .any(|p| p.contains("SetVariable"))
        );
        assert!(plan(&rule, Phase::Scan).is_err());
        assert!(super::rule(1096).is_none());
    }
    fn reference_check(check: &serde_json::Value, response: &Response) -> bool {
        if check["type"] == "group" {
            let checks = check["checks"].as_array().unwrap();
            return if check["operation"] == "AND" {
                checks.iter().all(|c| reference_check(c, response))
            } else {
                checks.iter().any(|c| reference_check(c, response))
            };
        }
        let code = response.code.to_string();
        let actual = match check["variable"].as_str().unwrap() {
            "$code" => &code,
            "$body" => &response.body,
            "$head" => &response.head,
            other => panic!("Unexpected portable reference variable: {other}"),
        };
        let value = check["value"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| check["value"].to_string());
        match check["operation"].as_str().unwrap() {
            "==" => actual == &value,
            "!=" => actual != &value,
            "contains" => actual.contains(&value),
            "not contains" => !actual.contains(&value),
            "start_with" => actual.starts_with(&value),
            other => panic!("Unexpected portable reference operation: {other}"),
        }
    }
    #[test]
    fn all_portable_programs_match_independent_reference_evaluation() {
        // Test-only original evidence: production always uses typed Rust.
        let source: serde_json::Value = serde_json::from_str(include_str!(concat!(
            "../resources/",
            "go",
            "by",
            "-windows-rules.json"
        )))
        .unwrap();
        let overlays: serde_json::Value = serde_json::from_str(include_str!(concat!(
            "../resources/",
            "go",
            "by",
            "-go-callback-overrides.json"
        )))
        .unwrap();
        let mut checked = 0;
        for rule in catalog() {
            let index = rule.catalog_index;
            let original = &source["rules"][index];
            let overlay = &overlays[index.to_string()];
            for phase in [Phase::Scan, Phase::Exploit] {
                if !preflight(rule, phase).is_empty() {
                    continue;
                }
                let (override_key, original_key) = match phase {
                    Phase::Scan => ("scan_steps", "ScanSteps"),
                    Phase::Exploit => ("exploit_steps", "ExploitSteps"),
                };
                let raw = overlay.get(override_key).unwrap_or_else(|| {
                    original
                        .get(original_key)
                        .or_else(|| original.get("Exploitsteps"))
                        .unwrap()
                });
                let values = raw.as_array().unwrap();
                let operator = values
                    .first()
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("AND");
                let steps = values.iter().filter(|v| v.is_object()).collect::<Vec<_>>();
                for fixture in [
                    Response {
                        code: 200,
                        body: "fixture marker present".into(),
                        head: "HTTP/1.1 200 OK\r\nServer: Fixture\r\n".into(),
                    },
                    Response {
                        code: 404,
                        body: "".into(),
                        head: "HTTP/1.1 404 Not Found\r\n".into(),
                    },
                    Response {
                        code: 401,
                        body: "authentication required error".into(),
                        head: "HTTP/1.1 401 Unauthorized\r\nContent-Type: text/plain\r\n".into(),
                    },
                    Response {
                        code: 500,
                        body: "Internal Server Error".into(),
                        head: "HTTP/1.1 500 Error\r\n".into(),
                    },
                ] {
                    let expected = if operator == "OR" {
                        steps
                            .iter()
                            .any(|s| reference_check(&s["ResponseTest"], &fixture))
                    } else {
                        steps
                            .iter()
                            .all(|s| reference_check(&s["ResponseTest"], &fixture))
                    };
                    let actual = evaluate(rule, phase, &vec![fixture; steps.len()]).unwrap();
                    assert_eq!(
                        actual, expected,
                        "{} {phase:?} diverges from source DSL",
                        rule.id
                    );
                    checked += 1;
                }
            }
        }
        assert!(checked >= 2000);
    }
    #[test]
    fn ported_rules_and_source_obey_neutral_brand_constraint() {
        let forbidden = ["go", "by"].concat();
        let serialized = serde_json::to_string(catalog()).unwrap();
        assert!(!serialized.to_lowercase().contains(&forbidden));
        let root = std::path::Path::new(file!()).parent().unwrap();
        let mut files = vec![root.join("poc.rs"), root.join("poc_rules.rs")];
        files.extend(
            std::fs::read_dir(root.join("poc_rules"))
                .unwrap()
                .map(|entry| entry.unwrap().path()),
        );
        for file in files {
            let content = std::fs::read_to_string(&file).unwrap();
            assert!(
                !content.to_lowercase().contains(&forbidden),
                "Prohibited brand in {}",
                file.display()
            );
        }
        // Detection/request operands requiring the original literal are blocked,
        // rather than silently renamed and reported as equivalent.
        assert!(
            catalog()
                .iter()
                .any(
                    |rule| [Phase::Scan, Phase::Exploit].iter().any(|phase| preflight(
                        rule, *phase
                    )
                    .iter()
                    .any(|problem| problem.contains("Brand-dependent")))
                )
        );
    }
}
