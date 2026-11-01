// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit same-origin GET assessment with ephemeral bearer/cookie sessions.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub name: String,
    #[serde(default)]
    pub authorization: String,
    #[serde(default)]
    pub cookie: String,
    #[serde(default)]
    pub session_id: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub path: String,
    #[serde(default)]
    pub denied_roles: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub task_id: String,
    pub host: String,
    pub port: u16,
    pub scheme: String,
    pub roles: Vec<Role>,
    pub routes: Vec<Route>,
    #[serde(default)]
    pub openapi: Option<Value>,
    #[serde(default)]
    pub api_catalog: Option<crate::web_scanner::contracts::Catalog>,
    #[serde(default)]
    pub ca_pem: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub task_id: String,
    pub host: String,
    pub port: u16,
    pub assessed_at: u64,
    pub checks: Vec<Check>,
    pub api_catalog: Option<crate::web_scanner::contracts::Catalog>,
    pub requests: usize,
    pub bytes: usize,
    pub unknown_bytes: usize,
    pub transport: String,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub path: String,
    pub role: String,
    pub outcome: String,
    pub status_code: Option<u16>,
    pub reason: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub session_id: String,
}
pub fn valid_path(p: &str) -> bool {
    p.starts_with('/')
        && !p.starts_with("//")
        && p.len() <= 1024
        && !p.contains(['\\', '#', '{', '}', '?', '%'])
        && p.bytes().all(|b| b.is_ascii_graphic())
        && !p.split('/').any(|s| s == ".." || s == ".")
}
pub fn valid_role_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 50
        && name != "anonymous"
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
pub fn import_routes(root: &Value) -> Result<Vec<Route>, String> {
    let catalog = crate::web_scanner::contracts::openapi(root, "/")?;
    Ok(catalog
        .operations
        .iter()
        .filter(|operation| {
            operation.method == "GET"
                && operation.complete
                && operation.server_kind == "relative"
                && !operation.requires_body
                && operation.security != "unknown"
                && valid_path(&operation.path)
                && !operation.inputs.iter().any(|input| input.required)
        })
        .map(|operation| Route {
            path: operation.path.clone(),
            denied_roles: if operation.security == "protected" {
                vec!["anonymous".into()]
            } else {
                vec![]
            },
        })
        .collect())
}

pub fn validate(r: &Request) -> Result<Vec<Route>, String> {
    if r.task_id.is_empty() || r.task_id.len() > 128 || r.host.is_empty() || r.host.len() > 1024 {
        return Err("Invalid observed endpoint identity bounds".into());
    }
    if r.ca_pem.len() > 32768 || r.ca_pem.contains("PRIVATE KEY") {
        return Err("Use bounded public CA certificates only".into());
    }
    if !["http", "https"].contains(&r.scheme.as_str())
        || r.port == 0
        || r.roles.is_empty()
        || r.roles.len() > 3
    {
        return Err("Use HTTP(S), an observed port and 1–3 session roles".into());
    }
    let mut names = BTreeSet::from(["anonymous".to_string()]);
    for role in &r.roles {
        if !valid_role_name(&role.name)
            || !names.insert(role.name.clone())
            || role.authorization.len() > 8192
            || role.cookie.len() > 8192
            || (role.authorization.is_empty()
                && role.cookie.is_empty()
                && role.session_id.is_empty())
            || (!role.session_id.is_empty()
                && (!role.authorization.is_empty()
                    || !role.cookie.is_empty()
                    || role.session_id.len() > 100
                    || !role
                        .session_id
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))))
            || role
                .authorization
                .chars()
                .chain(role.cookie.chars())
                .any(char::is_control)
        {
            return Err("Invalid role or session header".into());
        }
    }
    if r.scheme == "http"
        && !crate::targets::Target::parse(&r.host)?
            .host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
    {
        return Err(
            "Authenticated API sessions require HTTPS except on literal loopback fixtures".into(),
        );
    }
    if let Some(catalog) = &r.api_catalog {
        catalog.validate()?;
    }
    let mut routes = r.routes.clone();
    if let Some(spec) = &r.openapi {
        for route in import_routes(spec)? {
            if !routes.iter().any(|r| r.path == route.path) {
                routes.push(route);
            }
        }
    }
    if routes.is_empty()
        || routes.len() > 20
        || routes.iter().any(|r| {
            !valid_path(&r.path) || r.denied_roles.iter().any(|role| !names.contains(role))
        })
    {
        return Err("Use 1–20 concrete GET paths and valid denied role names; parameterized paths need explicit values".into());
    }
    let mut paths = BTreeSet::new();
    if routes.iter().any(|r| !paths.insert(&r.path)) {
        return Err("Duplicate API path".into());
    }
    Ok(routes)
}
struct Response {
    code: u16,
    hash: String,
    size: usize,
    login: bool,
}
fn fetch(
    request: &Request,
    binding: &crate::web_sessions::Binding,
    registry: &crate::web_sessions::Registry,
    path: &str,
    role: Option<&Role>,
    budget: &mut crate::web_sessions::Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<Response, String> {
    let response = if let Some(role) = role.filter(|role| !role.session_id.is_empty()) {
        registry.fetch(
            crate::web_sessions::SessionRequest {
                id: &role.session_id,
                role: &role.name,
                binding,
                path,
            },
            budget,
            active,
        )?
    } else {
        let mut headers = Vec::new();
        if let Some(role) = role {
            if !role.authorization.is_empty() {
                headers.push(("authorization".into(), role.authorization.clone()));
            }
            if !role.cookie.is_empty() {
                headers.push(("cookie".into(), role.cookie.clone()));
            }
        }
        budget.fetch(
            binding,
            crate::native_http::CredentialRequest {
                path,
                method: "GET",
                headers: &headers,
                body: &[],
                content_type: "",
            },
            &request.ca_pem,
            active,
        )?
    };
    Ok(Response {
        code: response.status,
        hash: crate::operations::hash(&response.body),
        size: response.body.len(),
        login: crate::web_sessions::login_response(&response),
    })
}
pub fn assess(
    r: Request,
    binding: &crate::web_sessions::Binding,
    registry: &crate::web_sessions::Registry,
    active: &mut dyn FnMut() -> bool,
) -> Result<Report, String> {
    let routes = validate(&r)?;
    if r.task_id != binding.task_id
        || r.host != binding.asset_host
        || r.port != binding.address.port()
        || (r.scheme == "https") != binding.tls
    {
        return Err("Role assessment differs from its observed endpoint binding".into());
    }
    let mut report = Report {
        task_id: r.task_id.clone(),
        host: r.host.clone(),
        port: r.port,
        assessed_at: crate::store::now(),
        checks: vec![],
        requests: 0,
        bytes: 0,
        unknown_bytes: 0,
        transport: "native-pinned-verified-v1".into(),
        api_catalog: r
            .openapi
            .as_ref()
            .map(|spec| crate::web_scanner::contracts::openapi(spec, "/"))
            .transpose()?
            .or_else(|| r.api_catalog.clone()),
    };
    let mut budget = crate::web_sessions::Budget::new(80, 2621440, 90);
    for route in routes {
        let mut responses = Vec::new();
        for role in std::iter::once(None).chain(r.roles.iter().map(Some)) {
            let name = role.map_or("anonymous", |r| r.name.as_str());
            if std::time::Instant::now() >= budget.deadline || !active() {
                report.checks.push(Check {
                    path: route.path.clone(),
                    role: name.into(),
                    outcome: "not_tested".into(),
                    status_code: None,
                    reason: "Assessment time budget exhausted or operation cancelled".into(),
                    session_id: role.map(|r| r.session_id.clone()).unwrap_or_default(),
                });
                continue;
            }
            responses.push((
                name,
                role.map(|r| r.session_id.as_str()).unwrap_or(""),
                fetch(
                    &r,
                    binding,
                    registry,
                    &route.path,
                    role,
                    &mut budget,
                    active,
                ),
            ));
        }
        let baseline = responses.iter().rev().find_map(|(name, _, result)| {
            if !route.denied_roles.iter().any(|n| n == name) {
                result
                    .as_ref()
                    .ok()
                    .filter(|r| (200..300).contains(&r.code) && !r.login && r.size > 0)
            } else {
                None
            }
        });
        for (name, session_id, response) in &responses {
            let denied = route.denied_roles.iter().any(|n| n == name);
            let (outcome, reason, status) = match response {
                Err(_) => (
                    "not_tested",
                    "HTTP/session collection unavailable; pinned trust, live identity and budgets remain unassessed",
                    None,
                ),
                Ok(resp) if denied && (resp.code == 401 || resp.code == 403) => (
                    "checked",
                    "Expected access denial observed",
                    Some(resp.code),
                ),
                Ok(resp)
                    if denied
                        && (200..300).contains(&resp.code)
                        && !resp.login
                        && baseline.is_some_and(|base| base.hash == resp.hash) =>
                {
                    (
                        "candidate",
                        "Denied role received the same nonempty response as an allowed session; review authorization",
                        Some(resp.code),
                    )
                }
                Ok(resp) if denied => (
                    "inconclusive",
                    "Response did not establish expected denial or equivalent authorized content",
                    Some(resp.code),
                ),
                Ok(resp) => (
                    "observed",
                    "GET response recorded; no access-denial expectation configured for this role",
                    Some(resp.code),
                ),
            };
            report.checks.push(Check {
                path: route.path.clone(),
                role: (*name).into(),
                session_id: (*session_id).into(),
                outcome: outcome.into(),
                status_code: status,
                reason: reason.into(),
            });
        }
    }
    report.requests = budget.requests;
    report.bytes = budget.bytes;
    report.unknown_bytes = budget.unknown_bytes;
    validate_report(&report)?;
    Ok(report)
}
pub fn validate_report(report: &Report) -> Result<(), String> {
    if report.checks.len() > 80
        || report.requests > 80
        || report.bytes > 2621440
        || report.unknown_bytes > 2621440
        || report.bytes.saturating_add(report.unknown_bytes) > 2621440
        || !["", "native-pinned-verified-v1"].contains(&report.transport.as_str())
        || report.task_id.len() > 128
        || report.host.len() > 1024
        || report.port == 0
        || report.checks.iter().any(|check| {
            !valid_path(&check.path)
                || (check.role != "anonymous" && !valid_role_name(&check.role))
                || ![
                    "checked",
                    "candidate",
                    "inconclusive",
                    "observed",
                    "error",
                    "not_tested",
                ]
                .contains(&check.outcome.as_str())
                || check
                    .status_code
                    .is_some_and(|code| !(200..=599).contains(&code))
                || check.reason.len() > 300
                || check.reason.chars().any(char::is_control)
                || check.session_id.len() > 100
                || !check
                    .session_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
        })
    {
        return Err("Invalid authenticated role report bounds or evidence".into());
    }
    if let Some(catalog) = &report.api_catalog {
        catalog.validate()?;
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn paths_cannot_escape_origin() {
        for p in [
            "//evil/a",
            "/a/../b",
            "/a%2fb",
            "/x?u=http://evil",
            "/x\\y",
            "/{id}",
        ] {
            assert!(!valid_path(p));
        }
        assert!(valid_path("/api/users/12"));
    }
    #[test]
    fn openapi_inherits_and_overrides_security() {
        let routes=import_routes(&json!({"openapi":"3.0.3","security":[{"bearer":[]}],"paths":{"/private":{"get":{}},"/public":{"get":{"security":[]}},"/users/{id}":{"get":{}},"/write":{"post":{}}}})).unwrap();
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].denied_roles, vec!["anonymous"]);
        assert!(routes[1].denied_roles.is_empty());
    }
}
