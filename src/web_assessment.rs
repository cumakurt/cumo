// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit same-origin GET assessment with ephemeral bearer/cookie sessions.
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::BTreeSet,
    process::Command,
    time::{Duration, Instant},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub name: String,
    #[serde(default)]
    pub authorization: String,
    #[serde(default)]
    pub cookie: String,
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
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub task_id: String,
    pub host: String,
    pub port: u16,
    pub assessed_at: u64,
    pub checks: Vec<Check>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub path: String,
    pub role: String,
    pub outcome: String,
    pub status_code: Option<u16>,
    pub reason: String,
}
pub fn valid_path(p: &str) -> bool {
    p.starts_with('/')
        && !p.starts_with("//")
        && p.len() <= 1024
        && !p.contains(['\\', '#', '{', '}', '?', '%'])
        && p.bytes().all(|b| b.is_ascii_graphic())
        && !p.split('/').any(|s| s == ".." || s == ".")
}
pub fn import_routes(root: &Value) -> Result<Vec<Route>, String> {
    if !root
        .get("openapi")
        .and_then(Value::as_str)
        .is_some_and(|s| s.starts_with("3."))
        && root.get("swagger").and_then(Value::as_str) != Some("2.0")
    {
        return Err("Expected OpenAPI 3.x or Swagger 2.0 JSON".into());
    }
    let paths = root
        .get("paths")
        .and_then(Value::as_object)
        .ok_or("OpenAPI paths object required")?;
    if paths.len() > 200 {
        return Err("OpenAPI input exceeds 200 paths".into());
    }
    let mut routes = Vec::new();
    for (path, node) in paths {
        let Some(get) = node.get("get") else { continue };
        if !valid_path(path) {
            continue;
        }
        let security = get.get("security").or_else(|| root.get("security"));
        let protected = security.and_then(Value::as_array).is_some_and(|a| {
            !a.is_empty()
                && a.iter()
                    .all(|v| v.as_object().is_some_and(|o| !o.is_empty()))
        });
        routes.push(Route {
            path: path.clone(),
            denied_roles: if protected {
                vec!["anonymous".into()]
            } else {
                vec![]
            },
        });
    }
    Ok(routes)
}
fn quote(s: &str) -> String {
    s.replace('\\', "\\\\").replace('"', "\\\"")
}
pub fn validate(r: &Request) -> Result<Vec<Route>, String> {
    if !["http", "https"].contains(&r.scheme.as_str())
        || r.port == 0
        || r.roles.is_empty()
        || r.roles.len() > 3
    {
        return Err("Use HTTP(S), an observed port and 1–3 session roles".into());
    }
    let mut names = BTreeSet::from(["anonymous".to_string()]);
    for role in &r.roles {
        if role.name.is_empty()
            || role.name.len() > 50
            || !role
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            || !names.insert(role.name.clone())
            || role.authorization.len() > 8192
            || role.cookie.len() > 8192
            || role.authorization.is_empty() && role.cookie.is_empty()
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
fn fetch(r: &Request, path: &str, role: Option<&Role>) -> Result<Response, String> {
    let host = crate::targets::Target::parse(&r.host)?.host;
    let url = crate::targets::http_url(&r.scheme, &host, r.port, path);
    let mut config = format!("url = \"{}\"\n", quote(&url));
    if let Some(role) = role {
        if !role.authorization.is_empty() {
            config.push_str(&format!(
                "header = \"Authorization: {}\"\n",
                quote(&role.authorization)
            ));
        }
        if !role.cookie.is_empty() {
            config.push_str(&format!("header = \"Cookie: {}\"\n", quote(&role.cookie)));
        }
    }
    let mut command = Command::new("curl");
    command.args([
        "--disable",
        "--config",
        "-",
        "--silent",
        "--show-error",
        "--noproxy",
        "*",
        "--proto",
        "=http,https",
        "--connect-timeout",
        "3",
        "--max-time",
        "5",
        "--max-redirs",
        "0",
        "--max-filesize",
        "1048576",
        "--write-out",
        "\n%{http_code}",
    ]);
    let bytes = crate::inventory::run_bounded(command, config.into_bytes(), 6, 1049600)?;
    let split = bytes
        .iter()
        .rposition(|b| *b == b'\n')
        .ok_or("Invalid HTTP client output")?;
    let code = std::str::from_utf8(&bytes[split + 1..])
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|c| (100..=599).contains(c))
        .ok_or("Invalid HTTP response status")?;
    let body = &bytes[..split];
    let lower = String::from_utf8_lossy(body).to_ascii_lowercase();
    Ok(Response {
        code,
        hash: crate::operations::hash(body),
        size: body.len(),
        login: lower.contains("type=\"password\"") || lower.contains("type='password'"),
    })
}
pub fn assess(r: Request) -> Result<Report, String> {
    let routes = validate(&r)?;
    let mut report = Report {
        task_id: r.task_id.clone(),
        host: r.host.clone(),
        port: r.port,
        assessed_at: crate::store::now(),
        checks: vec![],
    };
    let deadline = Instant::now() + Duration::from_secs(90);
    for route in routes {
        let mut responses = Vec::new();
        for role in std::iter::once(None).chain(r.roles.iter().map(Some)) {
            let name = role.map_or("anonymous", |r| r.name.as_str());
            if Instant::now() >= deadline {
                report.checks.push(Check {
                    path: route.path.clone(),
                    role: name.into(),
                    outcome: "not_tested".into(),
                    status_code: None,
                    reason: "Assessment time budget exhausted".into(),
                });
                continue;
            }
            responses.push((name, fetch(&r, &route.path, role)));
        }
        let baseline = responses.iter().rev().find_map(|(name, result)| {
            if !route.denied_roles.iter().any(|n| n == name) {
                result
                    .as_ref()
                    .ok()
                    .filter(|r| (200..300).contains(&r.code) && !r.login && r.size > 0)
            } else {
                None
            }
        });
        for (name, response) in &responses {
            let denied = route.denied_roles.iter().any(|n| n == name);
            let (outcome, reason, status) = match response {
                Err(_) => (
                    "error",
                    "HTTP collection failed; trust, authentication and reachability need review",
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
                outcome: outcome.into(),
                status_code: status,
                reason: reason.into(),
            });
        }
    }
    Ok(report)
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
