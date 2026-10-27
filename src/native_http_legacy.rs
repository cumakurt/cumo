// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded legacy application diagnostics; only projected metadata survives.
use crate::{
    native_http::WorkflowResponse as Response,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::time::{Duration, Instant};

const AUTHOR: &str = "/_vti_bin/_vti_aut/author.dll";
const INVENTORY: &str = "/etc/vmware/hostd/vmInventory.xml";
const TRAVERSAL: [&str; 2] = [
    "/sdk/../../../../../../etc/vmware/hostd/vmInventory.xml",
    "/sdk/%2E%2E/%2E%2E/%2E%2E/%2E%2E/%2E%2E/%2E%2E/etc/vmware/hostd/vmInventory.xml",
];
const MISSING: &str = "/.cumo-legacy-metadata-missing-7b918e41";
struct Probes<'a, 'b> {
    endpoint: Endpoint<'a>,
    deadline: Instant,
    requests: usize,
    bytes: usize,
    active: &'b mut dyn FnMut() -> bool,
}
impl Probes<'_, '_> {
    fn fetch(&mut self, path: &str, method: &str) -> Result<Response, Error> {
        if !(self.active)() {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        if self.requests >= 24 || self.bytes >= 256 * 1024 {
            return Err(Error::ByteLimit);
        }
        self.requests += 1;
        let response = if method == "OPEN-SERVICE" {
            crate::native_http::frontpage_open_service(
                self.endpoint,
                path,
                self.deadline,
                self.active,
            )
        } else {
            crate::native_http::workflow_resource(
                self.endpoint,
                path,
                method,
                self.deadline,
                self.active,
            )
        }?;
        self.bytes += response.body.len();
        if self.bytes > 256 * 1024 {
            return Err(Error::ByteLimit);
        }
        Ok(response)
    }
}
fn row(id: &str, title: &str, evidence: &str) -> ResultRow {
    ResultRow { id: id.into(), title: title.into(), status: "not_assessed".into(), severity: "info".into(), evidence: evidence.into(), recommendation: "Review the application version and intended anonymous access policy; response differences alone do not establish a vulnerability".into(), ..Default::default() }
}
fn note(row: &mut ResultRow, value: String) {
    row.details
        .entry("Bounded response comparisons".into())
        .or_default()
        .push(value);
}
fn status(response: &Result<Response, Error>) -> String {
    match response {
        Ok(r) => format!("HTTP {}", r.status),
        Err(e) => e.reason().into(),
    }
}
fn risk(row: &mut ResultRow) {
    row.status = "risk_indicator".into();
    row.severity = "low".into();
}
fn mime(response: &Response, allowed: &[&str]) -> bool {
    !response.ambiguous.contains("content-type")
        && response
            .headers
            .get("content-type")
            .is_some_and(|value| allowed.contains(&value.split(';').next().unwrap_or("").trim()))
}
fn version(body: &[u8]) -> Option<()> {
    if body.len() > 16384 {
        return None;
    }
    let body = std::str::from_utf8(body).ok()?;
    let (_, rest) = body.split_once("FPVersion=\"")?;
    let (version, rest) = rest.split_once('"')?;
    if rest.contains("FPVersion=\"") || version.len() > 32 {
        return None;
    }
    let parts: Vec<_> = version.split('.').collect();
    (parts.len() == 4
        && parts
            .iter()
            .all(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit())))
    .then_some(())
}
fn rpc_metadata(body: &[u8]) -> Option<usize> {
    if body.len() > 16384 {
        return None;
    }
    let body = std::str::from_utf8(body).ok()?;
    let body = body.to_ascii_lowercase();
    if body.contains("error")
        || body.contains("status=")
        || body.matches("method=open service:").count() != 1
        || body.matches("service_name=").count() != 1
        || body.matches("meta_info=").count() != 1
        || body.matches("<ul>").count() != 1
        || body.matches("</ul>").count() != 1
    {
        return None;
    }
    let (_, rest) = body.split_once("method=open service:")?;
    let version = rest.split(['<', '\r', '\n']).next()?.trim();
    let parts: Vec<_> = version.split('.').collect();
    if version.len() > 32
        || parts.len() != 4
        || !parts.iter().all(|part| {
            !part.is_empty() && part.len() <= 5 && part.bytes().all(|b| b.is_ascii_digit())
        })
    {
        return None;
    }
    let (_, rest) = body.split_once("service_name=")?;
    if rest.split(['<', '\r', '\n']).next()?.trim() != "/" {
        return None;
    }
    let (before, list) = body.split_once("<ul>")?;
    if !before.contains("meta_info=") {
        return None;
    }
    let (list, _) = list.split_once("</ul>")?;
    let fields = list.matches("<li>").count();
    (fields > 0 && fields <= 256 && fields.is_multiple_of(2)).then_some(fields / 2)
}
fn frontpage(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-frontpage-login",
        "Anonymous FrontPage open-service metadata",
        "A fixed /_vti_inf.html metadata GET gates one fixed read-only open-service author RPC POST. Only complete protocol-shaped metadata is projected to counts; version, names, values, cookies and response content are discarded. HTTP 200 alone is insufficient. Anonymous metadata does not establish write privileges, a login session, server compromise or a confirmed vulnerability. No credentials, uploads, authoring commands or redirect follow-up.",
    );
    let metadata = probes.fetch("/_vti_inf.html", "GET");
    note(
        &mut result,
        format!("Extension metadata: {}", status(&metadata)),
    );
    let Ok(metadata) = metadata else {
        return result;
    };
    result.status = "observed".into();
    if metadata.status != 200
        || !mime(&metadata, &["text/html", "text/plain"])
        || version(&metadata.body).is_none()
    {
        return result;
    }
    let response = probes.fetch(AUTHOR, "OPEN-SERVICE");
    note(
        &mut result,
        format!("Fixed open-service RPC: {}", status(&response)),
    );
    if let Ok(response) = response
        && response.status == 200
        && mime(
            &response,
            &["text/html", "application/x-vermeer-rpc", "text/plain"],
        )
        && let Some(fields) = rpc_metadata(&response.body)
    {
        risk(&mut result);
        note(
            &mut result,
            format!(
                "Anonymous open-service response shape; {fields} metadata pairs; all field names and values discarded"
            ),
        );
    }
    result
}
fn inventory_count(body: &[u8]) -> Option<usize> {
    if body.len() > 32768 {
        return None;
    }
    let root = crate::native_xml::parse(body)?;
    if root.name != "ConfigRoot"
        || !root.uri.is_empty()
        || !root.text.trim().is_empty()
        || root.children.len() > 128
    {
        return None;
    }
    for entry in &root.children {
        if entry.name != "ConfigEntry" || !entry.uri.is_empty() || !entry.text.trim().is_empty() {
            return None;
        }
        let path = entry.child("", "vmxCfgPath")?.scalar()?;
        if path.len() > 1024
            || !path.starts_with('/')
            || !path.ends_with(".vmx")
            || path.chars().any(char::is_control)
        {
            return None;
        }
    }
    Some(root.children.len())
}
fn vmware(probes: &mut Probes<'_, '_>) -> ResultRow {
    let mut result = row(
        "native-http-vmware-path-vuln",
        "VMware inventory traversal response comparison",
        "Two fixed SDK traversal spellings target only vmInventory.xml on the pinned endpoint. Direct-path and missing-path GET controls must complete with 404/410 before a traversal-only ConfigRoot inventory shape is a risk indicator. Only entry counts survive; VM names, filesystem paths, IDs and file bodies are discarded. No discovered VM configuration or other file is fetched. A deliberate public example or routing policy may produce the same evidence; CVE-2009-3733 and filesystem origin are not confirmed.",
    );
    let direct = probes.fetch(INVENTORY, "GET");
    let missing = probes.fetch(MISSING, "GET");
    note(
        &mut result,
        format!(
            "Direct inventory control: {}; missing control: {}",
            status(&direct),
            status(&missing)
        ),
    );
    let controls = matches!((&direct, &missing), (Ok(a), Ok(b)) if matches!(a.status,404|410) && matches!(b.status,404|410));
    if direct.is_ok() || missing.is_ok() {
        result.status = "observed".into();
    }
    if !controls {
        return result;
    }
    for (index, path) in TRAVERSAL.iter().enumerate() {
        let response = probes.fetch(path, "GET");
        note(
            &mut result,
            format!(
                "Fixed traversal spelling {}: {}",
                index + 1,
                status(&response)
            ),
        );
        if let Ok(response) = response
            && response.status == 200
            && mime(
                &response,
                &[
                    "application/xml",
                    "text/xml",
                    "text/plain",
                    "application/octet-stream",
                ],
            )
            && let Some(count) = inventory_count(&response.body)
        {
            risk(&mut result);
            note(
                &mut result,
                format!(
                    "Traversal-only complete ConfigRoot inventory shape: {count} entries; all identifiers and paths discarded"
                ),
            );
            break;
        }
    }
    result
}
fn jboss(probes: &mut Probes<'_, '_>, paths: &[String]) -> ResultRow {
    let mut result = row(
        "native-http-vuln-cve2010-0738",
        "JBoss console GET/HEAD access-policy comparison",
        "Only /jmx-console/ and explicitly selected paths ending in /jmx-console/ are compared. Missing-route GET and HEAD must both return 404/410. A protected GET with HEAD 200, or HEAD 500 on the default console, is a method-dependent response candidate. No HEAD body, authorization, private-content access or CVE-2010-0738 is proved; intended method routing and public error pages can behave identically. No invocation parameters, method override, credentials, cookies, redirect follow-up or state-changing console request.",
    );
    let negative_get = probes.fetch(MISSING, "GET");
    let negative_head = probes.fetch(MISSING, "HEAD");
    note(
        &mut result,
        format!(
            "Missing-route GET: {}; HEAD: {}",
            status(&negative_get),
            status(&negative_head)
        ),
    );
    if negative_get.is_ok() || negative_head.is_ok() {
        result.status = "observed".into();
    }
    if !matches!((&negative_get,&negative_head), (Ok(a),Ok(b)) if matches!(a.status,404|410) && matches!(b.status,404|410))
    {
        return result;
    }
    let mut selected = vec!["/jmx-console/".to_owned()];
    for path in paths {
        if path.ends_with("/jmx-console/") && !selected.contains(path) && selected.len() < 8 {
            selected.push(path.clone());
        }
    }
    for (index, path) in selected.iter().enumerate() {
        let get = probes.fetch(path, "GET");
        let protected = matches!(&get, Ok(r) if matches!(r.status,401|403) || (r.status == 302 && !r.ambiguous.contains("location") && r.headers.get("location").is_some_and(|v| v.to_ascii_lowercase().contains("login"))));
        note(
            &mut result,
            format!("Selected console {} GET: {}", index + 1, status(&get)),
        );
        if !protected {
            continue;
        }
        let head = probes.fetch(path, "HEAD");
        note(
            &mut result,
            format!("Selected console {} HEAD: {}", index + 1, status(&head)),
        );
        if matches!(&head, Ok(r) if r.status == 200 || (r.status == 500 && path == "/jmx-console/"))
        {
            risk(&mut result);
            note(&mut result, "Protected GET and differing successful/error HEAD candidate; effective access remains unverified".into());
        }
    }
    result
}
pub fn run(
    endpoint: Endpoint<'_>,
    paths: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if crate::native_http_resources::validate_paths(paths).is_err() {
        return vec![crate::native_wire::failed(
            "native-http-legacy-paths",
            "Legacy application selected paths",
            Error::InvalidResponse,
        )];
    }
    let mut probes = Probes {
        endpoint,
        deadline: Instant::now() + timeout.saturating_mul(4).min(Duration::from_secs(2)),
        requests: 0,
        bytes: 0,
        active,
    };
    vec![
        frontpage(&mut probes),
        vmware(&mut probes),
        jboss(&mut probes, paths),
    ]
}
#[cfg(test)]
#[path = "native_http_legacy_tests.rs"]
mod tests;
