// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit finite login/refresh programs; response material is projected in memory only.
use super::{
    model::{Encoding, Extraction, ExtractionSource, Input, Step},
    *,
};

pub(super) fn input(value: &Input, variables: &BTreeMap<String, String>) -> Result<String, String> {
    match value {
        Input::Literal { value } => Ok(value.clone()),
        Input::Variable { name } => variables
            .get(name)
            .cloned()
            .ok_or("Required session token variable is missing".into()),
    }
}
fn form(value: &str) -> String {
    let mut out = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(byte as char);
        } else if byte == b' ' {
            out.push('+');
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}
fn headers(runtime: &mut Runtime, path: &str, tls: bool) -> Result<Vec<(String, String)>, String> {
    let authorization = if let Some(variable) = &runtime.input.authorization_variable {
        format!(
            "Bearer {}",
            runtime
                .variables
                .get(variable)
                .ok_or("Required authorization token variable is missing")?
        )
    } else {
        runtime.input.role.authorization.clone()
    };
    let mut result = Vec::new();
    if !authorization.is_empty() {
        result.push(("authorization".into(), authorization));
    }
    let cookie = runtime
        .jar
        .header(path.split('?').next().unwrap_or(""), tls);
    if !cookie.is_empty() {
        result.push(("cookie".into(), cookie));
    }
    Ok(result)
}
fn send(
    entry: &Entry,
    runtime: &mut Runtime,
    request: CredentialRequest<'_>,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
    maintenance: bool,
) -> Result<WorkflowResponse, String> {
    let mut allowed = || entry.live() && active() && entry.live();
    if !allowed() {
        return Err("Session expired, revoked or operation cancelled".into());
    }
    let path = request.path;
    let original_deadline = budget.deadline;
    budget.deadline = budget.deadline.min(entry.expires);
    let response = if maintenance {
        budget.maintenance(&entry.binding, request, &runtime.input.ca_pem, &mut allowed)
    } else {
        budget.fetch(&entry.binding, request, &runtime.input.ca_pem, &mut allowed)
    };
    budget.deadline = original_deadline;
    let response = response?;
    if !allowed() {
        return Err("Session expired, revoked or operation cancelled".into());
    }
    runtime.jar.update(
        &response.cookies,
        &entry.binding.host,
        path,
        entry.binding.tls,
        entry.expires,
    )?;
    Ok(response)
}
/// Login resources use the same pinned, verified transport as authenticated discovery,
/// before the final identity assertion can run. The isolated renderer supplies no headers.
pub(super) struct BrowserRequest<'a> {
    pub path: &'a str,
    pub method: &'a str,
    pub body: Option<&'a str>,
    pub content_type: Option<&'a str>,
}
pub(super) fn browser_request(
    entry: &Entry,
    runtime: &mut Runtime,
    request: BrowserRequest<'_>,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, String> {
    let BrowserRequest {
        path,
        method,
        body,
        content_type,
    } = request;
    let valid = if method == "GET" {
        crate::web_scanner::valid_session_request(path) && body.is_none() && content_type.is_none()
    } else {
        method == "POST"
            && valid_path(path)
            && body.is_some_and(|body| body.len() <= 8192)
            && content_type.is_some_and(|value| {
                ["application/json", "application/x-www-form-urlencoded"].contains(&value)
                    || crate::native_http::canonical_multipart_content_type(value)
            })
    };
    if !valid || !within(&entry.binding.root, path.split('?').next().unwrap_or("")) {
        return Err("Browser login request leaves its declared method, body or path scope".into());
    }
    let token_pending = runtime
        .input
        .authorization_variable
        .as_ref()
        .is_some_and(|variable| !runtime.variables.contains_key(variable));
    let mut outgoing = if token_pending {
        let cookie = runtime
            .jar
            .header(path.split('?').next().unwrap_or(""), entry.binding.tls);
        if cookie.is_empty() {
            vec![]
        } else {
            vec![("cookie".into(), cookie)]
        }
    } else {
        headers(runtime, path, entry.binding.tls)?
    };
    if method == "POST" {
        outgoing.push(("origin".into(), entry.binding.origin()));
    }
    let mut allowed = || entry.live() && active() && entry.live();
    if !allowed() {
        return Err("Session expired, revoked or operation cancelled".into());
    }
    let original_deadline = budget.deadline;
    budget.deadline = budget.deadline.min(entry.expires);
    let response = budget.fetch_with(
        &entry.binding,
        CredentialRequest {
            path,
            method,
            headers: &outgoing,
            body: body.unwrap_or("").as_bytes(),
            content_type: content_type.unwrap_or(""),
        },
        &runtime.input.ca_pem,
        Allowance {
            body_limit: if method == "GET" { 524288 } else { 32768 },
            discovery: method == "GET",
            maintenance: true,
        },
        &mut allowed,
    );
    budget.deadline = original_deadline;
    let response = response?;
    if !allowed() {
        return Err("Session expired, revoked or operation cancelled".into());
    }
    runtime.jar.update(
        &response.cookies,
        &entry.binding.host,
        path.split('?').next().unwrap_or(""),
        entry.binding.tls,
        entry.expires,
    )?;
    Ok(response)
}
fn step(
    entry: &Entry,
    runtime: &mut Runtime,
    step: &Step,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    let fields = step
        .fields
        .iter()
        .map(|(k, v)| Ok((k.clone(), input(v, &runtime.variables)?)))
        .collect::<Result<BTreeMap<_, _>, String>>()?;
    let (content_type, body) = match step.encoding {
        Encoding::None => ("", Vec::new()),
        Encoding::Form => (
            "application/x-www-form-urlencoded",
            fields
                .iter()
                .map(|(k, v)| format!("{}={}", form(k), form(v)))
                .collect::<Vec<_>>()
                .join("&")
                .into_bytes(),
        ),
        Encoding::Json => (
            "application/json",
            serde_json::to_vec(&fields).map_err(|_| "Session JSON encoding failed")?,
        ),
    };
    // A bearer token may be produced by this very login step, so it is optional until
    // extraction completes. The success assertion always requires the configured token.
    let token_pending = runtime
        .input
        .authorization_variable
        .as_ref()
        .is_some_and(|n| !runtime.variables.contains_key(n));
    let mut outgoing = if token_pending {
        let cookie = runtime.jar.header(&step.path, entry.binding.tls);
        if cookie.is_empty() {
            vec![]
        } else {
            vec![("cookie".into(), cookie)]
        }
    } else {
        headers(runtime, &step.path, entry.binding.tls)?
    };
    for (key, value) in &step.headers {
        outgoing.retain(|(name, _)| name != key);
        outgoing.push((key.clone(), input(value, &runtime.variables)?));
    }
    let response = send(
        entry,
        runtime,
        CredentialRequest {
            path: &step.path,
            method: &step.method,
            headers: &outgoing,
            body: &body,
            content_type,
        },
        budget,
        active,
        true,
    )?;
    if response.status != step.status {
        return Err(
            "Explicit login/refresh step status did not match; redirects were not followed".into(),
        );
    }
    extract(&response, &step.extract, &mut runtime.variables)?;
    Ok(())
}

/// Apply explicitly declared extractions to one collected response. Values are bounded by
/// the same per-value, parser and total-budget limits for native and browser login steps.
pub(super) fn extract(
    response: &WorkflowResponse,
    extractions: &[Extraction],
    variables: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    if extractions.is_empty() {
        return Ok(());
    }
    let json = if extractions
        .iter()
        .any(|e| matches!(e.from, ExtractionSource::Json { .. }))
    {
        Some(
            crate::native_metadata::json(&response.body)
                .map_err(|_| "Token JSON was ambiguous or exceeded parser limits")?,
        )
    } else {
        None
    };
    let hidden = if extractions
        .iter()
        .any(|e| matches!(e.from, ExtractionSource::Hidden { .. }))
    {
        Some(inputs(&response.body)?)
    } else {
        None
    };
    for extraction in extractions {
        let value = match &extraction.from {
            ExtractionSource::Json { pointer } => json
                .as_ref()
                .and_then(|v| v.pointer(pointer))
                .and_then(|v| v.as_str())
                .map(str::to_owned),
            ExtractionSource::Header { name } => {
                response.headers.get(&name.to_ascii_lowercase()).cloned()
            }
            ExtractionSource::Hidden { name } => {
                let selected = hidden
                    .as_ref()
                    .unwrap()
                    .iter()
                    .filter(|field| field.0 == *name && field.1.eq_ignore_ascii_case("hidden"))
                    .collect::<Vec<_>>();
                (selected.len() == 1).then(|| selected[0].2.clone())
            }
        }
        .filter(|value| !value.is_empty() && super::model::value(value))
        .ok_or("Explicit token extraction failed or was ambiguous")?;
        variables.insert(extraction.variable.clone(), value);
    }
    if variables.len() > 16 || variables.values().map(String::len).sum::<usize>() > 32768 {
        return Err("Session token storage budget exceeded".into());
    }
    Ok(())
}
enum AssertionFailure {
    Mismatch,
    Collection(String),
}
impl From<String> for AssertionFailure {
    fn from(value: String) -> Self {
        Self::Collection(value)
    }
}
impl AssertionFailure {
    fn message(self) -> String {
        match self {
            Self::Mismatch => {
                "Explicit session success assertion failed; HTTP 200 alone is not login proof"
                    .into()
            }
            Self::Collection(reason) => reason,
        }
    }
}
fn assertion(
    entry: &Entry,
    runtime: &mut Runtime,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, AssertionFailure> {
    let path = runtime.input.assertion.path.clone();
    let outgoing = headers(runtime, &path, entry.binding.tls)?;
    let response = send(
        entry,
        runtime,
        CredentialRequest {
            path: &path,
            method: "GET",
            headers: &outgoing,
            body: &[],
            content_type: "",
        },
        budget,
        active,
        true,
    )?;
    let text = std::str::from_utf8(&response.body).map_err(|_| {
        AssertionFailure::Collection("Success assertion body was not supported UTF-8".into())
    })?;
    if response.status != runtime.input.assertion.status {
        return if matches!(response.status, 401 | 403) {
            Err(AssertionFailure::Mismatch)
        } else {
            Err(AssertionFailure::Collection(
                "Expected session success status not observed; no refresh substituted".into(),
            ))
        };
    }
    if !text.contains(&runtime.input.assertion.contains)
        || runtime
            .input
            .assertion
            .absent
            .iter()
            .any(|marker| text.contains(marker))
        || login_page(&response)?
    {
        return Err(AssertionFailure::Mismatch);
    }
    Ok(response)
}
pub(super) fn establish(
    entry: &Entry,
    runtime: &mut Runtime,
    refresh: bool,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, String> {
    if refresh && runtime.input.refresh.is_empty() {
        return Err("No explicit refresh program configured; recreate the session".into());
    }
    // Move the selected program out briefly to avoid cloning or serializing credentials.
    let program = if refresh {
        std::mem::take(&mut runtime.input.refresh)
    } else {
        std::mem::take(&mut runtime.input.login)
    };
    // Browser login is initial establishment only. Reauthentication while a discovery
    // renderer owns its process guard must never start a nested renderer.
    let browser_program = if refresh {
        None
    } else {
        runtime.input.browser_login.take()
    };
    let result = (|| {
        for current in &program {
            step(entry, runtime, current, budget, active)?;
        }
        if let Some(browser_program) = &browser_program {
            super::browser_login::run(entry, runtime, browser_program, budget, active)?;
        }
        assertion(entry, runtime, budget, active).map_err(AssertionFailure::message)
    })();
    if refresh {
        runtime.input.refresh = program;
    } else {
        runtime.input.login = program;
        runtime.input.browser_login = browser_program;
    }
    if result.is_ok() {
        runtime.generation = runtime.generation.saturating_add(1);
    }
    result
}
/// Recorder establishment separates the native prefix from final identity proof;
/// the renderer must be gone before an entry becomes ready.
pub(super) fn recording_prefix(
    entry: &Entry,
    runtime: &mut Runtime,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    let program = std::mem::take(&mut runtime.input.login);
    let result = program
        .iter()
        .try_for_each(|current| step(entry, runtime, current, budget, active));
    runtime.input.login = program;
    result
}
pub(super) fn recording_assertion(
    entry: &Entry,
    runtime: &mut Runtime,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    assertion(entry, runtime, budget, active).map_err(AssertionFailure::message)?;
    runtime.generation = runtime.generation.saturating_add(1);
    Ok(())
}
pub(super) fn verify(
    entry: &Entry,
    runtime: &mut Runtime,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, String> {
    // Each collection reasserts the identity. A missing/invalid session never falls back
    // to an anonymous response that could look like successful authenticated coverage.
    Ok(match assertion(entry, runtime, budget, active) {
        Ok(response) => response,
        Err(AssertionFailure::Mismatch) if !runtime.input.refresh.is_empty() && entry.live() => {
            establish(entry, runtime, true, budget, active)?
        }
        Err(reason) => return Err(reason.message()),
    })
}
pub(super) fn fetch(
    entry: &Entry,
    runtime: &mut Runtime,
    path: &str,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, String> {
    let checked = verify(entry, runtime, budget, active)?;
    if path == runtime.input.assertion.path {
        return Ok(checked);
    }
    let outgoing = headers(runtime, path, entry.binding.tls)?;
    let response = send(
        entry,
        runtime,
        CredentialRequest {
            path,
            method: "GET",
            headers: &outgoing,
            body: &[],
            content_type: "",
        },
        budget,
        active,
        false,
    )?;
    confirm_suspicious_response(entry, runtime, &response, budget, active)?;
    Ok(response)
}
pub(super) fn discover(
    entry: &Entry,
    runtime: &mut Runtime,
    path: &str,
    bound: usize,
    expected_generation: Option<u64>,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<WorkflowResponse, String> {
    verify(entry, runtime, budget, active)?;
    if expected_generation.is_some_and(|generation| generation != runtime.generation) {
        return Err("Session generation changed; a fresh browser context is required".into());
    }
    let outgoing = headers(runtime, path, entry.binding.tls)?;
    let mut allowed = || entry.live() && active() && entry.live();
    let original_deadline = budget.deadline;
    budget.deadline = budget.deadline.min(entry.expires);
    let response = budget.discovery(
        &entry.binding,
        CredentialRequest {
            path,
            method: "GET",
            headers: &outgoing,
            body: &[],
            content_type: "",
        },
        bound,
        &runtime.input.ca_pem,
        &mut allowed,
    );
    budget.deadline = original_deadline;
    let response = response?;
    if !allowed() {
        return Err("Session expired, revoked or operation cancelled".into());
    }
    runtime.jar.update(
        &response.cookies,
        &entry.binding.host,
        path.split('?').next().unwrap_or(""),
        entry.binding.tls,
        entry.expires,
    )?;
    confirm_suspicious_response(entry, runtime, &response, budget, active)?;
    Ok(response)
}
fn confirm_suspicious_response(
    entry: &Entry,
    runtime: &mut Runtime,
    response: &WorkflowResponse,
    budget: &mut Budget,
    active: &mut dyn FnMut() -> bool,
) -> Result<(), String> {
    if response.status == 401 || login_page(response)? {
        // A valid session can legitimately receive a denial or an account/password form.
        // Verify continuity without refreshing and reattributing the old response.
        assertion(entry, runtime, budget, active).map_err(AssertionFailure::message)?;
    }
    Ok(())
}
pub(super) fn login_page(response: &WorkflowResponse) -> Result<bool, String> {
    let media = response
        .headers
        .get("content-type")
        .map(|v| v.split(';').next().unwrap_or("").trim())
        .unwrap_or("")
        .to_ascii_lowercase();
    let markup =
        std::str::from_utf8(&response.body).is_ok_and(|text| text.trim_start().starts_with('<'));
    if !["text/html", "application/xhtml+xml"].contains(&media.as_str()) && !markup {
        return Ok(false);
    }
    Ok(inputs(&response.body)?
        .iter()
        .any(|field| field.1.eq_ignore_ascii_case("password")))
}
/// Reuse the shared attribute/entity parser, excluding comments and raw-text elements.
fn inputs(body: &[u8]) -> Result<Vec<(String, String, String)>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "Unsupported session HTML encoding")?;
    let lower = text.to_ascii_lowercase();
    let mut at = 0;
    let mut fields = Vec::new();
    let mut count = 0;
    while let Some(offset) = lower[at..].find('<') {
        at += offset;
        count += 1;
        if count > 2048 {
            return Err("Session HTML parser limit reached".into());
        }
        if lower[at..].starts_with("<!--") {
            at += lower[at + 4..]
                .find("-->")
                .ok_or("Incomplete session HTML comment")?
                + 7;
            continue;
        }
        let end = at
            + 1
            + crate::native_html::end_tag(&text[at + 1..]).ok_or("Incomplete session HTML tag")?;
        let raw = text[at + 1..end].trim();
        at = end + 1;
        if raw.starts_with('/') || raw.starts_with('!') {
            continue;
        }
        let size = raw.bytes().take_while(u8::is_ascii_alphanumeric).count();
        if size == 0 {
            return Err("Unsupported session HTML tag".into());
        }
        let tag = raw[..size].to_ascii_lowercase();
        let attrs = crate::native_html::attributes(&raw[size..])
            .ok_or("Ambiguous session HTML attributes")?;
        if tag == "input" {
            if fields.len() >= 64 {
                return Err("Session HTML input limit reached".into());
            }
            fields.push((
                attrs.get("name").cloned().unwrap_or_default(),
                attrs.get("type").cloned().unwrap_or_default(),
                attrs.get("value").cloned().unwrap_or_default(),
            ));
        }
        if [
            "script",
            "style",
            "textarea",
            "title",
            "noscript",
            "noembed",
            "noframes",
            "template",
            "svg",
            "math",
            "xmp",
            "plaintext",
        ]
        .contains(&tag.as_str())
        {
            let marker = format!("</{tag}");
            loop {
                at += lower[at..]
                    .find(&marker)
                    .ok_or("Incomplete session HTML container")?;
                let after = at + marker.len();
                if lower
                    .as_bytes()
                    .get(after)
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>')
                {
                    at = after
                        + crate::native_html::end_tag(&text[after..])
                            .ok_or("Incomplete session HTML close")?
                        + 1;
                    break;
                }
                at = after;
            }
        }
    }
    Ok(fields)
}
