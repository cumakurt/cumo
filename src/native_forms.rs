// SPDX-License-Identifier: AGPL-3.0-only
//! Static form/token-field metadata; never retain values or submit a form.
use crate::protocol_checks::ResultRow;
use std::collections::BTreeMap;
#[derive(Default)]
struct Form {
    method: String,
    inputs: usize,
    candidates: usize,
    populated: usize,
}
fn parse(body: &str) -> Option<Vec<Form>> {
    if body.len() > 32768 {
        return None;
    }
    let lower = body.to_ascii_lowercase();
    let mut at = 0;
    let mut tags = 0;
    let mut controls = 0;
    let mut current: Option<Form> = None;
    let mut forms = Vec::new();
    while let Some(found) = lower[at..].find('<') {
        at += found;
        tags += 1;
        if tags > 2048 {
            return None;
        }
        if lower[at..].starts_with("<!--") {
            at += lower[at + 4..].find("-->")? + 7;
            continue;
        }
        let end = at + 1 + crate::native_html::end_tag(&body[at + 1..])?;
        if end - at > 8192 {
            return None;
        }
        let raw = body[at + 1..end].trim();
        at = end + 1;
        if raw.to_ascii_lowercase().starts_with("!doctype html") && !raw.contains(['[', ']', '<']) {
            continue;
        }
        let closing = raw.starts_with('/');
        let raw = raw.strip_prefix('/').unwrap_or(raw);
        let size = raw.bytes().take_while(u8::is_ascii_alphanumeric).count();
        if size == 0 {
            return None;
        }
        let name = raw[..size].to_ascii_lowercase();
        let rest = &raw[size..];
        if !rest.is_empty() && !rest.as_bytes()[0].is_ascii_whitespace() && rest != "/" {
            return None;
        }
        if closing {
            if !rest.trim().is_empty() {
                return None;
            }
            if name == "form" {
                forms.push(current.take()?);
                if forms.len() > 32 {
                    return None;
                }
            }
            continue;
        }
        let attrs = crate::native_html::attributes(rest)?;
        if name == "fieldset" && attrs.contains_key("disabled") {
            return None;
        }
        if matches!(
            name.as_str(),
            "input" | "button" | "select" | "textarea" | "output" | "fieldset" | "object"
        ) && (attrs.contains_key("form")
            || attrs.contains_key("formmethod")
            || attrs.contains_key("formaction"))
        {
            return None;
        }
        if matches!(
            name.as_str(),
            "template" | "svg" | "math" | "plaintext" | "xmp" | "iframe"
        ) {
            return None;
        }
        if matches!(
            name.as_str(),
            "script" | "style" | "textarea" | "noscript" | "noembed" | "noframes" | "title"
        ) {
            let marker = format!("</{name}");
            loop {
                at += lower[at..].find(&marker)?;
                let after = at + marker.len();
                if lower
                    .as_bytes()
                    .get(after)
                    .is_some_and(|b| b.is_ascii_whitespace() || *b == b'>')
                {
                    at = after + crate::native_html::end_tag(&body[after..])? + 1;
                    break;
                }
                at = after;
            }
            continue;
        }
        if name == "form" {
            if current.is_some() || rest.trim_end().ends_with('/') {
                return None;
            }
            let method = attrs
                .get("method")
                .map(|v| v.to_ascii_uppercase())
                .unwrap_or_else(|| "GET".into());
            if !matches!(method.as_str(), "GET" | "POST") {
                return None;
            }
            current = Some(Form {
                method,
                ..Default::default()
            });
        } else if matches!(
            name.as_str(),
            "input" | "button" | "select" | "output" | "fieldset" | "object"
        ) {
            controls += 1;
            if controls > 512 {
                return None;
            }
            // Detached association and submitter overrides need browser state; reject rather than guess.
            if attrs.contains_key("form")
                || attrs.contains_key("formmethod")
                || attrs.contains_key("formaction")
            {
                return None;
            }
            if let Some(form) = current.as_mut() {
                form.inputs += 1;
                if form.inputs > 128 {
                    return None;
                }
                if name == "input"
                    && !attrs.contains_key("disabled")
                    && attrs
                        .get("type")
                        .is_some_and(|v| v.eq_ignore_ascii_case("hidden"))
                    && attrs.get("name").is_some_and(|v| {
                        matches!(
                            v.to_ascii_lowercase().as_str(),
                            "csrfmiddlewaretoken"
                                | "csrf_token"
                                | "csrf-token"
                                | "_csrf"
                                | "__requestverificationtoken"
                                | "authenticity_token"
                        )
                    })
                {
                    form.candidates += 1;
                    form.populated +=
                        usize::from(attrs.get("value").is_some_and(|v| !v.is_empty()));
                }
            }
        }
    }
    (current.is_none() && !forms.is_empty()).then_some(forms)
}
pub fn assess(body: &str) -> Option<ResultRow> {
    let forms = parse(body)?;
    let posts = forms.iter().filter(|form| form.method == "POST").count();
    let candidates = forms.iter().filter(|form| form.candidates > 0).count();
    let populated = forms.iter().filter(|form| form.populated > 0).count();
    let rows=forms.iter().take(16).enumerate().map(|(index,form)|format!("Form {}: declared method={}; inspected controls={}; candidate hidden fields={}; nonempty candidate value attributes={}",index+1,form.method,form.inputs,form.candidates,form.populated)).collect();
    Some(ResultRow {id:"native-http-form-token-metadata".into(),title:"Static form CSRF field advertisements".into(),status:"observed".into(),severity:"info".into(),
        details:BTreeMap::from([
            ("Form summaries".into(),rows),
            ("Scope and limits".into(),vec![format!("{} closed forms; {posts} declared POST forms; {candidates} forms with candidate names; {populated} forms with nonempty candidate attributes; first 16 forms displayed",forms.len())]),
        ]),
        evidence:"Offline inventory from an existing complete selected HTTP 200 HTML response. Only static closed GET/POST forms and bounded counts of known candidate hidden-field names/nonempty value attributes are reported; token values, field names, form IDs, actions/URLs and all other field contents are discarded. Candidate names/values do not verify unpredictable tokens, server validation, effective control state, actual request method, origin/session binding or protection. Absence is not a CSRF vulnerability: same-site cookies, origin/referrer checks, custom headers, JavaScript and other controls are not assessed. Detached controls, submitter overrides, nested/unclosed forms, foreign/inert ambiguous markup and oversized profiles remain unassessed. No form submission, credential, token replay, script execution, returned URL, crawl or additional request occurs".into(),
        recommendation:"Verify effective CSRF defenses with authorized application/session context; static field presence or absence alone cannot establish protection or a vulnerability".into()})
}
#[cfg(test)]
#[path = "native_forms_tests.rs"]
mod tests;
