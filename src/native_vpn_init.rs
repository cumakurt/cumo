// SPDX-License-Identifier: AGPL-3.0-only
//! TLS VPN initial-response metadata; never submit a form, use a token or open a tunnel.
use crate::{
    native_wire::Error,
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::{borrow::Cow, collections::BTreeMap};
pub const BODY: &str = "<config-auth client=\"vpn\" type=\"init\" aggregate-auth-version=\"2\"><version who=\"vpn\">0.1</version></config-auth>";
fn attribute<'a>(node: &'a Element, name: &str) -> Option<&'a str> {
    node.attributes
        .get(&(String::new(), name.into()))
        .map(String::as_str)
}
pub fn advertised(server: Option<&str>, cookies: &[String]) -> bool {
    server.is_some_and(|value| {
        ["Cisco ASA", "Cisco-ASA"].iter().any(|prefix| {
            value
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.is_empty() || tail.starts_with(['/', ' ']))
        })
    }) || cookies.iter().any(|cookie| {
        cookie.split_once('=').is_some_and(|(name, _)| {
            matches!(
                name.trim().to_ascii_lowercase().as_str(),
                "webvpn" | "webvpncontext" | "webvpnlang"
            )
        })
    })
}
fn text(node: &Element, limit: usize) -> Result<&str, Error> {
    node.scalar()
        .filter(|value| {
            !value.is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
        })
        .ok_or(Error::InvalidResponse)
}
// A legacy peer can include this fixed declaration. Discard it as inert text; do not load
// a DTD or apply its defaults. All other declarations still fail the shared XML parser.
fn metadata_xml(bytes: &[u8]) -> Result<Cow<'_, [u8]>, Error> {
    if bytes.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let source = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    let initial = source.trim_start_matches('\u{feff}').trim_start();
    let remaining = if initial.starts_with("<?xml") {
        let at = initial.find("?>").ok_or(Error::InvalidResponse)?;
        &initial[at + 2..]
    } else {
        initial
    };
    let remaining = remaining.trim_start();
    for fixed in [
        "<!DOCTYPE config-auth SYSTEM \"config-auth.dtd\">",
        "<!DOCTYPE config-auth SYSTEM 'config-auth.dtd'>",
    ] {
        if remaining.starts_with(fixed) {
            let at = source.len() - remaining.len();
            return Ok(Cow::Owned(
                [&source[..at], &source[at + fixed.len()..]]
                    .concat()
                    .into_bytes(),
            ));
        }
    }
    Ok(Cow::Borrowed(bytes))
}
fn decode(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let normalized = metadata_xml(bytes)?;
    let root = native_xml::parse(&normalized).ok_or(Error::InvalidResponse)?;
    if root.name != "config-auth"
        || !root.uri.is_empty()
        || !root.text.trim().is_empty()
        || attribute(&root, "client") != Some("vpn")
    {
        return Err(Error::InvalidResponse);
    }
    let phase = attribute(&root, "type")
        .filter(|phase| matches!(*phase, "auth-request" | "complete"))
        .ok_or(Error::InvalidResponse)?;
    let mut server_version = None;
    let mut authentications = 0;
    let mut forms = 0;
    let mut widgets = 0;
    let mut options = 0;
    let mut widget_types = BTreeMap::<&str, usize>::new();
    let mut details = BTreeMap::new();
    let mut opaque = false;
    for node in &root.children {
        if !node.uri.is_empty() {
            continue;
        }
        if node.name == "version" && attribute(node, "who") == Some("sg") {
            if server_version.is_some() {
                return Err(Error::InvalidResponse);
            }
            let value = text(node, 128)?;
            if !value.bytes().any(|byte| byte.is_ascii_digit())
                || !value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b'.' | b'(' | b')' | b'-' | b'_' | b'+')
                })
            {
                return Err(Error::InvalidResponse);
            }
            server_version = Some(value.to_owned());
        }
        if node.name == "opaque" && attribute(node, "is-for") == Some("sg") {
            if opaque {
                return Err(Error::InvalidResponse);
            }
            opaque = true;
            for (tag, label) in [
                ("tunnel-group", "Tunnel group advertisement"),
                ("group-alias", "Group alias advertisement"),
            ] {
                let fields = node
                    .children
                    .iter()
                    .filter(|child| child.uri.is_empty() && child.name == tag)
                    .collect::<Vec<_>>();
                if fields.len() > 1 {
                    return Err(Error::InvalidResponse);
                }
                if let Some(field) = fields.first() {
                    details.insert(label.into(), vec![text(field, 128)?.into()]);
                }
            }
        }
        if node.name != "auth" {
            continue;
        }
        authentications += 1;
        if authentications > 16
            || !node.text.trim().is_empty()
            || attribute(node, "id").is_none_or(|id| {
                id.is_empty()
                    || id.len() > 64
                    || !id
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
            })
        {
            return Err(Error::InvalidResponse);
        }
        for form in node
            .children
            .iter()
            .filter(|child| child.uri.is_empty() && child.name == "form")
        {
            forms += 1;
            if forms > 16 || !form.text.trim().is_empty() {
                return Err(Error::InvalidResponse);
            }
            for widget in &form.children {
                if !widget.uri.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                if !matches!(widget.name.as_str(), "input" | "select") {
                    return Err(Error::InvalidResponse);
                }
                widgets += 1;
                if widgets > 64 {
                    return Err(Error::ByteLimit);
                }
                let kind = if widget.name == "select" {
                    "select"
                } else {
                    match attribute(widget, "type") {
                        Some("text") => "text",
                        Some("password") => "password",
                        Some("hidden") => "hidden",
                        Some("checkbox") => "checkbox",
                        _ => "other",
                    }
                };
                *widget_types.entry(kind).or_default() += 1;
                if widget.name == "select" {
                    if !widget.text.trim().is_empty() {
                        return Err(Error::InvalidResponse);
                    }
                    for option in &widget.children {
                        options += 1;
                        if options > 128
                            || !option.uri.is_empty()
                            || option.name != "option"
                            || !option.children.is_empty()
                        {
                            return Err(Error::InvalidResponse);
                        }
                    }
                } else if !widget.children.is_empty() || !widget.text.trim().is_empty() {
                    return Err(Error::InvalidResponse);
                }
            }
        }
    }
    if authentications == 0 || (server_version.is_none() && forms == 0) {
        return Err(Error::InvalidResponse);
    }
    match server_version {
        Some(value) => {
            details.insert("Server version advertisement".into(), vec![value]);
        }
        None => {
            details.insert("Server version assessment".into(), vec!["Not assessed: no explicit server-side version; client/echoed versions and DTD defaults are not used".into()]);
        }
    }
    details.insert(
        "Initial-response phase advertisement".into(),
        vec![format!(
            "{phase}; no authenticated session or usable tunnel inferred"
        )],
    );
    details.insert(
        "Authentication block count".into(),
        vec![authentications.to_string()],
    );
    details.insert("Form count".into(), vec![forms.to_string()]);
    details.insert(
        "Widget type advertisements".into(),
        widget_types
            .into_iter()
            .map(|(kind, count)| format!("{kind}: {count}"))
            .collect(),
    );
    details.insert(
        "Discarded select-option count".into(),
        vec![options.to_string()],
    );
    details.insert("Coverage".into(), vec!["Initial response only: at most 16 auth blocks/forms, 64 widgets and 128 options; field names/values/labels, actions, hashes, session identifiers/tokens, banners and host-scan data discarded. Missing or unsupported later stages remain unassessed".into()]);
    Ok(details)
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow { id: "native-http-vpn-init".into(), title: "TLS VPN initial-response advertisements".into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "One endpoint-pinned TLS-only initial config-auth POST is gated by a current successful selected HEAD gateway/cookie advertisement. The CUMO 0.1 client supplies no username, password, group selection, MAC, machine identifier or proprietary OS/client identity. Complete bounded unnamespaced XML, explicit peer phase and server-version attribution or form framing are required. A fixed literal legacy config-auth.dtd declaration may be removed as inert text; no DTD/entity/default is loaded and other declarations remain rejected. Selected group/version and widget-count fields remain advertisements. Cookies, form values/actions, hashes, tokens, session IDs, banners and host-scan endpoints are discarded. No auth-reply, cookie replay, client certificate, redirect, form submission, external SSO, host scan, CONNECT, tunnel or returned-target operation follows. A complete phase does not prove authentication, authorization, gateway vendor, installed OS, patch state or vulnerability status".into(),
        recommendation: "Review intended pre-authentication metadata exposure and independently verify gateway identity and authentication policy".into() }
}
pub fn unavailable() -> ResultRow {
    row(
        BTreeMap::from([(
            "Assessment".into(),
            vec!["Not assessed: no complete supported selected TLS VPN initial response".into()],
        )]),
        false,
    )
}
pub fn assess(status: u16, mime: Option<&str>, body: &[u8]) -> ResultRow {
    let parsed = if status == 200
        && mime.is_some_and(|mime| {
            matches!(
                mime.split(';')
                    .next()
                    .unwrap_or("")
                    .trim()
                    .to_ascii_lowercase()
                    .as_str(),
                "text/xml" | "application/xml"
            )
        }) {
        decode(body).ok()
    } else {
        None
    };
    let mut result = parsed
        .map(|details| row(details, true))
        .unwrap_or_else(unavailable);
    result.details.insert(
        "Initial-response HTTP status".into(),
        vec![status.to_string()],
    );
    result
}
#[cfg(test)]
#[path = "native_vpn_init_tests.rs"]
mod tests;
