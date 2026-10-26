// SPDX-License-Identifier: AGPL-3.0-only
//! Qualified legacy OVS agent response fingerprints from existing HTTP diagnostics.
//!
//! XML-RPC framing follows the published XML-RPC specification. The fixed
//! system.listMethods diagnostic is introspection only; no returned method is
//! invoked. Historical document/error wording distinguishes response families,
//! not an installed release or authenticated product identity.
use crate::protocol_checks::ResultRow;
use std::{collections::BTreeMap, net::Ipv4Addr};

const ID: &str = "native-http-ovs-agent-document";
const TITLE: &str = "OVS agent version-family response pattern";
const DOCUMENT: &str = "Python: OVSAgentServer Document";
const PREFIX_30: &str = "Message: Unauthorized HTTP Access Attempt from (";
const PREFIX_301: &str = "Message: Unauthorized access attempt from (";
const BODY_LIMIT: usize = 32768;

fn row(family: &str, basis: &str, evidence: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([
            ("Candidate agent family (heuristic)".into(), vec![family.into()]),
            ("Observed response pattern".into(), vec![basis.into()]),
            (
                "Identity qualification".into(),
                vec!["Historical response fingerprint only; copied documents, custom handlers, proxies and other releases can produce the same pattern. Installed release, product identity, patch state and effective authorization remain unverified".into()],
            ),
        ]),
        evidence: evidence.into(),
        recommendation: "Independently confirm the agent release and update policy through authorized administration; use this response pattern only as an inventory candidate".into(),
    }
}

/// Retains the existing passive HTML adapter used by the observation pipeline.
pub fn assess(path: &str, html: &str) -> Option<ResultRow> {
    assess_get(path, 200, html.as_bytes())
}

/// Examines the already received complete selected GET; it sends no request.
pub fn assess_get(path: &str, status: u16, body: &[u8]) -> Option<ResultRow> {
    if path != "/" || status != 200 || body.len() > BODY_LIMIT {
        return None;
    }
    let html = std::str::from_utf8(body).ok()?;
    let (_, headings) = crate::native_html::text_metadata(html)?;
    if headings.iter().filter(|s| s.as_str() == DOCUMENT).count() != 1 {
        return None;
    }
    let mut result = row(
        "2.2-compatible document pattern (unverified)",
        "Root GET 200 with one exact visible OVSAgentServer document heading",
        "The existing complete bounded selected root GET returned HTTP 200 and one exact visible OVSAgentServer document heading. This matches a historical 2.2-compatible document fingerprint, not an installed release. Comments, script text and unrelated content are excluded; raw document data is discarded. Copied documentation, proxies, custom handlers or other releases can behave identically. No extra GET, XML-RPC call, credential, job, virtual-machine operation or management command was sent, and no product identity, patch state or vulnerability is established",
    );
    result.details.insert(
        "Exact advertised interface document".into(),
        vec![DOCUMENT.into()],
    );
    Some(result)
}

/// A complete current root GET 501 permits the existing fixed introspection
/// diagnostic to be evaluated as a legacy OVS candidate. No path is guessed.
pub fn needs_introspection(path: &str, status: u16) -> bool {
    path == "/" && status == 501
}

fn source_tuple(message: &str, prefix: &str) -> Option<()> {
    let tuple = message.strip_prefix(prefix)?.strip_suffix(")!.")?;
    let (address, port) = tuple.strip_prefix('\'')?.split_once("', ")?;
    let address = address.parse::<Ipv4Addr>().ok()?;
    if address.is_unspecified() || address.is_multicast() || address.is_broadcast() {
        return None;
    }
    if port.is_empty()
        || port.len() > 5
        || !port.bytes().all(|byte| byte.is_ascii_digit())
        || port.parse::<u16>().ok()? == 0
    {
        return None;
    }
    // The echoed address and source port are validated and never retained.
    Some(())
}

/// Call only for the already planned root system.listMethods response after a
/// current root GET 501. Status/method names alone never establish a family.
pub fn assess_rpc(path: &str, status: u16, body: &[u8]) -> Option<ResultRow> {
    if path != "/" || status != 403 || body.len() > BODY_LIMIT {
        return None;
    }
    let html = std::str::from_utf8(body).ok()?;
    let (visible, _) = crate::native_html::text_metadata(html)?;
    let mut messages = visible
        .iter()
        .filter(|text| text.starts_with("Message: Unauthorized"));
    let message = messages.next()?;
    if messages.next().is_some() {
        return None;
    }
    let family = if source_tuple(message, PREFIX_30).is_some() {
        "3.0-compatible access-error pattern (unverified)"
    } else if source_tuple(message, PREFIX_301).is_some() {
        "3.0.1-compatible access-error pattern (unverified)"
    } else {
        return None;
    };
    Some(row(
        family,
        "Current root GET 501 followed by fixed XML-RPC introspection HTTP 403 and one exact visible legacy access-error wording",
        "A current complete root GET 501 gated evaluation of the existing pinned system.listMethods XML-RPC diagnostic. Its complete HTTP 403 response contained one exact visible historical access-error wording with a valid IPv4/source-port tuple. Only a qualified 3.0-compatible or 3.0.1-compatible response-family candidate is retained; source addresses, ports, error text, raw bodies, headers and cookies are discarded. Other releases, custom error pages, proxies or copied wording can match, so this does not prove installed product, release, patch state, authentication policy or a vulnerability. No returned method, credential, management job, VM action, write, redirect or returned endpoint was used",
    ))
}

#[cfg(test)]
#[path = "native_agent_document_tests.rs"]
mod tests;
