// SPDX-License-Identifier: AGPL-3.0-only
//! CUPS current-job state counts only; no job/user identities, document data or mutation.
use crate::{
    native_ipp::{self, Query, attribute, field, number},
    native_wire::Error,
    protocol_checks::ResultRow,
};
use std::collections::BTreeMap;
pub struct Scope<'a> {
    pub host: &'a str,
    pub port: u16,
    pub secure: bool,
}
pub fn request(scope: &Scope<'_>) -> Result<Query, Error> {
    let host = crate::targets::valid_host(scope.host).map_err(|_| Error::InvalidResponse)?;
    if scope.port == 0 {
        return Err(Error::InvalidResponse);
    }
    let Query { id, mut body } = native_ipp::query(0x000a)?;
    let uri = format!(
        "{}://{}:{}/",
        if scope.secure { "ipps" } else { "ipp" },
        crate::targets::authority(&host),
        scope.port
    );
    attribute(&mut body, 0x45, "printer-uri", uri.as_bytes());
    attribute(&mut body, 0x21, "limit", &32u32.to_be_bytes());
    attribute(&mut body, 0x22, "my-jobs", &[0]);
    attribute(&mut body, 0x44, "which-jobs", b"not-completed");
    attribute(&mut body, 0x44, "requested-attributes", b"job-state");
    attribute(&mut body, 0x44, "", b"job-printer-uri");
    body.push(3);
    Ok(Query { id, body })
}
fn state(value: u32) -> Option<&'static str> {
    Some(match value {
        3 => "pending",
        4 => "pending-held",
        5 => "processing",
        6 => "processing-stopped",
        7 => "canceled",
        8 => "aborted",
        9 => "completed",
        _ => return None,
    })
}
fn queue(bytes: &[u8], scope: &Scope<'_>) -> Option<String> {
    let value = std::str::from_utf8(bytes).ok()?;
    let (scheme, tail) = value.split_once("://")?;
    let mapped = match scheme {
        "ipp" | "http" => "http",
        "ipps" | "https" => "https",
        _ => return None,
    };
    let target = crate::targets::Target::parse(&format!("{mapped}://{tail}")).ok()?;
    // IPP canonical port is 631 when omitted, independently of the mapped HTTP parser default.
    let authority = tail.split(['/', '?']).next()?;
    let explicit_port = if authority.starts_with('[') {
        authority.split_once(']')?.1.starts_with(':')
    } else {
        authority.contains(':')
    };
    let port = if explicit_port {
        target.port?
    } else if matches!(scheme, "ipp" | "ipps") {
        631
    } else {
        target.port?
    };
    if target.host != scope.host || port != scope.port {
        return None;
    }
    let path = target.path.split('?').next()?;
    let rest = path
        .strip_prefix("/printers/")
        .or_else(|| path.strip_prefix("/classes/"))?;
    if rest.is_empty()
        || rest.len() > 200
        || matches!(rest, "." | "..")
        || !rest
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~'))
    {
        return None;
    }
    Some(path.into())
}
fn inventory(
    bytes: &[u8],
    id: u32,
    scope: &Scope<'_>,
) -> Result<(BTreeMap<String, Vec<String>>, bool), Error> {
    let (status, jobs) = native_ipp::groups_for(bytes, id, 2)?;
    let mut details = BTreeMap::from([(
        "IPP response status".into(),
        vec![format!("0x{status:04x}")],
    )]);
    if status > 2 {
        details.insert("Job-state assessment".into(), vec!["Not assessed: selected Get-Jobs profile denied or unsupported; error text discarded; no credentials or fallback operation".into()]);
        return Ok((details, false));
    }
    let mut states = BTreeMap::<&str, usize>::new();
    let mut queues = BTreeMap::<String, BTreeMap<&str, usize>>::new();
    let mut count = 0;
    let mut unscoped = 0;
    let mut finished = 0;
    let mut complete = true;
    for job in &jobs {
        let parsed = (|| {
            let value = number(job, "job-state", 0x23)?.ok_or(Error::InvalidResponse)?;
            let state = state(value).ok_or(Error::InvalidResponse)?;
            let uri = field(job, "job-printer-uri", 0x45)?;
            Ok::<_, Error>((value, state, uri.and_then(|uri| queue(uri, scope))))
        })();
        let (value, state, printer) = match parsed {
            Ok(value) => value,
            Err(error) => {
                complete = false;
                details.insert("Remaining job-group assessment".into(), vec![format!("Not assessed: {}; completed state groups retained; missing/unsupported states are not zero jobs", error.reason())]);
                break;
            }
        };
        count += 1;
        finished += usize::from(value >= 7);
        *states.entry(state).or_default() += 1;
        if let Some(printer) = printer {
            *queues.entry(printer).or_default().entry(state).or_default() += 1;
        } else {
            unscoped += 1;
        }
    }
    if count == 0 && !jobs.is_empty() {
        return Err(Error::InvalidResponse);
    }
    details.insert(
        "Validated job-state group count".into(),
        vec![count.to_string()],
    );
    details.insert(
        "State advertisements".into(),
        states
            .into_iter()
            .map(|(state, count)| format!("{state}: {count}"))
            .collect(),
    );
    details.insert(
        "Selected-server queue state advertisements".into(),
        queues
            .into_iter()
            .take(16)
            .map(|(printer, states)| {
                format!(
                    "{printer}: {}",
                    states
                        .into_iter()
                        .map(|(state, count)| format!("{state}={count}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .collect(),
    );
    details.insert(
        "Unscoped job-state group count".into(),
        vec![unscoped.to_string()],
    );
    details.insert(
        "Finished-state groups despite selection filter".into(),
        vec![finished.to_string()],
    );
    details.insert("Coverage".into(), vec![format!("{} selected not-completed response only; limit 32, first 16 local queue summaries displayed; counts describe validated response groups, not unique jobs or complete/all-user queue inventory. ACL filtering and snapshot changes remain unassessed; missing/foreign queue URIs never expand scope", if complete { "Complete" } else { "Incomplete" })]);
    Ok((details, true))
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow { id: "native-cups-job-states".into(), title: "IPP selected active-job state advertisements".into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "After supported selected-root printer inventory, one pinned Get-Jobs (0x000a) requests only job-state and job-printer-uri with a fresh positive echoed ID, limit=32, my-jobs=false and which-jobs=not-completed. Printer exclusion and exact selected-root scope remain effective. Bounded complete IPP/HTTP, mandatory operation fields, group kind, selected typed states and URI framing are validated. Only matching selected-server printer/class paths can label aggregate state counts; missing/foreign/unsupported URIs remain unscoped and are never followed. Later unsupported states preserve completed groups explicitly; counts and filters are peer advertisements, not complete/all-user inventory or content authorization. Job IDs/names, users, timestamps, sizes, tokens, URI queries and unrequested values are discarded. No document, device/printer connection, credential, print, cancel/hold/release, subscription, administration, redirect or returned-target operation occurs".into(),
        recommendation: "Review intended queue-state metadata exposure and separately verify job/document authorization and printer access policy".into() }
}
pub fn unavailable() -> ResultRow {
    row(BTreeMap::from([("Job-state assessment".into(), vec!["Not assessed: selected Get-Jobs response unavailable, incomplete or unsupported; no empty queue inferred".into()])]), false)
}
pub fn assess(
    status: u16,
    mime: Option<&str>,
    bytes: &[u8],
    id: Option<u32>,
    scope: Scope<'_>,
) -> ResultRow {
    let parsed = if status == 200
        && mime.is_some_and(|mime| {
            mime.split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case("application/ipp")
        }) {
        id.and_then(|id| inventory(bytes, id, &scope).ok())
    } else {
        None
    };
    let mut result = parsed
        .map(|(details, observed)| row(details, observed))
        .unwrap_or_else(unavailable);
    result
        .details
        .insert("HTTP response status".into(), vec![status.to_string()]);
    result
}
#[cfg(all(test, target_os = "linux"))]
#[path = "native_ipp_jobs_real_tests.rs"]
mod real_tests;
#[cfg(test)]
#[path = "native_ipp_jobs_tests.rs"]
mod tests;
