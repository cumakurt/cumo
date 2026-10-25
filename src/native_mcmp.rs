// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed no-parameter MCMP proxy PING and read-only configuration summary.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
pub fn advertised(server: &str) -> bool {
    server.split_ascii_whitespace().any(|part| {
        part.strip_prefix("mod_cluster/").is_some_and(|version| {
            !version.is_empty()
                && version.len() <= 64
                && version.starts_with(|c: char| c.is_ascii_digit())
                && version
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
    })
}
fn plain(mime: Option<&str>) -> bool {
    mime.is_some_and(|mime| {
        mime.split(';')
            .next()
            .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/plain"))
    })
}
fn ping_body(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() > 1024 {
        return None;
    }
    let text = std::str::from_utf8(bytes)
        .ok()?
        .trim_end_matches(['\r', '\n']);
    if text.chars().any(char::is_control) {
        return None;
    }
    let mut fields = BTreeMap::new();
    for field in text.split('&') {
        let (key, value) = field.split_once('=')?;
        if fields.insert(key, value).is_some() {
            return None;
        }
    }
    if fields.get("Type") != Some(&"PING-RSP")
        || fields
            .keys()
            .any(|key| !matches!(*key, "Type" | "State" | "id"))
    {
        return None;
    }
    if let Some(id) = fields.get("id")
        && (id.is_empty()
            || id.len() > 20
            || !id.bytes().all(|b| b.is_ascii_digit())
            || id.parse::<u64>().is_err())
    {
        return None;
    }
    match fields.get("State") {
        Some(&"OK") => Some("OK"),
        Some(&"NOTOK") => Some("NOTOK"),
        _ => None,
    }
}
pub fn ping(status: u16, mime: Option<&str>, body: &[u8]) -> ResultRow {
    let state = (status == 200 && plain(mime))
        .then(|| ping_body(body))
        .flatten();
    let mut details = BTreeMap::new();
    details.insert("PING HTTP status".into(), vec![status.to_string()]);
    if let Some(state) = state {
        details.insert("Proxy state advertisement".into(), vec![state.into()]);
    }
    details.insert("Configuration summary assessment".into(),vec![if state==Some("OK"){ "Not assessed: a separate DUMP response must complete within the shared request budget" }else{"Not assessed: no supported successful no-parameter proxy PING; DUMP was not requested"}.into()]);
    ResultRow{id:"native-http-mcmp".into(),title:"MCMP proxy and configuration metadata".into(),status:if state.is_some(){"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"Fixed no-parameter PING / checks only the selected proxy; Host, Port, Scheme and JVMRoute parameters are never supplied, so no backend reachability request is made. Only a complete successful supported text/plain PING-RSP permits one DUMP / for a bounded read-only row-count summary. The HTTP transport retains selected host/path scope, pinned address, TLS, cancellation and byte/time limits. Typed HTTP/PING framing and supported configuration row shapes are required; incomplete later reads preserve completed PING metadata. Restart IDs, routes, domains, host addresses, cookies, aliases, contexts and raw configuration are discarded. No CONFIG, STATUS, ENABLE, DISABLE, STOP, REMOVE, authentication, redirect, backend connection or mutation request is sent. Advertisements do not prove software/OS identity, authentication bypass, intended authorization or vulnerability exposure".into(),recommendation:"Restrict management endpoint reachability and review intended metadata visibility and management authorization independently".into()}
}
pub fn permits_dump(row: &ResultRow) -> bool {
    row.status == "observed"
        && row
            .details
            .get("Proxy state advertisement")
            .is_some_and(|values| values == &["OK"])
}
fn positive(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 10
        && text.bytes().all(|b| b.is_ascii_digit())
        && text.parse::<u32>().is_ok_and(|n| n > 0)
}
fn index<'a>(line: &'a str, kind: &str, pair: bool) -> Option<&'a str> {
    let line = line.strip_prefix(kind)?.strip_prefix(" [")?;
    let (id, tail) = line.split_once(']')?;
    if pair {
        let (a, b) = id.split_once(':')?;
        if !positive(a) || !positive(b) {
            return None;
        }
    } else if !positive(id) {
        return None;
    }
    Some(tail)
}
fn counts(bytes: &[u8]) -> Option<[usize; 4]> {
    if bytes.len() > 32768 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    if text
        .bytes()
        .any(|b| b.is_ascii_control() && !matches!(b, b'\r' | b'\n' | b'\t'))
    {
        return None;
    }
    let mut counts = [0; 4];
    let mut total = 0;
    let mut seen = BTreeSet::new();
    for line in text.lines().filter(|line| !line.trim().is_empty()) {
        total += 1;
        if total > 128 || line.len() > 1024 || !seen.insert(line) {
            return None;
        }
        if let Some(tail) = index(line, "node:", true) {
            let tail = tail.strip_prefix(',')?;
            let mut fields = BTreeMap::new();
            for entry in tail.split(',') {
                let (key, value) = entry.split_once(':')?;
                let key = key.trim();
                let value = value.trim();
                if key.is_empty()
                    || key.len() > 32
                    || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    || value.len() > 256
                    || fields.len() >= 32
                    || fields.insert(key, value).is_some()
                {
                    return None;
                }
            }
            for key in ["Balancer", "JVMRoute", "Host"] {
                if fields.get(key)?.is_empty() {
                    return None;
                }
            }
            let port = fields.get("Port")?;
            if port.is_empty()
                || !port.bytes().all(|b| b.is_ascii_digit())
                || port.parse::<u16>().ok()? == 0
            {
                return None;
            }
            if !matches!(*fields.get("Type")?, "http" | "https" | "ajp") {
                return None;
            }
            counts[1] += 1;
        } else if let Some(tail) = index(line, "balancer:", false) {
            if !tail.starts_with(" Name: ")
                || ![" Sticky: ", " Timeout: ", " maxAttempts: "]
                    .iter()
                    .all(|part| tail.contains(part))
            {
                return None;
            }
            counts[0] += 1;
        } else if line.starts_with("host: ") {
            let (rest, id) = line.strip_prefix("host: ")?.split_once(" [")?;
            if !positive(rest) {
                return None;
            }
            let (_, refs) = id.rsplit_once("] vhost: ")?;
            let (vhost, node) = refs.split_once(" node: ")?;
            if !positive(vhost) || !positive(node) {
                return None;
            }
            counts[2] += 1;
        } else if line.starts_with("context: ") {
            let (rest, path) = line.strip_prefix("context: ")?.split_once(" [")?;
            if !positive(rest) {
                return None;
            }
            let (_, refs) = path.rsplit_once("] vhost: ")?;
            let (vhost, refs) = refs.split_once(" node: ")?;
            let (node, status) = refs.split_once(" status: ")?;
            if !positive(vhost)
                || !positive(node)
                || (status.is_empty()
                    || !status.bytes().all(|byte| byte.is_ascii_digit())
                    || status.parse::<u32>().is_err())
            {
                return None;
            }
            counts[3] += 1;
        } else {
            return None;
        }
    }
    Some(counts)
}
pub fn dump(row: &mut ResultRow, status: u16, mime: Option<&str>, body: &[u8]) {
    row.details
        .insert("DUMP HTTP status".into(), vec![status.to_string()]);
    let parsed = (status == 200 && plain(mime))
        .then(|| counts(body))
        .flatten();
    if let Some(counts) = parsed {
        for (label, count) in ["Balancer", "Node", "Host alias", "Context"]
            .into_iter()
            .zip(counts)
        {
            row.details.insert(
                format!("Recognized {label} row count"),
                vec![count.to_string()],
            );
        }
        row.details.insert("Configuration summary assessment".into(),vec!["Complete bounded supported DUMP row shapes; counts are selected-response advertisements, not total inventory or effective routing proof; all identities and raw configuration discarded".into()]);
    } else {
        dump_unavailable(row);
    }
}
pub fn dump_unavailable(row: &mut ResultRow) {
    row.details.insert("Configuration summary assessment".into(),vec!["Not assessed: DUMP did not yield a complete bounded supported configuration summary; completed proxy PING retained".into()]);
}
#[cfg(test)]
#[path = "native_mcmp_tests.rs"]
mod tests;
