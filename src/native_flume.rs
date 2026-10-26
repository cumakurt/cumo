// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Apache Flume master page advertisements; no command, config or target action.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const ID: &str = "native-flume-master-info";
const TITLE: &str = "Apache Flume master page advertisements";
const MASTER_PATH: &str = "/flumemaster.jsp";
const ENVIRONMENT_PATH: &str = "/masterenv.jsp";
const CONFIG_PATH: &str = "/masterstaticconfig.jsp";
const BODY_LIMIT: usize = 49152;
const MAX_VERSION: usize = 64;
const MAX_BUILD: usize = 96;
const MAX_SERVER_ID: usize = 32;
const MAX_TABLE_VALUE: usize = 256;
const MAX_NODES: usize = 16;
const MAX_LINKS: usize = 8;
const MAX_TABLE_VALUES: usize = 16;
const VERSION_MARKER: &[u8] = b"<b>Version:</b>";
const COMPILED_MARKER: &[u8] = b"<b>Compiled:</b>";
const SERVER_ID_MARKER: &[u8] = b"ServerID:";

/// Exact property names prevent unrelated password/token properties from being
/// admitted by a shared prefix. Identity-bearing `user.name` is excluded.
const ENVIRONMENT_KEYS: &[&str] = &[
    "java.runtime.name",
    "java.runtime.version",
    "java.runtime.vendor",
    "java.version",
    "java.vm.name",
    "java.vm.vendor",
    "java.vm.version",
    "os.name",
    "os.arch",
    "os.version",
    "user.country",
    "user.language",
    "user.timezone",
];
const CONFIG_KEYS: &[&str] = &[
    "dfs.datanode.address",
    "dfs.datanode.http.address",
    "dfs.datanode.https.address",
    "dfs.datanode.ipc.address",
    "dfs.http.address",
    "dfs.https.address",
    "dfs.secondary.http.address",
    "flume.collector.dfs.dir",
    "flume.collector.event.host",
    "flume.master.servers",
    "fs.default.name",
    "mapred.job.tracker",
    "mapred.job.tracker.http.address",
    "mapred.task.tracker.http.address",
    "mapred.task.tracker.report.address",
];

const SCOPE: &str = "At most three bounded GET requests to /flumemaster.jsp, /masterenv.jsp and /masterstaticconfig.jsp on the selected pinned endpoint preserve TLS and use no query, credentials, cookies, redirects, POST or returned targets. HTTP 200 and a Flume Master title with version context are required. Retained advertisements are version/build/server metadata, up to 16 node hostnames, 8 HBase quorum/root values and 16 exact allowlisted environment/configuration properties per page. Builder identity, user.name, unknown properties, credential-bearing URI values, raw pages and headers are discarded. Names and locations are never followed. Advertisements do not prove product identity, cluster topology, reachability or a vulnerability";

const RECOMMENDATION: &str =
    "Restrict Flume master web reachability and do not expose cluster configuration publicly";

pub(crate) fn applicable(port: u16, selected_path: &str) -> bool {
    port == 35871 || selected_path.split('?').next() == Some(MASTER_PATH)
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|position| from + position)
}

fn find_stop(haystack: &[u8], from: usize, stops: &[u8]) -> Option<usize> {
    haystack
        .get(from..)?
        .iter()
        .position(|byte| stops.contains(byte))
        .map(|position| from + position)
}

fn skip_whitespace(bytes: &[u8], position: &mut usize) {
    while bytes
        .get(*position)
        .is_some_and(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
    {
        *position += 1;
    }
}

/// Trim a bounded, printable field. Control characters are rejected so a value
/// cannot smuggle markup or multi-line content into saved evidence.
fn text(bytes: &[u8], limit: usize) -> Option<String> {
    let value = std::str::from_utf8(bytes).ok()?.trim();
    if value.is_empty() || value.len() > limit || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.to_owned())
}

/// Metadata URLs may contain inline credentials or access tokens. Do not retain
/// userinfo, query or fragment components, including their percent/entity forms.
fn public_location(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    !value.contains(['@', '?', '#', '&'])
        && !["%40", "%3f", "%23", "%26"]
            .iter()
            .any(|encoded| lower.contains(encoded))
}

/// Read `<b>Marker:</b> value` up to one of the reference stop characters.
fn labeled(body: &[u8], marker: &[u8], stops: &[u8], limit: usize) -> Option<String> {
    let start = find(body, marker, 0)? + marker.len();
    let end = find_stop(body, start, stops)?;
    text(&body[start..end], limit)
}

/// The reference output includes the build date but not the builder identity;
/// the `by <user>` suffix is dropped.
fn build_date(body: &[u8]) -> Option<String> {
    let start = find(body, COMPILED_MARKER, 0)? + COMPILED_MARKER.len();
    let end = find_stop(body, start, b"<]")?;
    let raw = std::str::from_utf8(&body[start..end]).ok()?.trim();
    let date = raw.split(" by").next().unwrap_or(raw).trim();
    text(date.as_bytes(), MAX_BUILD)
}

fn plain_marker(body: &[u8], marker: &[u8], stops: &[u8], limit: usize) -> Option<String> {
    let start = find(body, marker, 0)? + marker.len();
    let end = find_stop(body, start, stops)?;
    text(&body[start..end], limit)
}

fn hostname(value: &str) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > 253 {
        return None;
    }
    let bare = value.strip_suffix('.').unwrap_or(value);
    let valid = !bare.is_empty()
        && bare.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        });
    valid.then(|| value.to_owned())
}

/// Node rows are emitted as `<tr><td>logical</td><td>physical</td><td>host</td>`.
/// Only the third cell is retained, and only when it is hostname-shaped.
fn node_hostnames(body: &[u8]) -> Vec<String> {
    let mut hosts = Vec::new();
    let mut seen = BTreeSet::new();
    let mut at = 0;
    for _ in 0..256 {
        let Some(start) = find(body, b"<tr><td>", at) else {
            break;
        };
        let first = start + b"<tr><td>".len();
        let Some(first_end) = find(body, b"</td><td>", first) else {
            break;
        };
        let second = first_end + b"</td><td>".len();
        let Some(second_end) = find(body, b"</td><td>", second) else {
            at = second;
            continue;
        };
        let third = second_end + b"</td><td>".len();
        let Some(third_end) = find(body, b"</td>", third) else {
            at = third;
            continue;
        };
        if let Ok(value) = std::str::from_utf8(&body[third..third_end])
            && let Some(host) = hostname(value)
            && seen.insert(host.clone())
            && hosts.len() < MAX_NODES
        {
            hosts.push(host);
        }
        at = third_end + b"</td>".len();
    }
    hosts
}

/// Values following an exact reference marker, stopping before markup, quotes or
/// a closing bracket. Commands and unrelated text are never parsed.
fn marked_values(body: &[u8], marker: &[u8], limit: usize) -> Vec<String> {
    let mut values = Vec::new();
    let mut seen = BTreeSet::new();
    let mut at = 0;
    for _ in 0..64 {
        let Some(index) = find(body, marker, at) else {
            break;
        };
        let start = index + marker.len();
        let end = find_stop(body, start, b"<]\"").unwrap_or(body.len());
        if let Some(value) = text(&body[start..end], limit)
            && public_location(&value)
            && seen.insert(value.clone())
            && values.len() < MAX_LINKS
        {
            values.push(value);
        }
        at = end.max(start + 1);
    }
    values
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= 100
        && key
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'<' | b'[' | b']'))
}

/// Parse `<tr><th>key</th> <td><div class="key">value</div>` rows for an
/// allowlisted prefix set. Unknown keys are framed but never retained.
fn table_values(body: &[u8], keys: &[&str], limit: usize) -> Vec<String> {
    let mut entries = BTreeMap::new();
    let mut at = 0;
    for _ in 0..1024 {
        let Some(header) = find(body, b"<tr><th>", at) else {
            break;
        };
        let key_start = header + b"<tr><th>".len();
        let Some(key_end) = find(body, b"</th>", key_start) else {
            break;
        };
        let mut position = key_end + b"</th>".len();
        let Ok(key) = std::str::from_utf8(&body[key_start..key_end]) else {
            at = position;
            continue;
        };
        skip_whitespace(body, &mut position);
        let Some(rest) = body.get(position..) else {
            break;
        };
        if rest.strip_prefix(b"<td><div").is_none() {
            at = position;
            continue;
        }
        position += b"<td><div".len();
        let before = position;
        skip_whitespace(body, &mut position);
        if position == before {
            // The reference layout separates <div> and class= by whitespace.
            at = position;
            continue;
        }
        let Some(rest) = body
            .get(position..)
            .and_then(|rest| rest.strip_prefix(b"class="))
        else {
            at = position;
            continue;
        };
        let Some(close) = find(rest, b">", 0) else {
            break;
        };
        if close > 256 {
            at = position + close + 1;
            continue;
        }
        let class = &rest[..close];
        if class
            .strip_prefix(b"\"")
            .and_then(|value| value.strip_suffix(b"\""))
            != Some(key.as_bytes())
        {
            at = position + close + 1;
            continue;
        }
        let value_start = position + b"class=".len() + close + 1;
        let value_end = find_stop(body, value_start, b"<]").unwrap_or(body.len());
        if let Some(value) = text(&body[value_start..value_end], MAX_TABLE_VALUE)
            && valid_key(key)
            && keys.contains(&key)
            && public_location(&value)
            && entries.len() < limit
        {
            entries.insert(key.to_owned(), value);
        }
        at = value_end.max(value_start + 1);
    }
    entries
        .into_iter()
        .map(|(key, value)| format!("{key}: {value}"))
        .collect()
}

fn project(body: &[u8]) -> Option<BTreeMap<String, Vec<String>>> {
    // The legacy master JSP renders this exact title, including capitalization.
    find(body, b"<title>Flume Master</title>", 0)?;
    let version = labeled(body, VERSION_MARKER, b",]<", MAX_VERSION)?;
    let mut details = BTreeMap::new();
    details.insert("Advertised version".into(), vec![version]);
    if let Some(value) = build_date(body) {
        details.insert("Advertised build date".into(), vec![value]);
    }
    if let Some(value) = plain_marker(body, SERVER_ID_MARKER, b"<]", MAX_SERVER_ID) {
        details.insert("Advertised server identifier".into(), vec![value]);
    }
    let nodes = node_hostnames(body);
    if !nodes.is_empty() {
        details.insert("Advertised node hostnames".into(), nodes);
    }
    let zookeepers = marked_values(body, b"hbase.zookeeper.quorum=", MAX_TABLE_VALUE);
    if !zookeepers.is_empty() {
        details.insert("Advertised ZooKeeper quorum".into(), zookeepers);
    }
    let hbase = marked_values(body, b"hbase.rootdir=", MAX_TABLE_VALUE);
    if !hbase.is_empty() {
        details.insert("Advertised HBase root directory".into(), hbase);
    }
    Some(details)
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!(
            "Flume master page advertisement not assessed: {reason}. No request, credential, cookie, redirect follow-up or returned-target connection was used; the absence of Flume pages does not establish that the service is absent or secure"
        ),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if !endpoint.is_unicast()
        || endpoint.host.is_empty()
        || endpoint
            .host
            .contains(['\0', '\r', '\n', ' ', '\t', '/', '?', '#'])
    {
        return vec![unassessed(
            "No request was sent because the selected endpoint is not a unicast address or its host is not a valid pinned authority",
        )];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(4)).min(crate::native_wire::deadline(timeout));
    let master = match crate::native_http::selected_resource(
        endpoint,
        MASTER_PATH,
        true,
        deadline,
        active,
    ) {
        Ok(response) => response,
        Err(crate::native_wire::Error::Cancelled) => return Vec::new(),
        Err(_) => return Vec::new(),
    };
    if master.status != 200
        || master.body.len() > BODY_LIMIT
        || !master.mime.as_deref().is_some_and(|mime| {
            mime.split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("text/html"))
        })
    {
        return Vec::new();
    }
    let Some(mut details) = project(&master.body) else {
        return Vec::new();
    };
    let mut coverage = vec![format!(
        "{MASTER_PATH}: HTTP 200; version advertisement present"
    )];
    for (path, label, keys) in [
        (ENVIRONMENT_PATH, "Advertised environment", ENVIRONMENT_KEYS),
        (CONFIG_PATH, "Advertised configuration", CONFIG_KEYS),
    ] {
        if !active() {
            coverage.push(format!(
                "{path}: not assessed because the scan was cancelled"
            ));
            break;
        }
        match crate::native_http::selected_resource(endpoint, path, true, deadline, active) {
            Ok(response) if response.status == 200 && response.body.len() <= BODY_LIMIT => {
                let values = table_values(&response.body, keys, MAX_TABLE_VALUES);
                coverage.push(format!(
                    "{path}: HTTP 200; {} allowlisted values",
                    values.len()
                ));
                if !values.is_empty() {
                    details.insert(label.into(), values);
                }
            }
            Ok(response) if response.body.len() > BODY_LIMIT => {
                coverage.push(format!("{path}: response exceeded metadata bounds"));
            }
            Ok(response) => coverage.push(format!("{path}: HTTP {}", response.status)),
            Err(crate::native_wire::Error::Cancelled) => {
                coverage.push(format!(
                    "{path}: not assessed because the scan was cancelled"
                ));
                break;
            }
            Err(_) => coverage.push(format!("{path}: not assessed")),
        }
    }
    details.insert("Page coverage".into(), coverage);
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
    }]
}

#[cfg(test)]
#[path = "native_flume_tests.rs"]
mod tests;
