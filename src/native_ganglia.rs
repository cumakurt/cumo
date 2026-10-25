// SPDX-License-Identifier: AGPL-3.0-only
//! Passive bounded monitoring XML with inert declaration handling and selected typed metrics.
use crate::{
    native_wire::{Endpoint, Error, Session},
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
fn declaration(bytes: &[u8]) -> Result<(usize, bool), Error> {
    if !bytes.starts_with(b"<?xml") {
        return Ok((0, false));
    }
    if bytes.get(5).is_none_or(|byte| !byte.is_ascii_whitespace()) {
        return Err(Error::InvalidResponse);
    }
    let end = bytes
        .windows(2)
        .position(|bytes| bytes == b"?>")
        .filter(|end| *end <= 256)
        .ok_or(Error::InvalidResponse)?;
    let mut rest = std::str::from_utf8(&bytes[5..end]).map_err(|_| Error::InvalidResponse)?;
    let mut fields = BTreeMap::new();
    while !rest.trim().is_empty() {
        rest = rest.trim_start();
        let length = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
        if length == 0 {
            return Err(Error::InvalidResponse);
        }
        let name = &rest[..length];
        rest = rest[length..].trim_start();
        rest = rest
            .strip_prefix('=')
            .ok_or(Error::InvalidResponse)?
            .trim_start();
        let quote = rest
            .chars()
            .next()
            .filter(|quote| matches!(quote, '\'' | '"'))
            .ok_or(Error::InvalidResponse)?;
        rest = &rest[1..];
        let at = rest.find(quote).ok_or(Error::InvalidResponse)?;
        let value = &rest[..at];
        if fields.insert(name, value).is_some() {
            return Err(Error::InvalidResponse);
        }
        rest = &rest[at + 1..];
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return Err(Error::InvalidResponse);
        }
    }
    if fields.get("version") != Some(&"1.0")
        || fields
            .keys()
            .any(|key| !matches!(*key, "version" | "encoding" | "standalone"))
        || fields
            .get("standalone")
            .is_some_and(|value| !matches!(*value, "yes" | "no"))
    {
        return Err(Error::InvalidResponse);
    }
    let encoding = fields.get("encoding").copied().unwrap_or("UTF-8");
    if !encoding.eq_ignore_ascii_case("UTF-8") && !encoding.eq_ignore_ascii_case("ISO-8859-1") {
        return Err(Error::InvalidResponse);
    }
    Ok((end + 2, encoding.eq_ignore_ascii_case("ISO-8859-1")))
}
fn document(bytes: &[u8]) -> Result<Element, Error> {
    if bytes.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let (offset, latin) = declaration(bytes)?;
    let decoded = if latin {
        bytes[offset..]
            .iter()
            .map(|byte| char::from(*byte))
            .collect::<String>()
    } else {
        std::str::from_utf8(&bytes[offset..])
            .map_err(|_| Error::InvalidResponse)?
            .to_owned()
    };
    let mut content = decoded.trim_start();
    if let Some(rest) = content.strip_prefix("<!DOCTYPE") {
        let rest = rest
            .trim_start()
            .strip_prefix("GANGLIA_XML")
            .ok_or(Error::InvalidResponse)?
            .trim_start();
        let rest = rest.strip_prefix('[').ok_or(Error::InvalidResponse)?;
        let end = rest
            .find("]>")
            .filter(|end| *end <= 8192)
            .ok_or(Error::InvalidResponse)?;
        let mut declarations = rest[..end].trim();
        let mut count = 0;
        while !declarations.is_empty() {
            count += 1;
            if count > 64 {
                return Err(Error::ByteLimit);
            }
            let body = declarations
                .strip_prefix("<!ELEMENT ")
                .or_else(|| declarations.strip_prefix("<!ATTLIST "))
                .ok_or(Error::InvalidResponse)?;
            let end = body.find('>').ok_or(Error::InvalidResponse)?;
            let body_part = &body[..end];
            if body_part.is_empty()
                || !body_part.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || b" _#?*+(),|'\".-\t\r\n".contains(&byte)
                })
            {
                return Err(Error::InvalidResponse);
            }
            // Declarations are never applied: defaults, entities and external resources cannot affect parsing.
            declarations = body[end + 1..].trim();
        }
        content = &rest[end + 2..];
    }
    native_xml::parse(content.as_bytes()).ok_or(Error::InvalidResponse)
}
fn attribute<'a>(node: &'a Element, name: &str) -> Result<&'a str, Error> {
    let value = node
        .attributes
        .get(&(String::new(), name.into()))
        .ok_or(Error::InvalidResponse)?;
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn selected(name: &str) -> bool {
    matches!(
        name,
        "os_name"
            | "os_release"
            | "machine_type"
            | "load_one"
            | "load_five"
            | "load_fifteen"
            | "cpu_num"
            | "cpu_speed"
            | "cpu_user"
            | "cpu_system"
            | "cpu_idle"
            | "cpu_nice"
            | "cpu_wio"
            | "cpu_aidle"
            | "proc_total"
            | "proc_run"
            | "boottime"
            | "disk_total"
            | "disk_free"
            | "part_max_used"
            | "mem_total"
            | "mem_free"
            | "mem_shared"
            | "mem_cached"
            | "mem_buffers"
            | "swap_total"
            | "swap_free"
            | "pkts_in"
            | "pkts_out"
            | "bytes_in"
            | "bytes_out"
    )
}
fn metric(node: &Element) -> Result<String, Error> {
    let name = attribute(node, "NAME")?;
    let value = attribute(node, "VAL")?;
    let kind = attribute(node, "TYPE")?;
    if matches!(name, "os_name" | "os_release" | "machine_type") {
        if kind != "string" {
            return Err(Error::InvalidResponse);
        }
        return Ok(format!("{name}={value}"));
    }
    match kind {
        "uint8" | "uint16" | "uint32" | "timestamp" => {
            let number = value.parse::<u64>().map_err(|_| Error::InvalidResponse)?;
            let limit = match kind {
                "uint8" => 255,
                "uint16" => 65535,
                "uint32" => u32::MAX as u64,
                _ => u64::MAX,
            };
            if number > limit || !value.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(Error::InvalidResponse);
            }
        }
        "int8" | "int16" | "int32" => {
            let number = value.parse::<i64>().map_err(|_| Error::InvalidResponse)?;
            let limit = match kind {
                "int8" => 127,
                "int16" => 32767,
                _ => i32::MAX as i64,
            };
            if number < 0 || number > limit {
                return Err(Error::InvalidResponse);
            }
        }
        "float" | "double" => {
            let number = value.parse::<f64>().map_err(|_| Error::InvalidResponse)?;
            if !number.is_finite() || number < 0.0 {
                return Err(Error::InvalidResponse);
            }
        }
        _ => return Err(Error::InvalidResponse),
    }
    let units = node
        .attributes
        .get(&(String::new(), "UNITS".into()))
        .map(String::as_str)
        .unwrap_or("");
    if units.len() > 32 || units.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(format!(
        "{name}={value}; advertised_units={units}; type={kind}"
    ))
}
#[derive(Default)]
struct Snapshot {
    grids: usize,
    clusters: usize,
    hosts: usize,
    metrics: usize,
    omitted: usize,
    summaries: usize,
    host_rows: Vec<String>,
    metric_rows: Vec<String>,
}
fn walk(node: &Element, cluster: &str, snapshot: &mut Snapshot) -> Result<(), Error> {
    if !node.uri.is_empty() || !node.text.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    match node.name.as_str() {
        "GANGLIA_XML" | "GRID" | "CLUSTER" => {
            let cluster = if node.name == "CLUSTER" {
                snapshot.clusters += 1;
                attribute(node, "NAME")?
            } else {
                if node.name == "GRID" {
                    snapshot.grids += 1;
                    attribute(node, "NAME")?;
                }
                cluster
            };
            if cluster.len() > 128 {
                return Err(Error::ByteLimit);
            }
            for child in &node.children {
                let allowed = match node.name.as_str() {
                    "GANGLIA_XML" => matches!(child.name.as_str(), "GRID" | "CLUSTER" | "HOST"),
                    "GRID" => matches!(
                        child.name.as_str(),
                        "GRID" | "CLUSTER" | "HOSTS" | "METRICS"
                    ),
                    _ => matches!(child.name.as_str(), "HOST" | "HOSTS" | "METRICS"),
                };
                if !allowed {
                    return Err(Error::InvalidResponse);
                }
                walk(child, cluster, snapshot)?;
            }
        }
        "HOST" => {
            snapshot.hosts += 1;
            let name = attribute(node, "NAME")?;
            let ip = attribute(node, "IP")?
                .parse::<std::net::IpAddr>()
                .map_err(|_| Error::InvalidResponse)?;
            if name.len() > 128 {
                return Err(Error::ByteLimit);
            }
            let ordinal = snapshot.hosts;
            if snapshot.host_rows.len() < 16 {
                snapshot.host_rows.push(format!(
                    "host={ordinal}; cluster={cluster}; name={name}; address={ip}"
                ));
            } else {
                snapshot.omitted += 1;
            }
            let mut seen = BTreeSet::new();
            for child in &node.children {
                if child.name != "METRIC" || !child.uri.is_empty() || !child.text.trim().is_empty()
                {
                    return Err(Error::InvalidResponse);
                }
                let name = attribute(child, "NAME")?;
                if !seen.insert(name) {
                    return Err(Error::InvalidResponse);
                }
                if selected(name) {
                    let value = metric(child)?;
                    snapshot.metrics += 1;
                    if snapshot.metric_rows.len() < 96 {
                        snapshot
                            .metric_rows
                            .push(format!("host={ordinal}; {value}"));
                    } else {
                        snapshot.omitted += 1;
                    }
                }
            }
        }
        "HOSTS" | "METRICS" => snapshot.summaries += 1,
        _ => return Err(Error::InvalidResponse),
    }
    Ok(())
}
fn parse(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let root = document(bytes)?;
    if root.name != "GANGLIA_XML" || !root.uri.is_empty() {
        return Err(Error::InvalidResponse);
    }
    let version = attribute(&root, "VERSION")?;
    let source = attribute(&root, "SOURCE")?;
    if version.len() > 64 || !matches!(source, "gmond" | "gmetad") {
        return Err(Error::InvalidResponse);
    }
    let mut snapshot = Snapshot::default();
    walk(&root, "(root)", &mut snapshot)?;
    let mut details = BTreeMap::from([
        (
            "Version/source advertisements".into(),
            vec![format!("version={version}; source={source}")],
        ),
        (
            "Snapshot coverage".into(),
            vec![format!(
                "{} grids; {} clusters; {} host records; {} selected typed metrics; {} summary sections not expanded",
                snapshot.grids,
                snapshot.clusters,
                snapshot.hosts,
                snapshot.metrics,
                snapshot.summaries
            )],
        ),
        ("Host advertisements".into(), snapshot.host_rows),
        (
            "Selected metric advertisements".into(),
            snapshot.metric_rows,
        ),
    ]);
    if snapshot.omitted > 0 {
        details.insert(
            "Display limit".into(),
            vec![format!(
                "{} host/metric records omitted beyond the first 16 hosts and 96 metrics",
                snapshot.omitted
            )],
        );
    }
    Ok(details)
}
pub(crate) fn recognizes(bytes: &[u8]) -> bool {
    parse(bytes).is_ok()
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let bytes = session.until_eof(32768)?;
    Ok(ResultRow{id:"native-ganglia-info".into(),title:"Monitoring cluster snapshot advertisements".into(),status:"observed".into(),severity:"info".into(),details:parse(&bytes)?,evidence:"One pinned passive EOF-framed XML snapshot within bounded byte/node/depth limits. UTF-8 and declared ISO-8859-1 are supported; only inert internal ELEMENT/ATTLIST declarations are discarded, never applied, and entity/external declarations are rejected without resource access. Complete expected root/source/tree and selected typed host/metric fields are required. Up to 16 hosts and 96 metrics are displayed with explicit omissions; summary sections are counted without expansion. Owner/contact/location/tag/URL and unknown metric/extra data are discarded. Returned names/addresses are advertisements, not verified hosts, OS, inventory freshness, metric accuracy, reachability or CVE proof. No application request, authentication, monitoring mutation, job/data access or returned-target request was sent".into(),recommendation:"Restrict monitoring snapshot access and independently verify advertised topology, inventory freshness, units and access policy".into()})
}
#[cfg(test)]
#[path = "native_ganglia_tests.rs"]
mod tests;
