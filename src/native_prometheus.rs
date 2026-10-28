// SPDX-License-Identifier: AGPL-3.0-only
//! Prometheus build API and selected exporter info metrics; no config/target reads.
use crate::{
    native_metadata::{Identity, Inventory, json, row, text, version},
    native_wire::Error,
};
use std::collections::{BTreeMap, BTreeSet};
pub fn build(body: &[u8]) -> Result<Inventory, Error> {
    let value = json(body)?;
    if value["status"] != "success" {
        return Err(Error::InvalidResponse);
    }
    let data = value["data"].as_object().ok_or(Error::InvalidResponse)?;
    let release = version(
        data.get("version")
            .and_then(|v| v.as_str())
            .ok_or(Error::InvalidResponse)?,
    )?;
    let mut fields = BTreeMap::new();
    for key in [
        "version",
        "revision",
        "branch",
        "goVersion",
        "goOS",
        "goArch",
    ] {
        if let Some(value) = data.get(key) {
            fields.insert(
                key.into(),
                vec![text(value.as_str().ok_or(Error::InvalidResponse)?)?],
            );
        }
    }
    let mut result = row("native-prometheus-build", "Prometheus build advertisements");
    result.observed(
        Identity {
            source: "prometheus-buildinfo-api".into(),
            protocol: "Prometheus HTTP".into(),
            product: "Prometheus".into(),
            version: Some(release),
            ..Default::default()
        },
        fields,
    )?;
    Ok(result)
}
fn labels(input: &str) -> Result<(BTreeMap<String, String>, &str), Error> {
    let mut rest = input.strip_prefix('{').ok_or(Error::InvalidResponse)?;
    let mut result = BTreeMap::new();
    loop {
        rest = rest.trim_start();
        if let Some(tail) = rest.strip_prefix('}') {
            return Ok((result, tail));
        }
        let end = rest.find('=').ok_or(Error::InvalidResponse)?;
        let key = rest[..end].trim();
        if key.is_empty()
            || !key
                .bytes()
                .enumerate()
                .all(|(i, b)| b.is_ascii_alphabetic() || b == b'_' || (i > 0 && b.is_ascii_digit()))
        {
            return Err(Error::InvalidResponse);
        }
        rest = rest[end + 1..]
            .trim_start()
            .strip_prefix('"')
            .ok_or(Error::InvalidResponse)?;
        let mut value = String::new();
        let mut chars = rest.char_indices();
        let mut closed = None;
        while let Some((index, c)) = chars.next() {
            match c {
                '"' => {
                    closed = Some(index + 1);
                    break;
                }
                '\\' => {
                    let (_, next) = chars.next().ok_or(Error::InvalidResponse)?;
                    value.push(match next {
                        '\\' => '\\',
                        '"' => '"',
                        'n' => '\n',
                        _ => return Err(Error::InvalidResponse),
                    });
                }
                c => value.push(c),
            }
            if value.len() > 512 {
                return Err(Error::ByteLimit);
            }
        }
        rest = rest
            .get(closed.ok_or(Error::InvalidResponse)?..)
            .ok_or(Error::InvalidResponse)?
            .trim_start();
        if result.len() >= 32 || result.insert(key.into(), value).is_some() {
            return Err(Error::InvalidResponse);
        }
        if let Some(tail) = rest.strip_prefix(',') {
            rest = tail;
        } else if !rest.starts_with('}') {
            return Err(Error::InvalidResponse);
        }
    }
}
pub fn metrics(body: &[u8]) -> Result<Inventory, Error> {
    if body.len() > 1_048_576 {
        return Err(Error::ByteLimit);
    }
    let body = std::str::from_utf8(body).map_err(|_| Error::InvalidResponse)?;
    let mut selected = BTreeMap::new();
    let mut names = BTreeSet::new();
    for (line_index, line) in body.lines().enumerate() {
        if line_index >= 32768 {
            return Err(Error::ByteLimit);
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let end = line.find(['{', ' ', '\t']).unwrap_or(line.len());
        let name = &line[..end];
        if ![
            "node_exporter_build_info",
            "windows_exporter_build_info",
            "prometheus_build_info",
            "node_uname_info",
            "windows_os_info",
        ]
        .contains(&name)
        {
            continue;
        }
        if !names.insert(name) {
            return Err(Error::InvalidResponse);
        }
        let (values, tail) = labels(line[end..].trim_start())?;
        let sample: Vec<_> = tail.split_whitespace().collect();
        if sample.is_empty()
            || sample.len() > 2
            || sample[0].parse::<f64>().ok() != Some(1.0)
            || sample.get(1).is_some_and(|v| v.parse::<i64>().is_err())
        {
            return Err(Error::InvalidResponse);
        }
        selected.insert(name, values);
    }
    let builds: Vec<_> = [
        ("node_exporter_build_info", "Prometheus Node Exporter"),
        ("windows_exporter_build_info", "Prometheus Windows Exporter"),
        ("prometheus_build_info", "Prometheus"),
    ]
    .into_iter()
    .filter(|(name, _)| selected.contains_key(name))
    .collect();
    if builds.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    let (metric, product) = builds[0];
    let values = &selected[metric];
    let release = version(values.get("version").ok_or(Error::InvalidResponse)?)?;
    let mut identity = Identity {
        source: format!("prometheus-metrics:{metric}"),
        protocol: "Prometheus metrics".into(),
        product: product.into(),
        version: Some(release),
        ..Default::default()
    };
    let mut fields = BTreeMap::new();
    for (name, labels) in selected {
        for (key, value) in labels {
            if [
                "version",
                "revision",
                "branch",
                "goversion",
                "goos",
                "goarch",
                "sysname",
                "release",
                "machine",
                "nodename",
                "product",
                "major_version",
                "minor_version",
                "build_number",
            ]
            .contains(&key.as_str())
            {
                let value = text(&value)?;
                if name == "node_uname_info" && key == "sysname" {
                    identity.operating_system = Some(value.clone());
                }
                if name == "node_uname_info" && key == "nodename" {
                    identity.hostname = Some(value.clone());
                }
                if name == "windows_os_info" && key == "product" {
                    identity.operating_system = Some(value.clone());
                }
                fields
                    .entry(name.to_owned())
                    .or_insert_with(Vec::new)
                    .push(format!("{key}={value}"));
            }
        }
    }
    let mut result = row(
        "native-prometheus-exporter",
        "Prometheus exporter info advertisements",
    );
    result.observed(identity, fields)?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn info_metrics_are_typed_and_arbitrary_labels_are_not_saved() {
        let result=metrics(b"# HELP fixture\nnode_exporter_build_info{version=\"1.8.2\",private=\"SECRET\"} 1\nnode_uname_info{sysname=\"Linux\",nodename=\"fixture\"} 1\n").unwrap();
        assert_eq!(
            result.identity.unwrap().hostname.as_deref(),
            Some("fixture")
        );
        assert!(!format!("{:?}", result.row).contains("SECRET"));
        for body in [
            b"other_metric{version=\"1.0\"} 1".as_slice(),
            b"node_exporter_build_info{version=\"1\",version=\"2\"} 1",
            b"node_exporter_build_info{version=\"1\"} NaN",
            b"node_exporter_build_info{version=\"1\"} 1 garbage",
            b"node_exporter_build_info{version=\"1\" 1",
        ] {
            assert!(metrics(body).is_err());
        }
    }
    #[test]
    fn build_requires_success_envelope_and_ignores_secrets() {
        assert_eq!(
            build(br#"{"status":"success","data":{"version":"2.53.0","buildUser":"SECRET"}}"#)
                .unwrap()
                .identity
                .unwrap()
                .version
                .as_deref(),
            Some("2.53.0")
        );
        assert!(build(br#"{"status":"error","data":{"version":"2.53.0"}}"#).is_err());
    }
}
