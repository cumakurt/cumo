// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Hadoop/HBase JMX and legacy-page metadata; no data, jobs or returned targets.
use crate::protocol_checks::ResultRow;
use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor},
};
use serde_json::Value;
use std::collections::BTreeMap;
struct Spec {
    id: &'static str,
    role: &'static str,
    paths: &'static [&'static str],
    legacy: &'static str,
    ports: &'static [u16],
    markers: &'static [&'static str],
    strings: &'static [&'static str],
    numbers: &'static [&'static str],
}
const SPECS: &[Spec] = &[
    Spec {
        id: "native-hadoop-namenode-info",
        role: "Hadoop NameNode",
        paths: &["/jmx?qry=Hadoop:service=NameNode,name=NameNodeInfo"],
        legacy: "/dfshealth.jsp",
        ports: &[50070, 9870],
        markers: &["namenode"],
        strings: &[
            "Version",
            "SoftwareVersion",
            "CompileInfo",
            "NNRole",
            "ClusterId",
            "BlockPoolId",
        ],
        numbers: &[
            "Total",
            "Used",
            "Free",
            "NonDfsUsedSpace",
            "TotalBlocks",
            "TotalFiles",
            "NumberOfMissingBlocks",
        ],
    },
    Spec {
        id: "native-hadoop-datanode-info",
        role: "Hadoop DataNode",
        paths: &["/jmx?qry=Hadoop:service=DataNode,name=DataNodeInfo"],
        legacy: "/browseDirectory.jsp",
        ports: &[50075, 9864],
        markers: &["datanode"],
        strings: &["Version", "SoftwareVersion", "ClusterId", "DNHostname"],
        numbers: &["RpcPort", "HttpPort", "StartTime"],
    },
    Spec {
        id: "native-hadoop-secondary-namenode-info",
        role: "Hadoop SecondaryNameNode",
        paths: &["/jmx?qry=Hadoop:service=SecondaryNameNode,name=SecondaryNameNodeInfo"],
        legacy: "/status.jsp",
        ports: &[50090, 9868],
        markers: &["secondarynamenode", "secondary namenode"],
        strings: &["HostAndPort"],
        numbers: &["StartTime", "LastCheckpointTime", "LastCheckpointDeltaMs"],
    },
    Spec {
        id: "native-hadoop-jobtracker-info",
        role: "Hadoop JobTracker",
        paths: &["/jmx?qry=Hadoop:service=JobTracker,name=JobTrackerInfo"],
        legacy: "/jobtracker.jsp",
        ports: &[50030],
        markers: &["jobtracker", "job tracker"],
        strings: &["Hostname", "Version", "ConfigVersion"],
        numbers: &["ThreadCount"],
    },
    Spec {
        id: "native-hadoop-tasktracker-info",
        role: "Hadoop TaskTracker",
        paths: &["/jmx?qry=Hadoop:service=TaskTracker,name=TaskTrackerInfo"],
        legacy: "/tasktracker.jsp",
        ports: &[50060],
        markers: &["tasktracker", "task tracker"],
        strings: &["Hostname", "Version", "ConfigVersion"],
        numbers: &["RpcPort", "HttpPort"],
    },
    Spec {
        id: "native-hbase-master-info",
        role: "HBase Master",
        paths: &["/jmx?qry=Hadoop:service=HBase,name=Master,sub=Server"],
        legacy: "/master.jsp",
        ports: &[60010, 16010],
        markers: &["hbase master", "master status"],
        strings: &[
            "tag.hbaseVersion",
            "tag.serverName",
            "tag.clusterId",
            "tag.zookeeperQuorum",
        ],
        numbers: &[
            "masterStartTime",
            "masterActiveTime",
            "numRegionServers",
            "numDeadRegionServers",
            "clusterRequests",
        ],
    },
    Spec {
        id: "native-hbase-region-info",
        role: "HBase RegionServer",
        paths: &["/jmx?qry=Hadoop:service=HBase,name=RegionServer,sub=Server"],
        legacy: "/rs-status",
        ports: &[60030, 16030],
        markers: &["hbase regionserver", "regionserver status", "region server"],
        strings: &[
            "tag.hbaseVersion",
            "tag.serverName",
            "tag.clusterId",
            "tag.zookeeperQuorum",
        ],
        numbers: &[
            "regionCount",
            "storeCount",
            "storeFileCount",
            "memStoreSize",
            "storeFileSize",
            "readRequestCount",
            "writeRequestCount",
            "totalRequestCount",
            "startCode",
        ],
    },
];
pub fn paths(port: u16) -> &'static [&'static str] {
    SPECS
        .iter()
        .find(|spec| spec.ports.contains(&port))
        .map_or(&[], |spec| spec.paths)
}
fn object_name(value: &str) -> Option<BTreeMap<&str, &str>> {
    let (domain, properties) = value.split_once(':')?;
    if domain != "Hadoop" {
        return None;
    }
    let mut result = BTreeMap::new();
    for property in properties.split(',') {
        let (name, value) = property.split_once('=')?;
        if name.is_empty()
            || value.is_empty()
            || result.len() >= 3
            || !name
                .bytes()
                .chain(value.bytes())
                .all(|b| b.is_ascii_alphanumeric())
            || result.insert(name, value).is_some()
        {
            return None;
        }
    }
    Some(result)
}
fn decode(value: &str) -> Option<String> {
    if value.len() > 512 {
        return None;
    }
    let mut out = Vec::new();
    let mut at = 0;
    while at < value.len() {
        let byte = value.as_bytes()[at];
        if byte == b'%' {
            let bytes = value.as_bytes().get(at + 1..at + 3)?;
            let digit = |b: u8| char::from(b).to_digit(16).map(|v| v as u8);
            out.push(digit(bytes[0])? * 16 + digit(bytes[1])?);
            at += 3;
        } else {
            out.push(byte);
            at += 1;
        }
    }
    String::from_utf8(out).ok()
}
fn selected_specs(path: &str) -> Vec<&'static Spec> {
    if path == "/jmx" {
        return SPECS.iter().collect();
    }
    if let Some(query) = path.strip_prefix("/jmx?qry=") {
        let Some(query) = decode(query) else {
            return Vec::new();
        };
        let Some(properties) = object_name(&query) else {
            return Vec::new();
        };
        return SPECS
            .iter()
            .filter(|spec| {
                object_name(spec.paths[0].trim_start_matches("/jmx?qry="))
                    == Some(properties.clone())
            })
            .collect();
    }
    SPECS.iter().filter(|spec| spec.legacy == path).collect()
}
pub fn selected(path: &str) -> bool {
    !selected_specs(path).is_empty()
}
fn row(spec: &Spec) -> ResultRow {
    ResultRow {id:spec.id.into(),title:format!("{} metadata",spec.role),status:"not_assessed".into(),severity:"info".into(),details:BTreeMap::new(),
        evidence:"A complete supported role-specific metadata response was not obtained. Port, URL, missing fields, denied access and unsupported schemas do not establish product identity, an empty cluster or secure configuration".into(),
        recommendation:"Review intentional management metadata exposure, validate software identity and access policy independently, and keep returned nodes inside the authorized scope".into()}
}
pub fn unavailable(path: &str) -> Vec<ResultRow> {
    selected_specs(path).into_iter().map(row).collect()
}
#[derive(Deserialize)]
struct Document {
    beans: Vec<Bean>,
}
struct Bean(BTreeMap<String, Value>);
impl<'de> Deserialize<'de> for Bean {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Fields;
        impl<'de> Visitor<'de> for Fields {
            type Value = Bean;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a bounded MBean with unique attribute names")
            }
            fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Bean, M::Error> {
                let mut fields = BTreeMap::new();
                while let Some((key, value)) = map.next_entry::<String, Value>()? {
                    if fields.len() >= 512 || key.len() > 128 || fields.insert(key, value).is_some()
                    {
                        return Err(serde::de::Error::custom(
                            "Duplicate or oversized MBean attributes",
                        ));
                    }
                }
                Ok(Bean(fields))
            }
        }
        deserializer.deserialize_map(Fields)
    }
}
fn text(value: &str) -> Option<String> {
    if value.is_empty() || value.len() > 380 || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.into())
}
fn numeric(value: &Value, key: &str) -> Option<String> {
    if key == "LastCheckpointDeltaMs"
        && (value.as_i64() == Some(-1) || value.as_str() == Some("-1"))
    {
        return Some("unavailable: no checkpoint has completed".into());
    }
    let number = value.as_u64().or_else(|| {
        value
            .as_str()
            .filter(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|v| v.parse::<u64>().ok())
    })?;
    if key.ends_with("Port") && !(1..=65535).contains(&number) {
        return None;
    }
    Some(number.to_string())
}
fn bean_metadata(spec: &Spec, beans: &[Bean]) -> Option<BTreeMap<String, Vec<String>>> {
    let expected = object_name(spec.paths[0].strip_prefix("/jmx?qry=")?)?;
    let matching: Vec<_> = beans
        .iter()
        .filter(|bean| {
            bean.0
                .get("name")
                .and_then(Value::as_str)
                .and_then(object_name)
                == Some(expected.clone())
        })
        .collect();
    if matching.len() != 1 {
        return None;
    }
    let bean = &matching[0].0;
    let mut fields = Vec::new();
    for key in spec.strings {
        if let Some(value) = bean.get(*key) {
            fields.push(format!("{key} = {}", text(value.as_str()?)?));
        }
    }
    for key in spec.numbers {
        if let Some(value) = bean.get(*key) {
            fields.push(format!("{key} = {}", numeric(value, key)?));
        }
    }
    if let Some(value) = bean.get("SecurityEnabled") {
        fields.push(format!(
            "SecurityEnabled = {} (advertised only)",
            value.as_bool()?
        ));
    }
    if fields.is_empty() {
        return None;
    }
    Some(BTreeMap::from([
        ("Role advertisement".into(), vec![spec.role.into()]),
        ("Selected JMX attributes".into(), fields),
    ]))
}
fn legacy_metadata(spec: &Spec, body: &[u8]) -> Option<BTreeMap<String, Vec<String>>> {
    let (parts, headings) = crate::native_html::text_metadata(std::str::from_utf8(body).ok()?)?;
    let matched = headings.iter().any(|heading| {
        let heading = heading.to_ascii_lowercase();
        if spec.id == "native-hadoop-namenode-info"
            && (heading.contains("secondarynamenode") || heading.contains("secondary namenode"))
        {
            return false;
        }
        spec.markers.iter().any(|marker| {
            heading.match_indices(marker).any(|(at, _)| {
                let before = at == 0 || !heading.as_bytes()[at - 1].is_ascii_alphanumeric();
                let after = heading
                    .as_bytes()
                    .get(at + marker.len())
                    .is_none_or(|b| !b.is_ascii_alphanumeric());
                before && after
            })
        })
    });
    if !matched {
        return None;
    }
    let mut fields = BTreeMap::new();
    let labels = [
        "Version",
        "HBase Version",
        "Hadoop Version",
        "Compiled",
        "HBase Compiled",
        "Hadoop Compiled",
        "Started",
        "Start",
        "State",
        "Identifier",
        "Namenode",
        "Last Checkpoint",
        "Checkpoint Period",
        "Checkpoint Size",
        "Average Load",
        "Zookeeper Quorum",
    ];
    for (index, part) in parts.iter().enumerate() {
        for label in labels {
            let (key, value) = if part.trim_end_matches(':') == label {
                (label, parts.get(index + 1)?.as_str())
            } else if let Some(value) = part.strip_prefix(&format!("{label}:")) {
                (label, value.trim())
            } else {
                continue;
            };
            let value = text(value)?;
            if key.ends_with("Version") && !value.as_bytes().first().is_some_and(u8::is_ascii_digit)
            {
                return None;
            }
            if fields.insert(key.into(), vec![value]).is_some() {
                return None;
            }
        }
    }
    if fields.is_empty() {
        if spec.id == "native-hadoop-datanode-info"
            && parts
                .iter()
                .any(|part| matches!(part.as_str(), "Logs" | "Log"))
        {
            fields.insert(
                "Log navigation advertisement".into(),
                vec!["Present; URL and contents were not retrieved".into()],
            );
        } else {
            return None;
        }
    }
    if spec.id.starts_with("native-hbase-") && !fields.contains_key("HBase Version") {
        return None;
    }
    fields.insert("Role advertisement".into(), vec![spec.role.into()]);
    if fields.len() > 16 {
        return None;
    }
    Some(fields)
}
pub fn assess(path: &str, status: u16, body: &[u8], content_type: Option<&str>) -> Vec<ResultRow> {
    let selected = selected_specs(path);
    if selected.is_empty() {
        return Vec::new();
    }
    let mime = content_type
        .and_then(|value| value.split(';').next())
        .map(str::trim)
        .map(str::to_ascii_lowercase);
    let jmx = path.starts_with("/jmx");
    let document = if jmx
        && status == 200
        && body.len() <= 32768
        && mime.as_deref() == Some("application/json")
    {
        serde_json::from_slice::<Document>(body)
            .ok()
            .filter(|document| document.beans.len() <= 64)
    } else {
        None
    };
    selected.into_iter().map(|spec| {
        let mut row=row(spec);
        row.details.insert("HTTP status".into(),vec![status.to_string()]);
        let metadata=if status!=200 || body.len()>32768 {None}
            else if jmx {document.as_ref().and_then(|document|bean_metadata(spec,&document.beans))}
            else if mime.as_deref()==Some("text/html") {legacy_metadata(spec,body)} else {None};
        if let Some(metadata)=metadata {
            row.status="observed".into();row.details.extend(metadata);
            row.evidence=format!("Complete bounded {} metadata matched the expected {} role and retained only supported typed fields. The role, software, capacity and clocks are advertisements, not independently verified product, health, OS, authorization or CVE proof. No credentials, JMX operations, jobs, configuration, filesystem/table contents, log contents, returned links, node connections or target creation were attempted; unknown attributes and runtime user/task details were discarded",if jmx {"JMX"} else {"legacy HTML"},spec.role);
        } else if matches!(status,401|403) {
            row.evidence="The selected management endpoint explicitly denied the credential-free request. Role metadata was not assessed and no secure-configuration or empty-cluster result was inferred".into();
        }
        row
    }).collect()
}
pub fn fallback(path: &str, status: u16, rows: &[ResultRow]) -> Option<&'static str> {
    if !path.starts_with("/jmx?")
        || !(matches!(status, 404 | 405 | 501)
            || (status == 200 && rows.iter().all(|row| row.status == "not_assessed")))
    {
        return None;
    }
    let specs = selected_specs(path);
    (specs.len() == 1).then(|| specs[0].legacy)
}
#[cfg(test)]
#[path = "native_hadoop_tests.rs"]
mod tests;
