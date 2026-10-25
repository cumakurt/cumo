// SPDX-License-Identifier: AGPL-3.0-only
//! Selected read-only device XML profiles; secrets and returned resources are never retained/followed.
use crate::{
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::collections::BTreeMap;
const HNAP: &str = "http://purenetworks.com/HNAP1/";
fn profile(path: &str) -> Option<(&'static str, &'static str)> {
    match path {
        "/HNAP1" | "/HNAP1/" => Some(("native-hnap-info", "HNAP device advertisements")),
        "/cgi-bin/authLogin.cgi" => Some(("native-http-qnap-info", "NAS XML metadata")),
        "/xmldata?item=all" => Some(("native-http-ilo-info", "Management processor XML metadata")),
        _ => None,
    }
}
pub fn selected(path: &str) -> bool {
    profile(path).is_some()
}
pub fn unavailable(path: &str) -> Option<ResultRow> {
    let (id, title) = profile(path)?;
    Some(crate::native_wire::failed(
        id,
        title,
        crate::native_wire::Error::InvalidResponse,
    ))
}
fn value(node: &Element) -> Option<String> {
    let raw = node.scalar()?;
    if raw.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        return None;
    }
    let value = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    (!value.is_empty() && value.len() <= 380).then_some(value)
}
fn child<'a>(node: &'a Element, uri: &str, name: &str) -> Option<Option<&'a Element>> {
    let values: Vec<_> = node
        .children
        .iter()
        .filter(|child| child.uri == uri && child.name == name)
        .collect();
    if values.len() > 1 {
        return None;
    }
    Some(values.first().copied())
}
fn fields(node: &Element, uri: &str, names: &[&str]) -> Option<Vec<String>> {
    let mut fields = Vec::new();
    for name in names {
        if let Some(node) = child(node, uri, name)? {
            if node.scalar()?.trim().is_empty() {
                continue;
            }
            fields.push(format!("{name} = {}", value(node)?));
        }
    }
    Some(fields)
}
fn hnap(root: &Element) -> Option<BTreeMap<String, Vec<String>>> {
    if root.name != "Envelope"
        || ![
            "http://schemas.xmlsoap.org/soap/envelope/",
            "http://www.w3.org/2003/05/soap-envelope",
        ]
        .contains(&root.uri.as_str())
    {
        return None;
    }
    let body = root.child(&root.uri, "Body")?;
    let response = body.child(HNAP, "GetDeviceSettingsResponse")?;
    if let Some(result) = child(response, HNAP, "GetDeviceSettingsResult")?
        && result.scalar()? != "OK"
    {
        return None;
    }
    let model = value(response.child(HNAP, "ModelName")?)?;
    let mut details = BTreeMap::from([
        ("Model advertisement".into(), vec![model]),
        (
            "Selected device advertisements".into(),
            fields(
                response,
                HNAP,
                &[
                    "Type",
                    "DeviceName",
                    "VendorName",
                    "ModelDescription",
                    "FirmwareVersion",
                    "PresentationURL",
                ],
            )?,
        ),
    ]);
    for (tag, label, limit) in [
        ("SOAPActions", "Action advertisements", 32),
        ("SubDeviceURLs", "Sub-device URL advertisements", 16),
    ] {
        if let Some(container) = child(response, HNAP, tag)? {
            if container.children.len() > limit {
                return None;
            }
            let mut values = Vec::new();
            for node in &container.children {
                if node.uri != HNAP || node.name != "string" {
                    return None;
                }
                values.push(value(node)?);
            }
            details.insert(label.into(), values);
        }
    }
    Some(details)
}
fn descendants<'a>(node: &'a Element, name: &str, values: &mut Vec<&'a Element>) {
    for child in &node.children {
        if child.uri.is_empty() && child.name == name {
            values.push(child);
        }
        descendants(child, name, values);
    }
}
fn one_value(root: &Element, name: &str) -> Option<Option<String>> {
    let mut values = Vec::new();
    descendants(root, name, &mut values);
    if values.len() > 1 {
        return None;
    }
    if let Some(node) = values.first() {
        if node.scalar()?.trim().is_empty() {
            return Some(None);
        }
        return Some(Some(value(node)?));
    }
    Some(None)
}
fn qnap(root: &Element) -> Option<BTreeMap<String, Vec<String>>> {
    if !root.uri.is_empty()
        || root.name != "QDocRoot"
        || root
            .attributes
            .get(&(String::new(), "version".into()))
            .is_none_or(String::is_empty)
    {
        return None;
    }
    let model = one_value(root, "internalModelName")??;
    let firmware = one_value(root, "version")??;
    let mut values = vec![
        format!("Model = {model}"),
        format!("Firmware version advertisement = {firmware}"),
    ];
    if let Some(build) = one_value(root, "build")? {
        values.push(format!("Firmware build advertisement = {build}"));
    }
    for name in [
        "forceSSL",
        "webFSEnabled",
        "QMultimediaEnabled",
        "QDownloadEnabled",
        "QWebEnabled",
        "QWebSSLEnabled",
    ] {
        if let Some(raw) = one_value(root, name)? {
            let enabled = match raw.as_str() {
                "1" | "true" => true,
                "0" | "false" => false,
                _ => return None,
            };
            values.push(format!("{name} advertised = {enabled}"));
        }
    }
    for name in ["stunnelPort", "QWebPort", "QWebSSLPort"] {
        if let Some(raw) = one_value(root, name)? {
            let number = raw.parse::<u16>().ok()?;
            values.push(format!(
                "{name} advertised = {number}{}",
                if number == 0 {
                    " (unavailable/disabled value; no service inferred)"
                } else {
                    ""
                }
            ));
        }
    }
    Some(BTreeMap::from([(
        "Selected NAS advertisements".into(),
        values,
    )]))
}
fn ilo(root: &Element) -> Option<BTreeMap<String, Vec<String>>> {
    if !root.uri.is_empty() || root.name != "RIMP" {
        return None;
    }
    let host = root.child("", "HSI")?;
    let management = root.child("", "MP")?;
    let server = value(host.child("", "SPN")?)?;
    let product = value(management.child("", "PN")?)?;
    let firmware = value(management.child("", "FWRI")?)?;
    let mut details = BTreeMap::from([
        ("Server model advertisement".into(), vec![server]),
        ("Management processor advertisement".into(), vec![product]),
        ("Firmware advertisement".into(), vec![firmware]),
    ]);
    if let Some(nics) = child(host, "", "NICS")? {
        if nics.children.len() > 16 {
            return None;
        }
        let mut records = Vec::new();
        for (index, nic) in nics.children.iter().enumerate() {
            if !nic.uri.is_empty() || nic.name != "NIC" {
                return None;
            }
            for name in ["DESCRIPTION", "MACADDR", "IPADDR", "STATUS"] {
                if let Some(node) = child(nic, "", name)? {
                    if node.scalar()?.trim().is_empty() {
                        continue;
                    }
                    let field = value(node)?;
                    if name == "IPADDR" {
                        let _address = field.parse::<std::net::IpAddr>().ok()?;
                    }
                    if name == "MACADDR" {
                        let bytes: Vec<_> = field.split(':').collect();
                        if bytes.len() != 6
                            || bytes.iter().any(|byte| {
                                byte.len() != 2 || u8::from_str_radix(byte, 16).is_err()
                            })
                        {
                            return None;
                        }
                    }
                    records.push(format!("NIC {} {name} = {field}", index + 1));
                }
            }
        }
        details.insert("Network advertisements".into(), records);
    }
    Some(details)
}
pub fn assess(path: &str, status: u16, bytes: &[u8]) -> Option<ResultRow> {
    let mut row = unavailable(path)?;
    row.details
        .insert("HTTP status".into(), vec![status.to_string()]);
    if status != 200 {
        row.evidence = format!(
            "Selected device metadata GET returned HTTP {status}; profile contents were not assessed and no empty device, secure policy or product identity was inferred. No credentials, redirect or returned resource was followed"
        );
        return Some(row);
    }
    let details = native_xml::parse(bytes).and_then(|root| match path {
        "/HNAP1" | "/HNAP1/" => hnap(&root),
        "/cgi-bin/authLogin.cgi" => qnap(&root),
        "/xmldata?item=all" => ilo(&root),
        _ => None,
    });
    if let Some(details) = details {
        row.status = "observed".into();
        row.details.extend(details);
        row.evidence="Complete bounded UTF-8 XML matched the selected profile root/namespace, expected structure and required typed metadata. DTDs, external entities, ambiguous duplicate fields, unsupported encodings and malformed/incomplete documents are excluded. Role/model/firmware/policy/network/action values are advertisements, not verified product, OS, enabled services, effective authentication or CVE proof. Serial numbers, UUIDs, session/auth tokens, unknown fields and raw XML were discarded. No login credentials, SOAP action, configuration write, returned URL, NIC connection or target creation was performed".into();
        row.recommendation="Review intended pre-authentication metadata disclosure and validate product/version applicability, network scope and authorization independently".into();
    }
    Some(row)
}
#[cfg(test)]
#[path = "native_http_devices_tests.rs"]
mod tests;
