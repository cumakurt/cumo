// SPDX-License-Identifier: AGPL-3.0-only
//! Selected UPnP device-description metadata; no discovery broadcasts, control, eventing or returned URLs.
use crate::{
    native_wire::Error,
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::collections::{BTreeMap, BTreeSet};
const NS: &str = "urn:schemas-upnp-org:device-1-0";
pub fn selected(path: &str) -> bool {
    matches!(
        path.split('?').next().unwrap_or(path),
        "/rootDesc.xml"
            | "/rootdesc.xml"
            | "/description.xml"
            | "/device.xml"
            | "/root.xml"
            | "/upnp/device.xml"
    )
}
pub fn advertised(server: &str) -> bool {
    server.split_ascii_whitespace().any(|part| {
        part.strip_prefix("UPnP/")
            .is_some_and(|version| matches!(version, "1.0" | "1.1" | "2.0"))
    })
}
pub fn fallback(path: &str, status: u16) -> Option<&'static str> {
    if !matches!(status, 404 | 410) {
        return None;
    }
    match path {
        "/rootDesc.xml" => Some("/description.xml"),
        "/description.xml" => Some("/upnp/device.xml"),
        _ => None,
    }
}
fn child<'a>(node: &'a Element, name: &str) -> Result<Option<&'a Element>, Error> {
    let mut matches = node
        .children
        .iter()
        .filter(|child| child.uri == NS && child.name == name);
    let first = matches.next();
    if matches.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    Ok(first)
}
fn scalar(node: &Element) -> Result<String, Error> {
    let value = node.scalar().ok_or(Error::InvalidResponse)?;
    if value.chars().any(|c| c.is_control() && !c.is_whitespace()) {
        return Err(Error::InvalidResponse);
    }
    let value = value.split_whitespace().collect::<Vec<_>>().join(" ");
    if value.is_empty() || value.len() > 256 {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn required(node: &Element, name: &str) -> Result<String, Error> {
    scalar(child(node, name)?.ok_or(Error::InvalidResponse)?)
}
fn urn(value: &str, kind: &str) -> bool {
    let parts = value.split(':').collect::<Vec<_>>();
    parts.len() == 5
        && parts[0] == "urn"
        && parts[2] == kind
        && [parts[1], parts[3]].iter().all(|part| {
            !part.is_empty()
                && part.len() <= 128
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
        && !parts[4].is_empty()
        && parts[4].bytes().all(|b| b.is_ascii_digit())
        && parts[4].parse::<u16>().is_ok_and(|n| n > 0)
}
fn uuid(value: &str) -> bool {
    value.strip_prefix("uuid:").is_some_and(|uuid| {
        uuid.len() == 36
            && uuid.bytes().enumerate().all(|(index, byte)| {
                if [8, 13, 18, 23].contains(&index) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
    })
}
#[derive(Default)]
struct Inventory {
    devices: Vec<Vec<String>>,
    types: Vec<String>,
    friendly: Vec<String>,
    services: Vec<String>,
    seen: BTreeSet<String>,
    service_count: usize,
}
fn walk(
    node: &Element,
    parent: usize,
    depth: usize,
    inventory: &mut Inventory,
) -> Result<(), Error> {
    if depth > 4 || inventory.devices.len() >= 32 {
        return Err(Error::ByteLimit);
    }
    if node.uri != NS || node.name != "device" || !node.text.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    let kind = required(node, "deviceType")?;
    if !urn(&kind, "device") {
        return Err(Error::InvalidResponse);
    }
    let friendly = required(node, "friendlyName")?;
    let manufacturer = required(node, "manufacturer")?;
    let model = required(node, "modelName")?;
    let id = required(node, "UDN")?;
    if !uuid(&id) || !inventory.seen.insert(id) {
        return Err(Error::InvalidResponse);
    }
    let number = inventory.devices.len() + 1;
    let label = format!("#{number} (parent #{parent})");
    let mut fields = vec![
        format!("{label} manufacturer={manufacturer}"),
        format!("{label} modelName={model}"),
    ];
    for name in ["modelNumber", "modelDescription"] {
        if let Some(field) = child(node, name)? {
            let value = field.scalar().ok_or(Error::InvalidResponse)?;
            if !value.trim().is_empty() {
                fields.push(format!("{label} {name}={}", scalar(field)?));
            }
        }
    }
    let service_list = child(node, "serviceList")?;
    let device_list = child(node, "deviceList")?;
    inventory.devices.push(fields);
    inventory.types.push(format!("{label} {kind}"));
    inventory.friendly.push(format!("{label} {friendly}"));
    if let Some(list) = service_list {
        if !list.text.trim().is_empty() {
            return Err(Error::InvalidResponse);
        }
        let mut seen = BTreeSet::new();
        for service in list.children.iter().filter(|child| child.uri == NS) {
            if inventory.service_count >= 64 {
                return Err(Error::ByteLimit);
            }
            if service.name != "service" || !service.text.trim().is_empty() {
                return Err(Error::InvalidResponse);
            }
            let kind = required(service, "serviceType")?;
            let id = required(service, "serviceId")?;
            if !urn(&kind, "service") || !seen.insert(id) {
                return Err(Error::InvalidResponse);
            }
            inventory.service_count += 1;
            if number <= 8 && inventory.services.len() < 32 {
                inventory
                    .services
                    .push(format!("{label} service #{} {kind}", seen.len()));
            }
        }
    }
    if let Some(list) = device_list {
        if !list.text.trim().is_empty() {
            return Err(Error::InvalidResponse);
        }
        for device in list.children.iter().filter(|child| child.uri == NS) {
            walk(device, number, depth + 1, inventory)?;
        }
    }
    Ok(())
}
fn decode(body: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if body.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let root = native_xml::parse(body).ok_or(Error::InvalidResponse)?;
    if root.uri != NS || root.name != "root" || !root.text.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    let version = child(&root, "specVersion")?.ok_or(Error::InvalidResponse)?;
    let major = required(version, "major")?;
    let minor = required(version, "minor")?;
    if !matches!(major.as_str(), "1" | "2") || minor != "0" {
        return Err(Error::InvalidResponse);
    }
    let device = child(&root, "device")?.ok_or(Error::InvalidResponse)?;
    let mut inventory = Inventory::default();
    let completed = walk(device, 0, 1, &mut inventory);
    if inventory.devices.is_empty() {
        return Err(completed.err().unwrap_or(Error::InvalidResponse));
    }
    let mut details = BTreeMap::from([
        (
            "UPnP specification advertisement".into(),
            vec![format!("{major}.{minor}")],
        ),
        (
            "Validated device count".into(),
            vec![inventory.devices.len().to_string()],
        ),
        (
            "Validated service-type count".into(),
            vec![inventory.service_count.to_string()],
        ),
        (
            "Device type advertisements".into(),
            inventory.types.into_iter().take(8).collect(),
        ),
        (
            "Friendly name advertisements".into(),
            inventory.friendly.into_iter().take(8).collect(),
        ),
        (
            "Selected device fields".into(),
            inventory.devices.into_iter().take(8).flatten().collect(),
        ),
        ("Service-type advertisements".into(), inventory.services),
    ]);
    details.insert("Coverage".into(),vec![match completed{Ok(())=>"Complete supported device tree: at most 32 devices/depth 4/64 services; first 8 devices and 32 service types displayed; vendor extensions and all returned resources discarded".into(),Err(error)=>format!("Incomplete tree assessment: {}; completed device advertisements retained; counts describe validated objects only",error.reason())}]);
    Ok(details)
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow{id:"native-upnp-info".into(),title:"UPnP device-description advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"Pinned selected device-description HTTP GET with complete bounded UTF-8 namespace-aware XML, supported specification version and unique required device fields/UUID shapes. Selected names, models, manufacturers and device/service types remain advertisements. Embedded device/service counts are bounded; incomplete later tree assessment preserves completed devices explicitly. UDNs, serial numbers, config IDs, service IDs, URLBase, icons, manufacturer/model/presentation/SCPD/control/event URLs and vendor contents are discarded. No SSDP broadcast, redirect, returned-resource fetch, DNS/target expansion, SOAP action, event subscription, credential, port mapping or configuration change is performed. Bare-host candidates use only three fixed local paths with 404/410 fallback; explicit URLs preserve their exact path/query and never expand scope. Metadata does not establish installed software/OS identity, usable services, effective authorization, full inventory or vulnerability exposure".into(),recommendation:"Review intended device-description exposure and independently verify device identity, supported services and management access policy".into()}
}
pub fn unavailable() -> ResultRow {
    row(BTreeMap::from([("Assessment".into(),vec!["Not assessed: no complete supported device-description response within selected scope and bounds".into()])]),false)
}
pub fn assess(status: u16, mime: Option<&str>, body: &[u8]) -> ResultRow {
    let parsed = if status == 200
        && mime.is_some_and(|mime| {
            mime.split(';').next().is_some_and(|kind| {
                matches!(
                    kind.trim().to_ascii_lowercase().as_str(),
                    "text/xml" | "application/xml"
                )
            })
        }) {
        decode(body).ok()
    } else {
        None
    };
    let mut result = match parsed {
        Some(details) => row(details, true),
        None => unavailable(),
    };
    result
        .details
        .insert("Description HTTP status".into(), vec![status.to_string()]);
    result
}
#[cfg(test)]
#[path = "native_upnp_tests.rs"]
mod tests;
