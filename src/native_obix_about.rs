// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit oBIX About advertisements only; no building points, equipment or operations.
use crate::{
    native_wire::{Endpoint, Error},
    native_xml::Element,
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
const MODERN: &str = "http://docs.oasis-open.org/obix/ns/201506/schema/obix";
const LEGACY: &str = "http://obix.org/ns/schema/1.0";
fn selected(path: &str) -> bool {
    matches!(
        path.trim_end_matches('/').rsplit('/').next(),
        Some("about" | "about.xml")
    )
}
fn attribute<'a>(node: &'a Element, name: &str) -> Option<&'a str> {
    node.attributes
        .get(&(String::new(), name.into()))
        .map(String::as_str)
}
fn value(node: &Element) -> Option<String> {
    if node.name != "str"
        || !node.children.is_empty()
        || !node.text.trim().is_empty()
        || !matches!(attribute(node, "null"), None | Some("false"))
    {
        return None;
    }
    let value = attribute(node, "val")?;
    if value.is_empty()
        || value.len() > 128
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return None;
    }
    Some(value.into())
}
#[derive(Debug)]
struct About {
    fields: BTreeMap<String, String>,
    trane_pair: bool,
    unqualified: bool,
}
fn parse(body: &[u8]) -> Option<About> {
    if body.len() > 16384 {
        return None;
    }
    let root = crate::native_xml::parse(body)?;
    if root.name != "obj"
        || !matches!(root.uri.as_str(), "" | MODERN | LEGACY)
        || !root.text.trim().is_empty()
        || root.children.len() > 64
        || !matches!(attribute(&root, "null"), None | Some("false"))
    {
        return None;
    }
    let mut names = BTreeSet::new();
    let mut fields = BTreeMap::new();
    for child in &root.children {
        let Some(name) = attribute(child, "name") else {
            continue;
        };
        if name.is_empty()
            || name.len() > 64
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_$".contains(&b))
            || name.as_bytes()[0].is_ascii_digit()
            || !names.insert(name)
        {
            return None;
        }
        if matches!(
            name,
            "vendorName" | "productName" | "productVersion" | "obixVersion"
        ) {
            if child.uri != root.uri {
                return None;
            }
            fields.insert(name.to_owned(), value(child)?);
        }
    }
    let vendor = fields.get("vendorName")?;
    let product = fields.get("productName")?;
    fields.get("productVersion")?;
    if let Some(version) = fields.get("obixVersion")
        && (version.len() > 32
            || version
                .split('.')
                .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit())))
    {
        return None;
    }
    let trane_pair = vendor.eq_ignore_ascii_case("Trane")
        && (product.eq_ignore_ascii_case("Tracer SC")
            || product.eq_ignore_ascii_case("Tracer SC+"));
    Some(About {
        fields,
        trane_pair,
        unqualified: root.uri.is_empty(),
    })
}
pub fn run(
    endpoint: Endpoint<'_>,
    paths: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !paths.iter().any(|path| selected(path)) {
        return vec![];
    }
    let mut row=ResultRow{id:"native-http-obix-about".into(),title:"Selected oBIX About metadata advertisements".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"Only explicit about/about.xml resources receive HEAD and, after complete HTTP 200, one bounded GET on the pinned endpoint with existing TLS. Complete bounded XML must contain one obj with unique named children and typed non-null scalar vendor/product/version fields. Standard oBIX namespaces and an explicitly qualified unnamespaced text profile are supported; DTDs, entities, duplicate names, partial XML and unsupported selected types remain unassessed. Only standard public vendor/product/version advertisements are retained; Trane/Tracer SC labels are literal unverified context. Server names, serial numbers, clocks, locations, URLs, proprietary hardware/kernel fields and raw XML are discarded. This proves neither a physical controller, installed release, access policy nor a CVE. No guessed path, returned URI, Lobby traversal, equipment/point read, watch, history, operation, credential, redirect or control write occurs".into(),recommendation:"Compare advertised vendor/product/version with trusted controller inventory and review intended unauthenticated About visibility independently".into(),..Default::default()};
    if crate::native_http_resources::validate_paths(paths).is_err() {
        return vec![crate::native_wire::failed(
            &row.id,
            &row.title,
            Error::InvalidResponse,
        )];
    }
    let deadline =
        crate::native_wire::deadline(timeout).min(Instant::now() + Duration::from_secs(2));
    let mut count = 0;
    for path in paths {
        if !selected(path) {
            continue;
        }
        let outcome=(||{
            let head=crate::native_http::selected_resource(endpoint,path,false,deadline,&mut *active)?;
            if head.status!=200{return Ok(format!("{path}: HEAD HTTP {}; GET suppressed",head.status));}
            let response=crate::native_http::selected_resource(endpoint,path,true,deadline,&mut *active)?;
            if response.status!=200{return Ok(format!("{path}: GET HTTP {}; metadata unassessed",response.status));}
            let mime=response.mime.as_deref().and_then(|m|m.split(';').next()).map(|m|m.trim().to_ascii_lowercase());
            let Some(about)=matches!(mime.as_deref(),Some("text/xml"|"application/xml"|"application/obix+xml")).then(||parse(&response.body)).flatten()else{return Ok(format!("{path}: complete HTTP 200; no supported coherent About profile; raw XML discarded"));};
            count+=1;row.status="observed".into();
            row.details.entry("Selected About resources".into()).or_default().push(format!("Object {count}: {path}"));
            for (name,value) in about.fields{row.details.entry("Standard metadata advertisements".into()).or_default().push(format!("Object {count}; {name}: {value}"));}
            row.details.entry("Profile qualifications".into()).or_default().push(format!("Object {count}: {}; {}",if about.unqualified{"unqualified About-shaped XML; no namespace-conformance claim"}else{"standard namespace About-shaped XML; no full protocol-conformance claim"},if about.trane_pair{"Trane / Tracer SC vendor-product pair advertised; unverified"}else{"no selected Trane / Tracer SC label-pair advertisement"}));
            Ok::<String,Error>(format!("{path}: complete selected About metadata projection"))
        })().unwrap_or_else(|error|format!("{path}: not assessed: {}; earlier metadata retained",error.reason()));
        row.details
            .entry("Selected resource outcomes".into())
            .or_default()
            .push(outcome);
    }
    vec![row]
}
#[cfg(test)]
#[path = "native_obix_about_tests.rs"]
mod tests;

fn controller(body: &[u8]) -> Option<(About, BTreeMap<String, String>, usize)> {
    let about = parse(body)?;
    if !about.trane_pair {
        return None;
    }
    let root = crate::native_xml::parse(body)?;
    let mut metadata = BTreeMap::new();
    let mut identifiers = 0;
    for node in &root.children {
        match attribute(node, "name")? {
            "kernelVersion" | "hardwareType" => {
                metadata.insert(attribute(node, "name")?.into(), value(node)?);
            }
            "serverName" | "hardwareSerialNumber" => {
                value(node)?;
                identifiers += 1;
            }
            _ => {}
        }
    }
    Some((about, metadata, identifiers))
}
fn equipment(body: &[u8]) -> Option<(usize, usize, BTreeMap<String, usize>)> {
    if body.len() > 32768 {
        return None;
    }
    let root = crate::native_xml::parse(body)?;
    if !matches!(root.name.as_str(), "list" | "obj")
        || !matches!(root.uri.as_str(), "" | MODERN | LEGACY)
    {
        return None;
    }
    // An empty equipment list is meaningful only inside an explicit list shape.
    // Reject error/metadata objects and unexpected children rather than inventing
    // an empty inventory from an unrelated successful XML response.
    if !root.text.trim().is_empty() || !matches!(attribute(&root, "null"), None | Some("false")) {
        return None;
    }
    let mut lists = Vec::new();
    if root.name == "list" {
        lists.push(&root);
    } else {
        if root.children.len() != 1 || root.children[0].name != "list" {
            return None;
        }
        lists.push(&root.children[0]);
    }
    let mut objects = Vec::new();
    for list in lists {
        if list.uri != root.uri
            || !list.text.trim().is_empty()
            || !matches!(attribute(list, "null"), None | Some("false"))
        {
            return None;
        }
        for child in &list.children {
            if child.name != "obj"
                || child.uri != root.uri
                || !child.text.trim().is_empty()
                || !matches!(attribute(child, "null"), None | Some("false"))
            {
                return None;
            }
            objects.push(child);
        }
    }
    if objects.len() > 128 {
        return None;
    }
    let mut offline = 0;
    let mut families = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for object in &objects {
        if object.uri != root.uri {
            return None;
        }
        let mut fields = BTreeMap::new();
        for node in &object.children {
            if node.uri != root.uri || !node.children.is_empty() || !node.text.trim().is_empty() {
                return None;
            }
            let name = attribute(node, "name")?;
            if fields.insert(name, node).is_some() {
                return None;
            }
        }
        let uri = *fields.get("equipmentUri")?;
        if !matches!(uri.name.as_str(), "str" | "uri") {
            return None;
        }
        let uri = attribute(uri, "val")?;
        if !uri.starts_with("/equipment/")
            || uri.len() > 512
            || uri.contains(['?', '#', '\\'])
            || uri.split('/').any(|p| matches!(p, "." | ".."))
            || !seen.insert(uri)
        {
            return None;
        }
        let family = value(fields.get("equipmentFamily")?)?;
        // Only a small nonidentifying family vocabulary survives projection.
        let family = match family.as_str() {
            "AirHandler" => "AirHandler",
            "Chiller" => "Chiller",
            "Area" => "Area",
            "Space" => "Space",
            "VAV" => "VAV",
            _ => "Other advertised family",
        };
        *families.entry(family.into()).or_default() += 1;
        let state = *fields.get("isOffline")?;
        if state.name != "bool" || !matches!(attribute(state, "val"), Some("true" | "false")) {
            return None;
        }
        offline += usize::from(attribute(state, "val") == Some("true"));
    }
    Some((objects.len(), offline, families))
}
/// Fixed read-only Trane controller metadata and installed-equipment summary.
pub fn complete(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row=ResultRow{id:"native-http-trane-inventory".into(),title:"Trane controller and installed-equipment inventory".into(),status:"not_assessed".into(),severity:"info".into(),evidence:"GET /evox/about requires coherent oBIX vendor/product/version with the Trane Tracer SC pair before GET /evox/equipment/installedSummary. Kernel/hardware types and validated equipment counts, offline counts and bounded family categories are projected. Controller/serial/server names, equipment URIs, display/device names, role documents and raw XML are discarded. Advertised identity is not hardware attestation, a confirmed affected release or a CVE. No equipment URI, operation, history, watch, control, authentication or redirect is invoked".into(),recommendation:"Compare projected controller/software/equipment metadata with authorized inventory and review anonymous visibility".into(),..Default::default()};
    let result = (|| {
        let response = crate::native_http::selected_resource(
            endpoint,
            "/evox/about",
            true,
            deadline,
            &mut *active,
        )?;
        if response.status != 200 {
            return Ok(format!(
                "About HTTP {}; equipment read suppressed",
                response.status
            ));
        }
        if !xml_mime(response.mime.as_deref()) {
            return Err(Error::InvalidResponse);
        }
        let (about, metadata, identifiers) =
            controller(&response.body).ok_or(Error::InvalidResponse)?;
        row.status = "observed".into();
        row.details.insert(
            "Controller advertisements".into(),
            about
                .fields
                .into_iter()
                .map(|(k, v)| format!("{k}: {v}"))
                .chain(metadata.into_iter().map(|(k, v)| format!("{k}: {v}")))
                .collect(),
        );
        row.details.insert(
            "Discarded identifying fields".into(),
            vec![identifiers.to_string()],
        );
        let response = crate::native_http::selected_resource(
            endpoint,
            "/evox/equipment/installedSummary",
            true,
            deadline,
            &mut *active,
        )?;
        if response.status != 200 {
            return Ok(format!(
                "Controller observed; installedSummary HTTP {}; equipment unassessed",
                response.status
            ));
        }
        if !xml_mime(response.mime.as_deref()) {
            return Err(Error::InvalidResponse);
        }
        let (count, offline, families) = equipment(&response.body).ok_or(Error::InvalidResponse)?;
        row.details.insert("Installed-equipment summary".into(),vec![format!("{count} complete equipment records; {offline} offline advertisements; family counts {families:?}; identifiers discarded")]);
        Ok::<_, Error>(
            "Coherent Trane controller and installed-equipment metadata returned anonymously"
                .into(),
        )
    })();
    row.details.insert(
        "Inventory assessment".into(),
        vec![result.unwrap_or_else(|e| {
            format!(
                "Stage not assessed: {}; earlier controller observations retained",
                e.reason()
            )
        })],
    );
    vec![row]
}
fn xml_mime(mime: Option<&str>) -> bool {
    mime.and_then(|m| m.split(';').next()).is_some_and(|m| {
        matches!(
            m.trim().to_ascii_lowercase().as_str(),
            "text/xml" | "application/xml" | "application/obix+xml"
        )
    })
}
