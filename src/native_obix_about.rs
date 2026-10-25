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
