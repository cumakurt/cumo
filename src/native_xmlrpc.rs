// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed XML-RPC introspection; returned method names are never invoked.
use crate::{
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::collections::{BTreeMap, BTreeSet};
pub const BODY: &str = "<?xml version=\"1.0\"?><methodCall><methodName>system.listMethods</methodName><params/></methodCall>";
pub fn selected(path: &str) -> bool {
    matches!(path, "/" | "/RPC2" | "/xmlrpc" | "/xmlrpc.php")
}
fn branch<'a>(node: &'a Element, name: &str) -> Option<&'a Element> {
    if !node.uri.is_empty()
        || !node.attributes.is_empty()
        || !node.text.trim().is_empty()
        || node.children.len() != 1
    {
        return None;
    }
    let child = &node.children[0];
    (child.name == name && child.uri.is_empty()).then_some(child)
}
fn scalar(node: &Element) -> Option<&str> {
    if !node.uri.is_empty() || !node.attributes.is_empty() {
        return None;
    }
    node.scalar()
}
fn methods(root: &Element) -> Option<Vec<String>> {
    if root.name != "methodResponse" {
        return None;
    }
    let params = branch(root, "params")?;
    let param = branch(params, "param")?;
    let value = branch(param, "value")?;
    let array = branch(value, "array")?;
    let data = branch(array, "data")?;
    if !data.uri.is_empty()
        || !data.attributes.is_empty()
        || !data.text.trim().is_empty()
        || data.children.is_empty()
        || data.children.len() > 128
    {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut methods = Vec::new();
    for value in &data.children {
        if value.name != "value" {
            return None;
        }
        let method = if value.children.is_empty() {
            scalar(value)?
        } else {
            scalar(branch(value, "string")?)?
        };
        if method.is_empty()
            || method.len() > 128
            || !method.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b':' | b'/' | b'-')
            })
            || !seen.insert(method.to_owned())
        {
            return None;
        }
        methods.push(method.into());
    }
    seen.contains("system.listMethods").then_some(methods)
}
fn fault(root: &Element) -> Option<i32> {
    if root.name != "methodResponse" {
        return None;
    }
    let value = branch(branch(root, "fault")?, "value")?;
    let fields = branch(value, "struct")?;
    if !fields.uri.is_empty()
        || !fields.attributes.is_empty()
        || !fields.text.trim().is_empty()
        || fields.children.len() != 2
    {
        return None;
    }
    let mut seen = BTreeSet::new();
    let mut code = None;
    for member in &fields.children {
        if member.name != "member"
            || !member.uri.is_empty()
            || !member.attributes.is_empty()
            || !member.text.trim().is_empty()
            || member.children.len() != 2
        {
            return None;
        }
        let name = member.child("", "name")?;
        let value = member.child("", "value")?;
        let key = scalar(name)?;
        if !seen.insert(key) {
            return None;
        }
        if key == "faultCode" {
            let integer = value.child("", "int").or_else(|| value.child("", "i4"))?;
            if value.children.len() != 1 {
                return None;
            }
            code = Some(scalar(integer)?.parse::<i32>().ok()?);
        } else if key == "faultString" {
            if value.children.is_empty() {
                scalar(value)?;
            } else {
                scalar(branch(value, "string")?)?;
            }
        } else {
            return None;
        }
        // Fault text is validated without retaining its content.
    }
    code
}
pub fn unavailable(path: &str) -> ResultRow {
    ResultRow{id:"native-xmlrpc-methods".into(),title:"XML-RPC introspection method advertisements".into(),status:"not_assessed".into(),severity:"info".into(),details:BTreeMap::from([("Selected resource".into(),vec![path.into()])]),evidence:"A complete supported XML-RPC introspection reply was not obtained; denial, fault, malformed/unsupported XML, empty inventory, transport limits and unavailable introspection do not establish security or available-method coverage".into(),recommendation:"Review intended XML-RPC exposure and independently validate introspection/access policy".into()}
}
pub fn assess(path: &str, status: u16, body: &[u8]) -> ResultRow {
    let mut row = unavailable(path);
    if status != 200 {
        return row;
    }
    let Some(root) = native_xml::parse(body) else {
        return row;
    };
    if let Some(methods) = methods(&root) {
        row.status = "observed".into();
        row.details
            .insert("Advertised method names".into(), methods);
        row.evidence="One fixed pinned system.listMethods POST with complete bounded non-namespaced XML-RPC methodResponse/params/array structure. Method names are unique typed strings and the introspection method must be present. Names remain advertisements, not evidence of callable methods, access policy, installed product or CVE exposure. Only the first 128-method supported profile is accepted; larger/empty/ambiguous results remain unassessed. No returned method invocation, method-help fan-out, multicall, credentials, login, configuration write, redirect or returned-target request is performed".into();
    } else if let Some(code) = fault(&root) {
        row.details
            .insert("Introspection fault code".into(), vec![code.to_string()]);
    }
    row
}
#[cfg(test)]
#[path = "native_xmlrpc_tests.rs"]
mod tests;
