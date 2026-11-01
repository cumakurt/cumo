// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_xml::Element;
const WSDL1: &str = "http://schemas.xmlsoap.org/wsdl/";
const WSDL2: &str = "http://www.w3.org/ns/wsdl";
fn attr<'a>(element: &'a Element, name: &str) -> Option<&'a str> {
    element
        .attributes
        .get(&(String::new(), name.into()))
        .map(String::as_str)
}
fn walk_imports(element: &Element, catalog: &mut Catalog) {
    if ["import", "include", "redefine"].contains(&element.name.as_str()) {
        catalog.blocked_refs += 1;
        catalog.note("WSDL/XSD imports were counted but not fetched or expanded");
    }
    for child in &element.children {
        walk_imports(child, catalog);
    }
}
pub fn wsdl(body: &[u8], path: &str) -> Result<Catalog, String> {
    if body.len() > 32768 || !valid_path(path) {
        return Err("Invalid or oversized WSDL inventory input".into());
    }
    let root = crate::native_xml::parse(body).ok_or("Invalid or unsafe WSDL XML")?;
    let version = match (root.uri.as_str(), root.name.as_str()) {
        (WSDL1, "definitions") => 1,
        (WSDL2, "description") => 2,
        _ => return Err("Expected namespace-qualified WSDL 1.1 or 2.0".into()),
    };
    let mut catalog = Catalog::new(if version == 1 { "wsdl-1" } else { "wsdl-2" }, path);
    walk_imports(&root, &mut catalog);
    for interface in root.children.iter().filter(|node| {
        node.uri == root.uri
            && node.name
                == if version == 1 {
                    "portType"
                } else {
                    "interface"
                }
    }) {
        let Some(interface_name) = attr(interface, "name").filter(|value| name(value)) else {
            catalog.omitted += 1;
            continue;
        };
        for item in interface
            .children
            .iter()
            .filter(|node| node.uri == root.uri && node.name == "operation")
        {
            let Some(operation_name) = attr(item, "name").filter(|name| super::name(name)) else {
                catalog.omitted += 1;
                continue;
            };
            let qualified = format!("{interface_name}.{operation_name}");
            if !name(&qualified) {
                catalog.omitted += 1;
                continue;
            }
            let mut operation = base("soap", "soap", "UNKNOWN", path, &qualified);
            operation.requires_body = true;
            for input in item
                .children
                .iter()
                .filter(|node| node.uri == root.uri && node.name == "input")
            {
                if version == 1 {
                    if let Some(qname) = attr(input, "message").and_then(|q| input.expanded_name(q))
                    {
                        let target_namespace = attr(&root, "targetNamespace").unwrap_or("");
                        if qname.0 == target_namespace
                            && let Some(message) = root.children.iter().find(|node| {
                                node.uri == WSDL1
                                    && node.name == "message"
                                    && attr(node, "name") == Some(qname.1)
                            })
                        {
                            for part in &message.children {
                                if part.uri == WSDL1
                                    && part.name == "part"
                                    && let Some(part_name) =
                                        attr(part, "name").filter(|name| super::name(name))
                                {
                                    let kind = attr(part, "type")
                                        .and_then(|value| part.expanded_name(value))
                                        .filter(|(uri, _)| {
                                            *uri == "http://www.w3.org/2001/XMLSchema"
                                        })
                                        .map(|(_, kind)| match kind {
                                            "string" | "token" | "anyURI" => "string",
                                            "int" | "integer" | "long" => "integer",
                                            "boolean" => "boolean",
                                            "decimal" | "double" | "float" => "number",
                                            _ => "unknown",
                                        })
                                        .unwrap_or("unknown");
                                    operation.inputs.push(Input {
                                        name: part_name.into(),
                                        location: "message".into(),
                                        required: true,
                                        schema: Schema {
                                            kind: kind.into(),
                                            complete: kind != "unknown",
                                            ..Default::default()
                                        },
                                    });
                                }
                            }
                        } else {
                            operation.complete = false;
                        }
                    } else {
                        operation.complete = false;
                    }
                } else {
                    operation.complete = false;
                }
            }
            // Interfaces do not establish a concrete HTTP binding or authorization behavior.
            operation.server_kind = "unresolved".into();
            catalog.push(operation);
        }
    }
    catalog.note("SOAP/WSDL interface inventory only; concrete binding, imported schemas and invocation are not assessed");
    catalog.validate()?;
    Ok(catalog)
}
pub fn openrpc(root: &Value, path: &str) -> Result<Catalog, String> {
    if !root
        .get("openrpc")
        .and_then(Value::as_str)
        .is_some_and(|version| version.starts_with("1."))
    {
        return Err("Expected an OpenRPC 1.x JSON-RPC description".into());
    }
    let methods = root
        .get("methods")
        .and_then(Value::as_array)
        .ok_or("OpenRPC methods array required")?;
    if methods.len() > 200 {
        return Err("OpenRPC method input exceeds 200 entries".into());
    }
    let mut catalog = Catalog::new("openrpc-1", path);
    for value in methods {
        let Some(method) = super::openapi::resolve(root, value, &mut catalog) else {
            catalog.omitted += 1;
            continue;
        };
        let Some(method_name) = method
            .get("name")
            .and_then(Value::as_str)
            .filter(|value| name(value))
        else {
            catalog.omitted += 1;
            continue;
        };
        let mut operation = base("jsonrpc", "rpc", "UNKNOWN", path, method_name);
        operation.requires_body = true;
        if let Some(parameters) = method.get("params").and_then(Value::as_array) {
            if parameters.len() > 24 {
                operation.complete = false;
            }
            for parameter in parameters.iter().take(24) {
                let Some(parameter) = super::openapi::resolve(root, parameter, &mut catalog) else {
                    operation.complete = false;
                    continue;
                };
                let Some(parameter_name) = parameter
                    .get("name")
                    .and_then(Value::as_str)
                    .filter(|value| name(value))
                else {
                    operation.complete = false;
                    continue;
                };
                let summary = super::openapi::schema(
                    root,
                    parameter.get("schema").unwrap_or(&Value::Null),
                    &mut catalog,
                );
                operation.complete &= summary.complete;
                operation.inputs.push(Input {
                    name: parameter_name.into(),
                    location: "rpc".into(),
                    required: parameter
                        .get("required")
                        .and_then(Value::as_bool)
                        .unwrap_or(false),
                    schema: summary,
                });
            }
        }
        catalog.push(operation);
    }
    catalog.note("OpenRPC describes JSON-RPC methods; no rpc.discover, notification, batch or method invocation was sent");
    catalog.validate()?;
    Ok(catalog)
}
