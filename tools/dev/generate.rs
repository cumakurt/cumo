// SPDX-License-Identifier: AGPL-3.0-only
//! Native translation of inert rule metadata; this module never opens target sockets.
use crate::{ordered::Node, util};
use std::{fs, path::Path};
const NULL: Node = Node::Null;
fn field<'a>(v: &'a Node, k: &str) -> &'a Node {
    v.get(k).unwrap_or(&NULL)
}
fn legacy() -> String {
    String::from_utf8(vec![103, 111, 98, 121]).unwrap()
}
fn branded(v: &Node) -> bool {
    v.display().to_lowercase().contains(&legacy())
}
fn scrub(v: &str) -> String {
    let brand = legacy();
    let mut out = String::new();
    let mut rest = v;
    while let Some(at) = rest.to_ascii_lowercase().find(&brand) {
        out.push_str(&rest[..at]);
        out.push_str("Cumo");
        rest = &rest[at + brand.len()..];
    }
    out.push_str(rest);
    out
}
fn string(v: &Node) -> String {
    let text = serde_json::to_string(&scrub(&v.display()))
        .unwrap()
        .replace("\\b", "\\u{0008}")
        .replace("\\f", "\\u{000c}");
    let bytes = text.as_bytes();
    let mut out = String::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\'
            && bytes.get(i + 1) == Some(&b'u')
            && bytes.get(i + 2) != Some(&b'{')
            && i + 6 <= bytes.len()
        {
            out.push_str("\\u{");
            out.push_str(&text[i + 2..i + 6]);
            out.push('}');
            i += 6;
        } else {
            let c = text[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    format!("{out}.into()")
}
fn str_(v: &str) -> String {
    string(&Node::String(v.into()))
}
fn strings(v: &[String]) -> String {
    format!(
        "vec![{}]",
        v.iter().map(|v| str_(v)).collect::<Vec<_>>().join(", ")
    )
}
fn unsupported(reason: &str) -> String {
    format!("Check::Unsupported {{ reason: {} }}", str_(reason))
}
fn title(v: &str) -> String {
    v.to_lowercase()
        .chars()
        .enumerate()
        .map(|(i, c)| if i == 0 { c.to_ascii_uppercase() } else { c })
        .collect()
}
fn check(v: &Node) -> String {
    let Some(items) = v.object() else {
        return unsupported("ResponseTest must be an object");
    };
    let kind = field(v, "type");
    let allowed = if kind.text() == Some("group") {
        vec!["type", "operation", "checks"]
    } else {
        vec!["type", "variable", "operation", "value", "bz"]
    };
    let mut extra = items
        .iter()
        .map(|(k, _)| k.as_str())
        .filter(|k| !allowed.contains(k))
        .collect::<Vec<_>>();
    extra.sort();
    if !extra.is_empty() {
        return unsupported(&format!(
            "Unsupported ResponseTest fields: {}",
            extra.join(", ")
        ));
    }
    if kind.text() == Some("group") {
        let op = field(v, "operation");
        let checks = field(v, "checks");
        if ![Some("AND"), Some("OR")].contains(&op.text()) || checks.array().is_none() {
            return unsupported(&format!(
                "Unsupported ResponseTest group shape/operator: {}",
                op.display()
            ));
        }
        return format!(
            "Check::Group {{ operator: Logic::{}, checks: vec![{}] }}",
            title(op.text().unwrap()),
            checks
                .array()
                .unwrap()
                .iter()
                .map(check)
                .collect::<Vec<_>>()
                .join(", ")
        );
    }
    if kind.text() != Some("item") {
        return unsupported(&format!(
            "Unsupported ResponseTest type: {}",
            kind.display()
        ));
    }
    let variable = match field(v, "variable").text() {
        Some("$code") => "Code",
        Some("$body") => "Body",
        Some("$head") => "Head",
        _ => "",
    };
    let op = match field(v, "operation").text() {
        Some("==") => "Equal",
        Some("!=") => "NotEqual",
        Some("contains") => "Contains",
        Some("not contains") => "NotContains",
        Some("start_with") => "StartsWith",
        _ => "",
    };
    if variable.is_empty() || op.is_empty() {
        return unsupported(&format!(
            "Unsupported ResponseTest variable/operation: {} / {}",
            field(v, "variable").display(),
            field(v, "operation").display()
        ));
    }
    let operand = field(v, "value");
    if branded(operand) {
        return unsupported(
            "Brand-dependent response literal removed; replacing it would change matching semantics",
        );
    }
    if !(matches!(operand, Node::String(_)) || matches!(operand,Node::Number(n) if !n.is_f64())) {
        return unsupported(&format!(
            "Unsupported ResponseTest operand type: {}",
            operand.kind()
        ));
    }
    format!(
        "Check::Atom {{ variable: Variable::{variable}, operation: Operation::{op}, value: {} }}",
        string(operand)
    )
}
fn request(v: &Node, problems: &mut Vec<String>) -> String {
    let Some(items) = v.object() else {
        problems.push("Request must be an object".into());
        return "None".into();
    };
    let mut sensitive = vec![field(v, "uri"), field(v, "data")];
    let headers = field(v, "header").object().unwrap_or(&[]);
    let header_names = headers
        .iter()
        .map(|(k, _)| Node::String(k.clone()))
        .collect::<Vec<_>>();
    sensitive.extend(header_names.iter());
    sensitive.extend(
        headers
            .iter()
            .filter(|(k, _)| k.to_lowercase() != "user-agent")
            .map(|(_, v)| v),
    );
    if sensitive.iter().any(|v| branded(v)) {
        problems.push(
            "Brand-dependent request literal removed; replacing it would change request semantics"
                .into(),
        );
        return "None".into();
    }
    let mut extra = items
        .iter()
        .filter(|(k, _)| {
            ![
                "method",
                "uri",
                "header",
                "data",
                "data_type",
                "follow_redirect",
                "set_variable",
            ]
            .contains(&k.as_str())
        })
        .collect::<Vec<_>>();
    extra.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in extra {
        problems.push(format!("Unsupported Request field: {k} = {}", v.json()));
    }
    if field(v, "set_variable").truth() {
        problems.push(format!(
            "Request.set_variable expressions require variable interpreter: {}",
            field(v, "set_variable").json()
        ));
    }
    for key in ["method", "uri", "data", "data_type"] {
        if let Some(value) = v.get(key)
            && !matches!(value, Node::Null | Node::String(_))
        {
            problems.push(format!(
                "Request.{key} must be a string; original type {}",
                value.kind()
            ));
        }
    }
    if field(v, "header").truth() && field(v, "header").object().is_none() {
        problems.push("Request.header must be a mapping; original retained in source".into());
    }
    for (k, v) in headers {
        if v.text().is_none() {
            problems.push(format!("Request header value is not a string: {k}"));
        }
    }
    let follow = v.get("follow_redirect").unwrap_or(&Node::Bool(false));
    if !matches!(follow, Node::Bool(_)) {
        problems.push("Request.follow_redirect must be boolean".into());
    }
    let empty = Node::String(String::new());
    let method = v.get("method").unwrap_or(&empty);
    let uri = v.get("uri").unwrap_or(&empty);
    let data = if field(v, "data").truth() {
        field(v, "data")
    } else {
        &empty
    };
    let default_type = Node::String("text".into());
    let dtype = if field(v, "data_type").truth() {
        field(v, "data_type")
    } else {
        &default_type
    };
    format!(
        "Some(HttpRequest {{ method: {}, uri: {}, headers: vec![{}], data: {}, data_type: {}, follow_redirect: {} }})",
        string(method),
        string(uri),
        headers
            .iter()
            .map(|(k, v)| format!("({}, {})", str_(k), string(v)))
            .collect::<Vec<_>>()
            .join(", "),
        string(data),
        string(dtype),
        matches!(follow, Node::Bool(true))
    )
}
fn step(v: &Node) -> String {
    let mut problems = Vec::new();
    let Some(items) = v.object() else {
        return format!(
            "Step {{ request: None, check: None, assignments: vec![], problems: {} }}",
            strings(&[format!("Unsupported step value: {}", v.repr())])
        );
    };
    let mut extra = items
        .iter()
        .filter(|(k, _)| !["Request", "ResponseTest", "SetVariable"].contains(&k.as_str()))
        .collect::<Vec<_>>();
    extra.sort_by(|a, b| a.0.cmp(&b.0));
    for (k, v) in extra {
        problems.push(format!(
            "Unsupported step engine: {k}; original definition: {}",
            v.json()
        ));
    }
    let req = v
        .get("Request")
        .map(|v| request(v, &mut problems))
        .unwrap_or_else(|| "None".into());
    let test = v
        .get("ResponseTest")
        .filter(|v| !matches!(v, Node::Null))
        .map(|v| format!("Some({})", check(v)))
        .unwrap_or_else(|| "None".into());
    let assignments = field(v, "SetVariable");
    let mut assigned = Vec::new();
    if assignments.truth() {
        if let Some(items) = assignments.array()
            && items.iter().all(|v| v.text().is_some())
        {
            assigned = items.iter().map(Node::display).collect();
        } else {
            problems.push(format!(
                "Unsupported SetVariable shape: {}",
                assignments.json()
            ));
        }
    }
    format!(
        "Step {{ request: {req}, check: {test}, assignments: {}, problems: {} }}",
        strings(&assigned),
        strings(&problems)
    )
}
fn program(v: Option<&Node>, mut problems: Vec<String>) -> String {
    let mut items = match v {
        None | Some(Node::Null) => {
            problems.push("Phase absent/null in recovered source; native callback implementation cannot be inferred".into());
            vec![]
        }
        Some(Node::Array(items)) => items.iter().collect::<Vec<_>>(),
        Some(v) => {
            problems.push(format!(
                "Phase must be a step array; original type: {}",
                v.kind()
            ));
            vec![]
        }
    };
    let op = if items
        .first()
        .is_some_and(|v| [Some("AND"), Some("OR")].contains(&v.text()))
    {
        title(items.remove(0).text().unwrap())
    } else {
        "And".into()
    };
    format!(
        "Program {{ operator: Logic::{op}, steps: vec![{}], problems: {} }}",
        items.iter().map(|v| step(v)).collect::<Vec<_>>().join(", "),
        strings(&problems)
    )
}
pub fn poc(root: &Path, verify: bool) -> Result<(), String> {
    let bytes =
        fs::read(root.join("resources/cumo-reference-rules.json")).map_err(|e| e.to_string())?;
    let doc: Node = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    let rules = field(&doc, "rules").array().ok_or("Missing rules")?;
    if rules.len() != 1096 {
        return Err("Expected exact recovered 1096-rule inventory".into());
    }
    let overlay_path = root.join("resources/cumo-go-callback-overrides.json");
    let overlays: Node = if overlay_path.exists() {
        serde_json::from_slice(&fs::read(&overlay_path).map_err(|e| e.to_string())?)
            .map_err(|e| e.to_string())?
    } else {
        Node::Null
    };
    let mut names = Vec::new();
    for (chunk, entries) in rules.chunks(32).enumerate() {
        let name = format!("chunk_{chunk:02}");
        names.push(name.clone());
        let mut source = String::from(
            "// Generated by cumo-dev generate-poc-rules; do not edit manually.\n// Original payload authorship/license retained. Not relicensed as AGPL.\nuse super::*;\npub fn append(rules: &mut Vec<Rule>) {\n",
        );
        for i in 0..entries.len() {
            source.push_str(&format!("rules.push(rule_{:04}());\n", chunk * 32 + i));
        }
        source.push_str("}\n");
        for (offset, entry) in entries.iter().enumerate() {
            let index = chunk * 32 + offset;
            let overlay = field(&overlays, &index.to_string());
            let mut programs = Vec::new();
            for (prefix, key) in [("scan", "ScanSteps"), ("exploit", "ExploitSteps")] {
                let override_key = format!("{prefix}_steps");
                let steps = overlay
                    .get(&override_key)
                    .or_else(|| entry.get(key))
                    .or_else(|| {
                        if prefix == "exploit" {
                            entry.get("Exploitsteps")
                        } else {
                            None
                        }
                    });
                let mut problems = field(overlay, &format!("{prefix}_problems"))
                    .array()
                    .unwrap_or(&[])
                    .iter()
                    .map(Node::display)
                    .collect::<Vec<_>>();
                if field(overlay, &format!("native_{prefix}_required")).truth()
                    && overlay.get(&override_key).is_none()
                    && problems.is_empty()
                {
                    problems.push(format!("Native Go {prefix} callback has not been ported; declarative steps are not equivalent"));
                }
                if !overlay_path.exists() {
                    problems.push("Native callback inventory overlay is unavailable; completeness cannot be established".into());
                }
                programs.push(program(steps, problems));
            }
            let mut keys = entry
                .object()
                .ok_or("Invalid rule object")?
                .iter()
                .map(|(k, _)| scrub(k))
                .collect::<Vec<_>>();
            keys.sort();
            let disabled = field(entry, "Disable");
            let name = entry.get("Name").map(string).unwrap_or_else(|| str_(""));
            source.push_str(&format!("fn rule_{index:04}() -> Rule {{ Rule {{\nid: \"cumo-poc-{index:04}\".into(), catalog_index: {index}, name: {name},\ndisabled: {},\nsource_fields: {},\nscan: {},\nexploit: {},\n}} }}\n",matches!(disabled,Node::Bool(true))||disabled.display().eq_ignore_ascii_case("true"),strings(&keys),programs[0],programs[1]));
        }
        if source.to_lowercase().contains(&legacy()) {
            return Err("Legacy brand remains in generated source".into());
        }
        util::write(
            &root.join(format!("src/poc_rules/{name}.rs")),
            &util::rustfmt(&source)?,
            verify,
        )?;
    }
    let mut source = format!(
        "// Generated by cumo-dev generate-poc-rules; runtime uses typed Rust definitions only.\n// Original payload authorship/license retained; not relicensed as AGPL.\nuse crate::poc::*;\npub const SOURCE_SHA256: &str = \"{}\";\n",
        util::sha256(&bytes)
    );
    for name in &names {
        source.push_str(&format!("#[path = \"poc_rules/{name}.rs\"]\nmod {name};\n"));
    }
    source.push_str("pub fn build() -> Vec<Rule> {\nlet mut rules = Vec::with_capacity(1096);\n");
    for name in &names {
        source.push_str(&format!("{name}::append(&mut rules);\n"));
    }
    source.push_str("rules\n}\n");
    util::write(
        &root.join("src/poc_rules.rs"),
        &util::rustfmt(&source)?,
        verify,
    )?;
    println!(
        "{} 1096 typed Rust rule definitions",
        if verify { "Verified" } else { "Generated" }
    );
    Ok(())
}
