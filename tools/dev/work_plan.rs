// SPDX-License-Identifier: AGPL-3.0-only
//! Resumable catalog checklist; manual checks never grant implementation credit.
use crate::util;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};
fn str_(v: &Value) -> &str {
    v.as_str().unwrap_or("")
}
fn progress(old: &str) -> (BTreeMap<String, char>, BTreeMap<String, String>) {
    let mut checks = BTreeMap::new();
    for line in old.lines() {
        if let Some(rest) = line.strip_prefix("### [")
            && let Some((mark, id)) = rest.split_once("] `")
            && let Some(id) = id.strip_suffix('`')
            && [" ", "x", "X"].contains(&mark)
        {
            checks.insert(id.to_string(), mark.chars().next().unwrap());
        }
    }
    let mut notes = BTreeMap::new();
    for part in old.split("<!-- user-notes:").skip(1) {
        if let Some((id, body)) = part.split_once(" -->\n")
            && let Some((body, _)) = body.split_once("\n<!-- /user-notes -->")
        {
            notes.insert(id.to_string(), body.to_string());
        }
    }
    (checks, notes)
}
fn render(
    rows: &[Value],
    overrides: &Value,
    old: &str,
    active: &BTreeSet<String>,
    sources: &[(String, String)],
) -> String {
    let (checks, notes) = progress(old);
    let mut pending = rows
        .iter()
        .filter(|v| v["coverage"] == "pending")
        .collect::<Vec<_>>();
    pending.sort_by_key(|v| (!active.contains(str_(&v["id"])), str_(&v["id"])));
    let mut counts = BTreeMap::new();
    for row in rows {
        *counts.entry(str_(&row["coverage"])).or_insert(0usize) += 1;
    }
    let mut out = format!(
        "# Remaining workflow implementation and self-tracking plan\n\nCoverage comes from `resources/native-behavior-inventory.json`. A manual checkbox does not independently promote coverage or prove complete reference parity.\n\nCatalog: {} implemented bounded, {} partial, {} pending; {} total.\n\nRegenerate with `cargo run --offline --bin cumo-dev -- build-work-plan`. Checked boxes, Unicode notes and completed/retired history are preserved by an atomic replacement.\n\n## Validation\n\n```sh\nCARGO_TARGET_DIR=target/ad-validated \\\ncargo run --offline --bin cumo-dev -- validate-native --tls --ssh --rmi --smb \\\n  --webdav --ipp --autoindex --snmp --mqtt --mysql --saved-analysis-browser \\\n  --target-dir target/ad-validated --logs target/native-validation\n```\n\nOptional fixture groups require their local system daemons and tools. Start only private fixture instances. Preserve logs and distinguish parser coverage from real interoperability evidence.\n\n",
        counts.get("implemented").unwrap_or(&0),
        counts.get("partial").unwrap_or(&0),
        counts.get("pending").unwrap_or(&0),
        rows.len()
    );
    let mut group = None;
    let pending_ids = pending
        .iter()
        .map(|v| str_(&v["id"]))
        .collect::<BTreeSet<_>>();
    for row in &pending {
        let id = str_(&row["id"]);
        let priority = active.contains(id);
        if group != Some(priority) {
            out.push_str(if priority {
                "## Priority A: active ledger group\n\n"
            } else {
                "## Priority B: remaining catalog\n\n"
            });
            group = Some(priority);
        }
        let override_ = &overrides[id];
        let state = override_[0]
            .as_str()
            .unwrap_or("Pending core; related sources are not implementation proof");
        let matched = sources
            .iter()
            .filter(|(_, body)| body.contains(&format!("native-{id}")))
            .take(6)
            .map(|(p, _)| p.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let refs = override_[1].as_str().unwrap_or(&matched);
        let design=override_[2].as_str().unwrap_or("Implement the genuine named operation with pinned selected-endpoint transport, strict correlated framing, typed denied/unsupported/incomplete outcomes, cancellation and byte/row/request/deadline limits. An alias, version string or readiness row is not implementation proof.");
        out.push_str(&format!("### [{}] `{id}`\n\n- **State:** {state}.\n- **Categories:** {}.\n- **Related files:** {refs}.\n- **Core / next implementation:** {design}\n- **Required contract:** explicit endpoint/interface/account scope; no automatic returned-target follow-up. Credential, mutation, external-provider, disruption and fuzz workflows require separate explicit controls and disposable fixtures. Keep passwords/tokens out of stored evidence.\n- **Verification:** independent positive and negative operation fixtures, framing/correlation, limits/cancellation, UI/API/storage paths and the final validation gate.\n- **Current catalog limits:** {}\n<!-- user-notes:{id} -->\n{}\n<!-- /user-notes -->\n\n",checks.get(id).unwrap_or(&' '),row["categories"].as_array().unwrap_or(&vec![]).iter().map(str_).collect::<Vec<_>>().join(", "),str_(&row["limits"]),notes.get(id).map(String::as_str).unwrap_or("Owner: unassigned.\nProgress / blockers / proof links: add notes here.")));
    }
    let archived = checks
        .keys()
        .chain(notes.keys())
        .filter(|id| !pending_ids.contains(id.as_str()))
        .collect::<BTreeSet<_>>();
    if !archived.is_empty() {
        out.push_str("## Completed or retired items retained from previous checklists\n\n");
    }
    for id in archived {
        let coverage = rows
            .iter()
            .find(|v| str_(&v["id"]) == id)
            .map(|v| str_(&v["coverage"]))
            .unwrap_or("removed from catalog; verify manually");
        let mark = if coverage == "implemented" {
            'x'
        } else {
            *checks.get(id).unwrap_or(&' ')
        };
        out.push_str(&format!("### [{mark}] `{id}`\n\n- **Current catalog state:** {coverage}.\n<!-- user-notes:{id} -->\n{}\n<!-- /user-notes -->\n\n",notes.get(id).map(String::as_str).unwrap_or("No previous manual notes.")));
    }
    out.trim_end().to_string() + "\n"
}
pub fn generate(root: &Path, output: &Path, ledger: Option<&Path>) -> Result<(), String> {
    let doc: Value = serde_json::from_slice(
        &fs::read(root.join("resources/native-behavior-inventory.json"))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let overrides: Value = serde_json::from_slice(
        &fs::read(root.join("resources/native-work-plan-overrides.json"))
            .map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let old = match fs::read_to_string(output) {
        Ok(v) => v,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.to_string()),
    };
    let mut active = BTreeSet::new();
    if let Some(path) = ledger {
        for line in fs::read_to_string(path).map_err(|e| e.to_string())?.lines() {
            if let Some((ordinal, rest)) = line.split_once(". `")
                && ordinal.parse::<usize>().is_ok()
                && let Some((id, _)) = rest.split_once("` —")
            {
                active.insert(id.to_string());
            }
        }
    }
    let mut sources = Vec::new();
    for entry in fs::read_dir(root.join("src")).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().is_some_and(|v| v == "rs") {
            sources.push((
                format!("src/{}", path.file_name().unwrap().to_string_lossy()),
                fs::read_to_string(&path).map_err(|e| e.to_string())?,
            ));
        }
    }
    sources.sort();
    util::atomic_write(
        output,
        &render(
            doc["behaviors"].as_array().ok_or("Missing behaviors")?,
            &overrides,
            &old,
            &active,
            &sources,
        ),
    )?;
    println!("Wrote {}; manual progress preserved", output.display());
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn notes_checks_completed_history_and_commands_survive() {
        let rows = vec![
            json!({"id":"pending-fixture","coverage":"pending","categories":["safe"],"limits":"fixture"}),
            json!({"id":"completed-fixture","coverage":"implemented"}),
        ];
        let old = "### [X] `pending-fixture`\n<!-- user-notes:pending-fixture -->\nTürkçe ✓\n<!-- /user-notes -->\n### [x] `completed-fixture`\n<!-- user-notes:completed-fixture -->\nProof: prior successful checkpoint.\n<!-- /user-notes -->\n";
        let first = render(&rows, &json!({}), old, &BTreeSet::new(), &[]);
        assert!(first.contains("### [X] `pending-fixture`"));
        assert!(first.contains("Türkçe ✓"));
        assert!(first.contains("Proof: prior successful checkpoint."));
        assert!(first.contains("Completed or retired items"));
        assert_eq!(
            first,
            render(&rows, &json!({}), &first, &BTreeSet::new(), &[])
        );
        assert!(first.ends_with('\n') && !first.ends_with("\n\n"));
        assert!(
            first
                .lines()
                .find(|v| v.starts_with("CARGO_TARGET_DIR="))
                .unwrap()
                .ends_with(" \\")
        );
    }
}
