// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit, bounded software inventory ingestion and read-only remote collection.
use crate::{fingerprint::PackageEvidence, model::Workspace};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeSet,
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};
pub const MAX_PACKAGES: usize = 5000;
pub const MAX_BYTES: usize = 8 * 1024 * 1024;
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Inventory {
    pub task_id: String,
    pub host: String,
    pub port: u16,
    pub source: String,
    pub observed_at: u64,
    pub packages: Vec<PackageEvidence>,
    pub cpes: Vec<String>,
    pub skipped: usize,
    pub checks: Vec<crate::remote_inventory::Check>,
}
pub fn validate(i: &Inventory) -> Result<(), String> {
    if i.checks.len() > 12
        || i.checks.iter().any(|c| !c.valid())
        || i.packages.len() > MAX_PACKAGES
        || i.cpes.len() > MAX_PACKAGES
        || i.source.len() > 100
        || i.packages.iter().any(|p| {
            p.name.is_empty()
                || p.name.len() > 300
                || p.version.is_empty()
                || p.version.len() > 160
                || p.ecosystem.len() > 100
                || p.evidence.len() > 1000
                || p.debian_source.as_ref().is_some_and(|(name, version)| {
                    !p.ecosystem.starts_with("Debian:")
                        || name.is_empty()
                        || name.len() > 300
                        || version.is_empty()
                        || version.len() > 160
                        || [name, version].iter().any(|s| {
                            s.chars().any(char::is_whitespace) || s.chars().any(char::is_control)
                        })
                })
                || p.purl
                    .as_deref()
                    .is_some_and(|purl| !crate::detection::vex::valid_package_id(purl))
                || [&p.name, &p.version, &p.ecosystem]
                    .iter()
                    .any(|s| s.chars().any(char::is_control))
        })
        || i.cpes.iter().any(|c| !valid_cpe(c))
    {
        return Err("Invalid or oversized software inventory".into());
    }
    Ok(())
}
pub fn valid_cpe(c: &str) -> bool {
    let p: Vec<_> = c.split(':').collect();
    c.len() <= 1024
        && !c.contains('\\')
        && !c.chars().any(char::is_control)
        && p.len() == 13
        && p[0] == "cpe"
        && p[1] == "2.3"
        && ["a", "o", "h"].contains(&p[2])
        && p.iter().all(|s| !s.is_empty())
}
fn decode_purl(s: &str) -> Result<String, String> {
    if !s.is_ascii() {
        return Err("Package URL must use percent-encoded UTF-8".into());
    }
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut n = 0;
    while n < b.len() {
        if b[n] == b'%' {
            if n + 2 >= b.len() {
                return Err("Invalid package URL escape".into());
            }
            out.push(
                u8::from_str_radix(&s[n + 1..n + 3], 16)
                    .map_err(|_| "Invalid package URL escape")?,
            );
            n += 3;
        } else {
            out.push(b[n]);
            n += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "Invalid package URL UTF-8".into())
}
fn package(purl: &str, fallback: &str) -> Result<Option<PackageEvidence>, String> {
    let Some(rest) = purl.strip_prefix("pkg:") else {
        return Ok(None);
    };
    let rest = rest.split(['?', '#']).next().unwrap_or("");
    let Some((kind, name_version)) = rest.split_once('/') else {
        return Ok(None);
    };
    let (name, version) = name_version
        .rsplit_once('@')
        .unwrap_or((name_version, fallback));
    let ecosystem = match kind {
        "npm" => "npm",
        "pypi" => "PyPI",
        "maven" => "Maven",
        "golang" => "Go",
        "cargo" => "crates.io",
        "gem" => "RubyGems",
        "composer" => "Packagist",
        "nuget" => "NuGet",
        // These retain exact package URLs for VEX without guessing an OSV distribution.
        "apk" => "PURL:apk",
        "deb" => "PURL:deb",
        "rpm" => "PURL:rpm",
        _ => return Ok(None),
    };
    let name = decode_purl(name)?;
    let name = if kind == "maven" {
        name.replace('/', ":")
    } else {
        name
    };
    let version = decode_purl(version)?;
    if version.is_empty() {
        return Ok(None);
    }
    Ok(Some(PackageEvidence {
        ecosystem: ecosystem.into(),
        name,
        version,
        evidence: "Imported SBOM package URL; installed state is operator supplied".into(),
        debian_source: None,
        purl: crate::detection::vex::valid_package_id(purl).then(|| purl.to_owned()),
    }))
}
pub fn parse_sbom(root: &Value) -> Result<Inventory, String> {
    let (source, items, spdx) =
        if root.get("bomFormat").and_then(Value::as_str) == Some("CycloneDX") {
            (
                "cyclonedx",
                root.get("components")
                    .and_then(Value::as_array)
                    .ok_or("CycloneDX components array required")?,
                false,
            )
        } else if root
            .get("spdxVersion")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("SPDX-2."))
        {
            (
                "spdx",
                root.get("packages")
                    .and_then(Value::as_array)
                    .ok_or("SPDX packages array required")?,
                true,
            )
        } else {
            return Err("Expected CycloneDX JSON or SPDX 2.x JSON".into());
        };
    let mut i = Inventory {
        source: source.into(),
        observed_at: crate::store::now(),
        ..Default::default()
    };
    fn visit(
        items: &[Value],
        spdx: bool,
        depth: usize,
        count: &mut usize,
        i: &mut Inventory,
    ) -> Result<(), String> {
        if depth > 12 {
            return Err("SBOM component nesting exceeds 12 levels".into());
        }
        for item in items {
            *count += 1;
            if *count > MAX_PACKAGES {
                return Err("SBOM exceeds 5000 components".into());
            }
            let version = item
                .get(if spdx { "versionInfo" } else { "version" })
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut purls = Vec::new();
            if let Some(p) = item.get("purl").and_then(Value::as_str) {
                purls.push(p);
            }
            if let Some(refs) = item.get("externalRefs").and_then(Value::as_array) {
                for r in refs {
                    let ty = r.get("referenceType").and_then(Value::as_str).unwrap_or("");
                    let value = r
                        .get("referenceLocator")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    if ty == "purl" {
                        purls.push(value);
                    }
                    if ty.starts_with("cpe23") && valid_cpe(value) {
                        i.cpes.push(value.into());
                    }
                }
            }
            if let Some(c) = item.get("cpe").and_then(Value::as_str) {
                if !valid_cpe(c) {
                    return Err("Unsupported or invalid SBOM CPE 2.3".into());
                }
                i.cpes.push(c.into());
            }
            let before = i.packages.len();
            for purl in purls {
                if let Some(p) = package(purl, version)? {
                    i.packages.push(p);
                }
            }
            if i.packages.len() == before {
                i.skipped += 1;
            }
            if let Some(children) = item.get("components").and_then(Value::as_array) {
                visit(children, spdx, depth + 1, count, i)?;
            }
        }
        Ok(())
    }
    visit(items, spdx, 0, &mut 0, &mut i)?;
    let mut seen = BTreeSet::new();
    i.packages.retain(|p| {
        seen.insert((
            p.ecosystem.clone(),
            p.name.clone(),
            p.version.clone(),
            p.purl.clone(),
        ))
    });
    i.cpes.sort();
    i.cpes.dedup();
    validate(&i)?;
    if i.packages.is_empty() && i.cpes.is_empty() {
        return Err("SBOM has no supported versioned packages or CPEs".into());
    }
    Ok(i)
}
pub fn attach(
    w: &mut Workspace,
    mut i: Inventory,
    task: &str,
    host: &str,
    port: u16,
) -> Result<Value, String> {
    validate(&i)?;
    let t = w
        .tasks
        .iter_mut()
        .find(|t| t.id == task)
        .ok_or("Task not found")?;
    if ["queued", "running", "paused"].contains(&t.status.as_str()) {
        return Err("Stop this task before attaching inventory".into());
    }
    let service = t
        .assets
        .iter_mut()
        .find(|a| a.host == host)
        .and_then(|a| a.services.iter_mut().find(|s| s.port == port))
        .ok_or("Observed service not found")?;
    i.task_id = task.into();
    i.host = host.into();
    i.port = port;
    // Imported inventory replaces the prior operator inventory, preserving network observations.
    let old = w
        .detection
        .inventory
        .iter()
        .find(|old| old.task_id == task && old.host == host && old.port == port);
    if let Some(old) = old {
        service
            .fingerprint
            .packages
            .retain(|p| !old.packages.contains(p));
        for c in &old.cpes {
            service.fingerprint.inventory_cpes.retain(|x| x != c);
        }
    }
    service.fingerprint.packages.extend(i.packages.clone());
    service.fingerprint.inventory_cpes.extend(i.cpes.clone());
    service.fingerprint.inventory_checks = i.checks.clone();
    w.detection
        .inventory
        .retain(|old| !(old.task_id == task && old.host == host && old.port == port));
    if w.detection.inventory.len() >= 100 {
        return Err("Inventory attachment limit is 100 endpoints".into());
    }
    let result =
        json!({"ok":true,"packages":i.packages.len(),"cpes":i.cpes.len(),"skipped":i.skipped});
    w.detection.inventory.push(i);
    w.detection.evaluated_revision.clear();
    Ok(result)
}
/// Run one fixed subprocess, drain bounded output, kill/reap on timeout or excess output.
pub fn run_bounded(
    mut command: Command,
    input: Vec<u8>,
    seconds: u64,
    limit: usize,
) -> Result<Vec<u8>, String> {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "Required collector or HTTP client is unavailable")?;
    let mut stdin = child.stdin.take().ok_or("Process input unavailable")?;
    let writer = thread::spawn(move || stdin.write_all(&input));
    let stdout = child.stdout.take().ok_or("Process output unavailable")?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map(|_| bytes)
    });
    let start = Instant::now();
    let result = loop {
        if start.elapsed() > Duration::from_secs(seconds) {
            break Err("Operation timed out".to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) => thread::sleep(Duration::from_millis(20)),
            Err(_) => break Err("Could not monitor operation".into()),
        }
    };
    // Clients can leave descendants holding stdout/stdin after their parent exits.
    // Stop the isolated group before joining pipe workers, including on successful exit.
    #[cfg(unix)]
    unsafe {
        unsafe extern "C" {
            fn kill(pid: i32, signal: i32) -> i32;
        }
        kill(-(child.id() as i32), 9);
    }
    let _ = child.kill();
    let _ = child.wait();
    let written = writer.join().map_err(|_| "Process input worker failed")?;
    let output = reader
        .join()
        .map_err(|_| "Process output worker failed")?
        .map_err(|_| "Process output failed")?;
    let status = result?;
    if output.len() > limit {
        return Err("Operation output exceeded its limit".into());
    }
    if !status.success() {
        return Err("Operation failed; check authentication, trust and client availability".into());
    }
    written.map_err(|_| "Process input failed")?;
    Ok(output)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sbom_formats_and_namespaces() {
        let i=parse_sbom(&json!({"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/%40scope/name@1.2.3"},{"purl":"pkg:maven/org.example/lib@2"}]})).unwrap();
        assert_eq!(i.packages[0].name, "@scope/name");
        assert_eq!(i.packages[1].name, "org.example:lib");
        let i=parse_sbom(&json!({"spdxVersion":"SPDX-2.3","packages":[{"versionInfo":"1.0","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:pypi/django"}]}]})).unwrap();
        assert_eq!(i.packages[0].ecosystem, "PyPI");
    }
    #[test]
    fn invalid_and_unversioned_packages_are_not_claimed() {
        assert!(
            parse_sbom(&json!({"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/a"}]}))
                .is_err()
        );
        assert!(
            parse_sbom(&json!({"bomFormat":"CycloneDX","components":[{"purl":"pkg:npm/a@%xx"}]}))
                .is_err()
        );
    }
    #[test]
    fn subprocess_descendants_cannot_hold_pipes_after_the_parent_exits() {
        let start = Instant::now();
        let mut c = Command::new("sh");
        c.args(["-c", "sleep 2 & exit 0"]);
        run_bounded(c, vec![], 1, 100).unwrap();
        assert!(
            start.elapsed() < Duration::from_millis(1500),
            "Descendant kept the completed collector pipe open beyond its budget"
        );
    }
    #[test]
    fn subprocess_timeout_and_denial_do_not_retain_diagnostics() {
        let mut c = Command::new("sleep");
        c.arg("2");
        assert_eq!(
            run_bounded(c, vec![], 0, 100).unwrap_err(),
            "Operation timed out"
        );
        let mut c = Command::new("sh");
        c.args(["-c", "printf sensitive-diagnostic >&2; exit 1"]);
        let error = run_bounded(c, vec![], 1, 100).unwrap_err();
        assert!(!error.contains("sensitive-diagnostic"));
        assert!(error.contains("authentication"));
    }
    #[test]
    fn subprocess_output_is_bounded() {
        let mut c = Command::new("printf");
        c.arg("abcdef");
        assert!(run_bounded(c, vec![], 1, 2).is_err());
    }
}
