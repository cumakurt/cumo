// SPDX-License-Identifier: AGPL-3.0-only
//! Verify remediation against retained evidence without starting network work.
use super::{Case, Verification, event, finding_key, id};
use crate::model::{Service, Task, Workspace};
use crate::store::now;
use crate::vulnerability::Matcher;
use serde_json::{Value, json};
use std::net::IpAddr;

fn tcp_service<'a>(task: &'a Task, case: &Case) -> Option<&'a Service> {
    task.assets
        .iter()
        .find(|asset| asset.host == case.host)?
        .services
        .iter()
        .find(|service| service.port == case.port && service.protocol.eq_ignore_ascii_case("tcp"))
}

fn endpoint_outcome(
    w: &Workspace,
    task: &Task,
    case: &Case,
    address: IpAddr,
    matcher: &Matcher,
    recorded_at: u64,
    verified_at: u64,
) -> (&'static str, String) {
    let service = tcp_service(task, case);
    if let Matcher::Port { ports } = matcher
        && ports.contains(&case.port)
    {
        let outcome = w
            .assurance
            .coverage
            .get(&task.id)
            .filter(|run| run.finished_at >= recorded_at)
            .and_then(|run| run.hosts.get(&case.host))
            .filter(|host| host.address.parse::<IpAddr>() == Ok(address));
        if service.is_some() || outcome.is_some_and(|host| host.responded.contains(&case.port)) {
            return (
                "matched",
                "The same TCP endpoint accepted a connection.".into(),
            );
        }
        if let Some(host) = outcome
            && host.refused.contains(&case.port)
            && !host.silent.contains(&case.port)
            && !host.errors.contains(&case.port)
        {
            return (
                "fixed",
                "The TCP connection was explicitly refused at the recorded address and port."
                    .into(),
            );
        }
        return (
            "inconclusive",
            "No explicit TCP refusal from the same address and port was recorded.".into(),
        );
    }
    if matches!(matcher, Matcher::TlsCertificateExpired)
        && let Some(certificate) = service
            .filter(|service| {
                service
                    .fingerprint
                    .resolved_address
                    .as_deref()
                    .and_then(|ip| ip.parse().ok())
                    == Some(address)
            })
            .and_then(|service| service.fingerprint.certificate.as_ref())
        && certificate.sha256.len() == 64
        && certificate
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
        && let (Some(from), Some(until)) = (certificate.not_before, certificate.not_after)
        && let (Ok(observed), Ok(reviewed)) =
            (i64::try_from(recorded_at), i64::try_from(verified_at))
    {
        let evidence = format!(
            "Recorded certificate SHA-256 {} · notBefore {from} · notAfter {until} (Unix timestamps)",
            certificate.sha256
        );
        if from <= observed && reviewed < until {
            return ("fixed", evidence);
        }
        if until < observed {
            return ("matched", evidence);
        }
    }
    (
        "inconclusive",
        "The new scan lacks sufficient comparable evidence for this rule.".into(),
    )
}

pub(super) fn verify(w: &mut Workspace, value: &Value) -> Result<Value, String> {
    let key = value["key"].as_str().ok_or("Missing case key")?;
    let task_id = value["task_id"]
        .as_str()
        .ok_or("Choose a verification scan")?;
    let note = value["note"].as_str().unwrap_or("").trim();
    if note.is_empty() || note.len() > 2000 || note.contains('\0') {
        return Err("Enter a change description of 1–2,000 bytes".into());
    }
    let case = w.operations.cases.get(key).ok_or("Case not found")?;
    let source = w
        .tasks
        .iter()
        .find(|task| task.id == case.task_id)
        .ok_or("Source scan is no longer available")?;
    let finding = source
        .findings
        .iter()
        .find(|finding| finding_key(finding) == key)
        .ok_or("Source finding is no longer available")?;
    let rule = crate::vulnerability::catalog().iter().find(|rule| rule.id == finding.rule_id)
        .filter(|rule| matches!(rule.matcher, Matcher::Port { .. } | Matcher::TlsCertificateExpired))
        .ok_or("Recorded verification supports built-in TCP exposure and expired TLS certificate cases")?;
    if finding.finding_type != "exposure_observation"
        || tcp_service(source, case).is_none()
        || matches!(&rule.matcher, Matcher::Port { ports } if !ports.contains(&case.port))
    {
        return Err("The source finding has no comparable TCP service observation".into());
    }
    let address = case
        .host
        .parse::<IpAddr>()
        .map_err(|_| "Recorded verification requires the original literal IP address")?;
    let current = w
        .tasks
        .iter()
        .find(|task| task.id == task_id && task.status == "completed")
        .ok_or("Choose a completed local scan")?;
    let time = now();
    let observed = current
        .finished_at
        .filter(|stamp| *stamp > case.last_seen && *stamp <= time)
        .ok_or("Choose a scan completed after the last recorded finding")?;
    if current.created_at < case.last_seen || current.id == source.id {
        return Err("The verification scan must start after the finding was recorded".into());
    }
    if let Some(existing) =
        w.operations.verifications.iter().find(|entry| {
            entry.case_key == key && entry.evidence_task_id.as_deref() == Some(task_id)
        })
    {
        return Ok(json!({"id":existing.id,"status":existing.status}));
    }
    if !matches!(case.state.as_str(), "open" | "reviewed") {
        return Err("Recorded verification requires an open or reviewed case".into());
    }
    let (mut status, mut evidence) =
        endpoint_outcome(w, current, case, address, &rule.matcher, observed, time);
    if status == "fixed"
        && w.tasks.iter().any(|task| {
            let stamp = task.finished_at.unwrap_or(task.created_at);
            if stamp < observed {
                return false;
            }
            let finding_present = task
                .findings
                .iter()
                .any(|f| f.host == case.host && f.port == case.port && f.rule_id == rule.id);
            finding_present
                || (task.id != current.id
                    && endpoint_outcome(w, task, case, address, &rule.matcher, stamp, time).0
                        == "matched")
        })
    {
        status = "matched";
        evidence =
            "The same issue was recorded in the selected scan or a subsequent observation.".into();
    }
    let entry = Verification {
        id: id("recorded-verification"),
        case_key: key.into(),
        task_id: source.id.clone(),
        finding_id: finding.id.clone(),
        host: case.host.clone(),
        port: case.port,
        rule_id: rule.id.clone(),
        status: status.into(),
        requested_at: time,
        finished_at: time,
        previous_evidence: finding.evidence.chars().take(2000).collect(),
        current_evidence: evidence,
        evidence_task_id: Some(current.id.clone()),
        change_note: note.into(),
        ..Default::default()
    };
    let case = w.operations.cases.get_mut(key).ok_or("Case not found")?;
    event(
        &mut case.history,
        status,
        &format!("Recorded verification {} · {note}", entry.id),
        time,
    );
    if status == "fixed" {
        case.state = "resolved".into();
        case.verified_through = observed;
        for finding in w.tasks.iter_mut().flat_map(|task| &mut task.findings) {
            if finding_key(finding) == key {
                finding.status = "resolved".into();
                finding.record_recheck(time, format!("Recorded fix verified by {}", entry.id));
            }
        }
    }
    let reply = json!({"id":entry.id,"status":entry.status});
    w.operations.verifications.insert(0, entry);
    w.operations.verifications.truncate(500);
    Ok(reply)
}
