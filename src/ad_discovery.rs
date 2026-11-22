// SPDX-License-Identifier: AGPL-3.0-only
//! Durable subnet discovery through the existing scanner, followed by bounded AD batches.
use crate::{
    ad::{Controller, Request},
    model::NewTask,
    scanner::SharedStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
pub const DEFAULT_PORTS: &str = crate::safe_scan::DEFAULT_PORTS;
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Job {
    pub task_id: String,
    pub status: String,
    pub scope: String,
    pub exclusions: String,
    pub controllers: Vec<Controller>,
    pub processed: usize,
    pub source_finished_at: Option<u64>,
    pub report_id: String,
    pub error: Option<String>,
}
pub fn validate_jobs(w: &crate::model::Workspace) -> Result<(), String> {
    if w.ad_discoveries.len() > 10 {
        return Err("AD discovery queue exceeds 10 jobs".into());
    }
    for (id, job) in &w.ad_discoveries {
        let task = w
            .tasks
            .iter()
            .find(|t| &t.id == id)
            .ok_or("AD job source task is missing")?;
        if &job.task_id != id
            || job.scope != task.targets
            || job.exclusions != task.exclusions
            || job.controllers.len() > 4096
            || job.processed > job.controllers.len()
        {
            return Err("Invalid AD discovery source or progress".into());
        }
        let allow = crate::targets::NetworkScope::new(&job.scope)?;
        let deny = crate::targets::NetworkScope::new(&job.exclusions)?;
        if job.controllers.iter().any(|c| {
            !allow.contains(&c.address.to_string()) || deny.contains(&c.address.to_string())
        }) {
            return Err("AD job controller exceeds its source scope".into());
        }
    }
    Ok(())
}
pub fn validate_new(r: &NewTask) -> Result<(), String> {
    let ips = crate::targets::expand_with_exclusions(&r.targets, &r.exclusions)?;
    if ips.is_empty()
        || ips.len() > 4096
        || ips.iter().any(|ip| ip.parse::<std::net::IpAddr>().is_err())
    {
        return Err("AD subnet discovery accepts at most 4096 literal IP targets after exclusions; split larger scopes into separate tasks".into());
    }
    if !r.advanced.tcp || r.advanced.host_liveness {
        return Err("AD follow-up requires TCP discovery without host-liveness filtering so every scoped IP is considered".into());
    }
    Ok(())
}
pub fn create(store: &SharedStore, body: &[u8]) -> Result<Value, String> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        authorized: bool,
        targets: String,
        #[serde(default)]
        name: String,
        #[serde(default)]
        exclusions: String,
        #[serde(default)]
        ports: String,
    }
    if body.len() > 16384 {
        return Err("AD discovery request exceeds 16 KiB".into());
    }
    let r: Input = serde_json::from_slice(body).map_err(|_| "Invalid AD discovery request")?;
    if !r.authorized {
        return Err("Explicit authorization is required for subnet discovery".into());
    }
    let ports = if r.ports.trim().is_empty() {
        DEFAULT_PORTS.into()
    } else {
        r.ports
    };
    let name = if r.name.trim().is_empty() {
        "AD and network discovery"
    } else {
        r.name.trim()
    };
    let request = json!({"name":name,"targets":r.targets,"exclusions":r.exclusions,"ports":ports,"nuclei":false,"assessments":true,"ad_discovery":true,"safe_discovery":{},"advanced":{"tcp":true,"host_liveness":false,"icmp_ping":false,"udp":false,"mdns":false,"upnp":false,"llmnr":false,"netbios":false,"extended_checks":false}});
    crate::api::dispatch(
        store,
        "POST",
        "/api/tasks",
        &serde_json::to_vec(&request).map_err(|e| e.to_string())?,
    )
}
fn merge_report(existing: &mut crate::ad::Report, batch: crate::ad::Report, limit: usize) {
    for domain in &batch.domains {
        if !existing.domains.contains(domain) {
            existing.domains.push(domain.clone());
        }
    }
    let old = existing
        .controllers
        .iter()
        .map(|c| c.address.clone())
        .collect::<BTreeSet<_>>();
    existing.omitted_findings = existing
        .omitted_findings
        .saturating_add(batch.omitted_findings);
    for finding in batch
        .findings
        .into_iter()
        .filter(|f| !old.contains(&f.controller))
    {
        if existing.findings.len() < limit {
            existing.findings.push(finding);
        } else {
            existing.omitted_findings = existing.omitted_findings.saturating_add(1);
            existing.truncated = true;
        }
    }
    existing.controllers.extend(
        batch
            .controllers
            .into_iter()
            .filter(|c| !old.contains(&c.address)),
    );
    existing.truncated |= batch.truncated;
}

pub fn pending(store: &SharedStore) -> Result<(), String> {
    let next = {
        let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
        if db.is_shutting_down() || db.has_active_scan() || db.nuclei.running() {
            return Ok(());
        }
        let failed_sources = db
            .workspace
            .tasks
            .iter()
            .filter(|t| ["failed", "stopped", "interrupted"].contains(&t.status.as_str()))
            .filter_map(|t| {
                db.workspace
                    .ad_discoveries
                    .get(&t.id)
                    .filter(|j| j.status != "failed" && j.status != "completed")
                    .map(|_| (t.id.clone(), t.finished_at))
            })
            .collect::<Vec<_>>();
        if !failed_sources.is_empty() {
            db.change(|db| { for (id,finished) in failed_sources { let job=db.workspace.ad_discoveries.get_mut(&id).ok_or("AD job removed")?;job.status="failed".into();job.source_finished_at=finished;job.error=Some("Source scan did not complete; AD follow-up was not assessed. Rerun the source task to retry.".into()); } Ok(()) })?;
        }
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| {
                task.status == "completed"
                    && db.workspace.ad_discoveries.get(&task.id).is_some_and(|j| {
                        j.status != "stopped"
                            && (!matches!(j.status.as_str(), "completed" | "failed")
                                || j.source_finished_at != task.finished_at)
                    })
            })
            .cloned();
        let Some(task) = task else { return Ok(()) };
        if db.workspace.assurance.policy.enabled {
            if db
                .workspace
                .ad_discoveries
                .get(&task.id)
                .is_some_and(|j| j.status != "blocked_policy")
            {
                db.change(|db|{let job=db.workspace.ad_discoveries.get_mut(&task.id).ok_or("AD job removed")?;job.status="blocked_policy".into();job.error=Some("Central enforced policy blocks the AD follow-up; native safe service observations remain available".into());Ok(())})?;
            }
            return Ok(());
        }
        db.change(|db| {
            let job = db
                .workspace
                .ad_discoveries
                .get_mut(&task.id)
                .ok_or("AD discovery job removed")?;
            if job.source_finished_at != task.finished_at || job.status == "waiting_scan" {
                let allowed = crate::targets::NetworkScope::new(&job.scope)?;
                let denied = crate::targets::NetworkScope::new(&job.exclusions)?;
                let mut seen = BTreeSet::new();
                job.controllers = task
                    .assets
                    .iter()
                    .filter_map(|a| {
                        let address = a.host.parse::<std::net::IpAddr>().ok()?;
                        let candidate = a
                            .services
                            .iter()
                            .any(|s| [389, 636, 3268, 3269].contains(&s.port))
                            || (a.services.iter().any(|s| s.port == 88)
                                && a.services.iter().any(|s| s.port == 445));
                        (candidate
                            && allowed.contains(&a.host)
                            && !denied.contains(&a.host)
                            && seen.insert(address))
                        .then_some(Controller {
                            address,
                            hostname: String::new(),
                        })
                    })
                    .collect();
                job.processed = 0;
                job.source_finished_at = task.finished_at;
                job.report_id = crate::operations::id("ad-subnet");
                job.error = None;
            }
            job.status = "queued".into();
            Ok(())
        })?;
        db.workspace.ad_discoveries.get(&task.id).cloned().unwrap()
    };
    let batch = next
        .controllers
        .iter()
        .skip(next.processed)
        .take(8)
        .cloned()
        .collect::<Vec<_>>();
    if batch.is_empty() {
        let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
        return db.change(|db|{let job=db.workspace.ad_discoveries.get_mut(&next.task_id).ok_or("AD job removed")?;job.status="completed".into();if next.controllers.is_empty(){job.error=Some("No LDAP/LDAPS or combined Kerberos/SMB candidates were observed on the selected ports; unresponsive or unscanned services remain unknown".into());}Ok(())});
    }
    let _busy = crate::detection_api::begin(store)?;
    {
        let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
        db.change(|db| {
            let job = db
                .workspace
                .ad_discoveries
                .get_mut(&next.task_id)
                .ok_or("AD job removed")?;
            if job.status == "stopped" || job.report_id != next.report_id {
                return Err("AD follow-up stopped".into());
            }
            job.status = "running".into();
            Ok(())
        })?;
        db.active_tasks.insert(next.task_id.clone());
    }
    let request = Request {
        authorized: true,
        domains: vec![],
        controllers: batch.clone(),
        dns_server: None,
        allowed_networks: next.scope.clone(),
        username: String::new(),
        password: String::new(),
        ca_certificate: String::new(),
        directory_inventory: false,
        allow_ntlm_fallback: false,
        named_inventory: false,
        healthcheck: false,
    };
    let result =
        crate::ad::assess_tracked(request, &mut crate::ad_transport::Native::new(), |_, _| {
            let db = store.lock().map_err(|_| "Workspace lock failed")?;
            if db
                .workspace
                .ad_discoveries
                .get(&next.task_id)
                .is_some_and(|job| job.status == "running")
                && !db.is_shutting_down()
            {
                Ok(())
            } else {
                Err("AD follow-up stopped".into())
            }
        });
    let mut db = store.lock().map_err(|_| "Workspace lock failed")?;
    db.active_tasks.remove(&next.task_id);
    if db
        .workspace
        .ad_discoveries
        .get(&next.task_id)
        .is_none_or(|job| job.status != "running")
    {
        return Ok(());
    }
    db.change(|db| {
        match result {
            Ok(mut report) => {
                // A single durable report holds every batch; history eviction cannot discard early DCs.
                let existing = db
                    .workspace
                    .ad_reports
                    .iter_mut()
                    .find(|r| r.id == next.report_id);
                if let Some(existing) = existing {
                    merge_report(existing, report, crate::ad::MAX_FINDINGS);
                } else {
                    report.id = next.report_id.clone();
                    report.task_id = next.task_id.clone();
                    report.name = db
                        .workspace
                        .tasks
                        .iter()
                        .find(|task| task.id == next.task_id)
                        .map(|task| task.name.clone())
                        .unwrap_or_default();
                    if report.findings.len() > crate::ad::MAX_FINDINGS {
                        report.omitted_findings = report.findings.len() - crate::ad::MAX_FINDINGS;
                        report.findings.truncate(crate::ad::MAX_FINDINGS);
                        report.truncated = true;
                    }
                    if db.workspace.ad_reports.len() >= 10 {
                        let protected = db
                            .workspace
                            .ad_discoveries
                            .values()
                            .filter(|j| j.status != "completed")
                            .map(|j| j.report_id.clone())
                            .collect::<BTreeSet<_>>();
                        if let Some(index) = db
                            .workspace
                            .ad_reports
                            .iter()
                            .position(|r| !protected.contains(&r.id))
                        {
                            db.workspace.ad_reports.remove(index);
                        } else {
                            return Err("AD report history is full of active discoveries".into());
                        }
                    }
                    db.workspace.ad_reports.push(report);
                }
                let job = db
                    .workspace
                    .ad_discoveries
                    .get_mut(&next.task_id)
                    .ok_or("AD job removed")?;
                // The full batch is accounted for; omitted DCs remain explicit incomplete outcomes.
                job.processed = (job.processed + batch.len()).min(job.controllers.len());
                job.status = if job.processed == job.controllers.len() {
                    "completed"
                } else {
                    "queued"
                }
                .into();
                job.error = None;
            }
            Err(error) => {
                let job = db
                    .workspace
                    .ad_discoveries
                    .get_mut(&next.task_id)
                    .ok_or("AD job removed")?;
                job.status = "failed".into();
                job.error = Some(error);
            }
        }
        Ok(())
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    #[ignore = "Requires CUMO_AD_LAB_TARGET pointing to an explicitly authorized lab DC"]
    fn live_lab_discovery_reaches_a_durable_ad_report() {
        use std::{
            sync::{Arc, Mutex},
            time::{Duration, Instant},
        };
        let target = std::env::var("CUMO_AD_LAB_TARGET").expect("Set an authorized DC IP");
        target
            .parse::<std::net::IpAddr>()
            .expect("Use one literal lab IP");
        let path = std::env::temp_dir().join(crate::operations::id("cumo-ad-live"));
        let store = Arc::new(Mutex::new(crate::store::Store::open(&path).unwrap()));
        let response = create(
            &store,
            &serde_json::to_vec(&json!({
                "authorized": true, "targets": target, "ports": "53,88,389,445,636,3268,3269"
            }))
            .unwrap(),
        )
        .unwrap();
        let id = response["id"].as_str().unwrap();
        crate::scanner::start_scheduler(store.clone());
        let start = Instant::now();
        loop {
            let status = store.lock().unwrap().workspace.tasks[0].status.clone();
            if status == "completed" {
                break;
            }
            assert!(
                !["failed", "stopped"].contains(&status.as_str()),
                "Source scan {status}"
            );
            assert!(
                start.elapsed() < Duration::from_secs(90),
                "Source scan timed out: {status}"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        pending(&store).unwrap();
        let db = store.lock().unwrap();
        let job = &db.workspace.ad_discoveries[id];
        assert_eq!(job.status, "completed");
        assert_eq!(job.processed, 1);
        let report = db
            .workspace
            .ad_reports
            .iter()
            .find(|r| r.id == job.report_id)
            .unwrap();
        assert_eq!(report.controllers.len(), 1);
        let dc = &report.controllers[0];
        assert_eq!(dc.address, target);
        assert_eq!(dc.directory_type, "active_directory");
        assert!(!dc.domain.is_empty());
        assert!(report.domains.contains(&dc.domain));
        assert_eq!(dc.checks.len(), crate::ad::QUERIES.len());
        assert!(dc.services.contains_key("directory_synchronized"));
        assert!(dc.services.contains_key("global_catalog_ready"));
        let domain = dc.domain.clone();
        println!(
            "Lab discovery: {} / {} / {}; services: {:?}; workspace: {}",
            dc.address,
            dc.hostname,
            dc.domain,
            dc.services,
            path.display()
        );
        db.request_shutdown();
        drop(db);
        let shutdown = Instant::now();
        while Arc::strong_count(&store) > 1 {
            assert!(
                shutdown.elapsed() < Duration::from_secs(5),
                "Scan worker did not stop"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        drop(store);
        let reopened = crate::store::Store::open(&path).unwrap();
        assert_eq!(reopened.workspace.ad_reports.len(), 1);
        let gc_root = crate::ad::Transport::root_dse_at(
            &mut crate::ad_transport::Native::new(),
            &Controller {
                address: target.parse().unwrap(),
                hostname: String::new(),
            },
            3268,
        )
        .unwrap();
        assert_eq!(gc_root.code, 0);
        assert!(gc_root.complete);
        assert!(
            crate::ad::safe_root(&gc_root)
                .get("supportedcapabilities")
                .is_some_and(|values| values.iter().any(|v| v == "1.2.840.113556.1.4.800"))
        );
        println!("Global Catalog RootDSE also confirmed the DC on TCP/3268");
        let dns_report = crate::ad::assess(
            Request {
                authorized: true,
                domains: vec![domain.to_ascii_uppercase()],
                controllers: vec![],
                dns_server: Some(target.parse().unwrap()),
                allowed_networks: target.clone(),
                username: String::new(),
                password: String::new(),
                ca_certificate: String::new(),
                directory_inventory: false,
                allow_ntlm_fallback: false,
                named_inventory: false,
                healthcheck: false,
            },
            &mut crate::ad_transport::Native::new(),
        )
        .unwrap();
        assert!(
            dns_report.controllers.iter().any(|dc| dc.address == target
                && dc.domain == domain
                && dc.directory_type == "active_directory"),
            "DNS SRV discovery did not find the authorized DC"
        );
        println!("DNS SRV discovery also confirmed {domain}");
    }
    #[test]
    fn aggregate_ad_report_caps_rows_without_losing_controller_inventory() {
        let finding:crate::ad::Finding=serde_json::from_value(json!({"check_id":"fixture","title":"Fixture","description":"","severity":"info","severity_reason":"","domain":"","controller":"192.0.2.1","affected_object":"controller","evidence":"","readonly_check":"","impact":"","remediation":"","status":"not_assessed"})).unwrap();
        let mut report = crate::ad::Report {
            domains: vec!["example.test".into()],
            controllers: vec![crate::ad::DcReport {
                address: "192.0.2.1".into(),
                ..Default::default()
            }],
            findings: vec![finding.clone()],
            ..Default::default()
        };
        let mut new = finding.clone();
        new.controller = "192.0.2.2".into();
        let batch = crate::ad::Report {
            domains: vec!["example.test".into(), "child.example.test".into()],
            controllers: vec![
                crate::ad::DcReport {
                    address: "192.0.2.1".into(),
                    ..Default::default()
                },
                crate::ad::DcReport {
                    address: "192.0.2.2".into(),
                    ..Default::default()
                },
            ],
            findings: vec![finding, new.clone(), new],
            ..Default::default()
        };
        merge_report(&mut report, batch, 2);
        assert_eq!(report.findings.len(), 2);
        assert_eq!(report.controllers.len(), 2);
        assert_eq!(report.omitted_findings, 1);
        assert!(report.truncated);
        assert_eq!(report.domains, vec!["example.test", "child.example.test"]);
    }
    #[test]
    fn standard_scan_can_add_ad_followup_and_failed_sources_finish_without_network() {
        use std::sync::{Arc, Mutex};
        let path = std::env::temp_dir().join(crate::operations::id("cumo-normal-ad"));
        let store = Arc::new(Mutex::new(crate::store::Store::open(&path).unwrap()));
        let body = json!({"name":"Standard scan with AD","targets":"192.0.2.0/30","ports":"88,389,445,636","nuclei":true,"ad_discovery":true,"advanced":{"tcp":true,"host_liveness":false},"audit":{"enabled":true,"usernames":["fixture"],"passwords":["fixture-transient-value"]}});
        let result = crate::api::dispatch(
            &store,
            "POST",
            "/api/tasks",
            &serde_json::to_vec(&body).unwrap(),
        )
        .unwrap();
        let id = result["id"].as_str().unwrap();
        {
            let mut db = store.lock().unwrap();
            let t = &mut db.workspace.tasks[0];
            assert!(t.nuclei.is_some());
            assert!(t.safe_discovery.is_none());
            assert!(t.audit.enabled);
            t.status = "failed".into();
            t.audit.passwords.clear();
            assert!(
                !serde_json::to_string(&db.workspace.ad_discoveries)
                    .unwrap()
                    .contains("fixture-transient-value")
            );
        }
        pending(&store).unwrap();
        let mut db = store.lock().unwrap();
        assert_eq!(db.workspace.ad_discoveries[id].status, "failed");
        assert!(
            db.workspace.ad_discoveries[id]
                .error
                .as_ref()
                .unwrap()
                .contains("did not complete")
        );
        db.workspace.tasks[0].audit.enabled = false;
        drop(db);
        crate::api::dispatch(&store, "POST", &format!("/api/tasks/{id}/rerun"), b"{}").unwrap();
        let mut db = store.lock().unwrap();
        assert_eq!(db.workspace.ad_discoveries[id].status, "waiting_scan");
        assert_eq!(db.workspace.ad_discoveries[id].source_finished_at, None);
        db.workspace
            .ad_discoveries
            .get_mut(id)
            .unwrap()
            .controllers
            .push(Controller {
                address: "198.51.100.99".parse().unwrap(),
                hostname: String::new(),
            });
        assert!(validate_jobs(&db.workspace).is_err());
    }
    #[test]
    fn subnet_profiles_are_bounded_and_do_not_filter_hosts_on_icmp() {
        let mut r:NewTask=serde_json::from_value(json!({"name":"fixture","targets":"192.0.2.0/24","ports":DEFAULT_PORTS,"nuclei":false,"ad_discovery":true,"safe_discovery":{},"advanced":{"host_liveness":false,"extended_checks":false}})).unwrap();
        assert!(validate_new(&r).is_ok());
        r.targets = "192.0.0.0/16".into();
        assert!(validate_new(&r).is_err());
        r.targets = "example.test".into();
        assert!(validate_new(&r).is_err());
    }
}
