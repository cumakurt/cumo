// SPDX-License-Identifier: AGPL-3.0-only
//! Self-contained assessment report. Passwords and dictionary rows are never included.
use crate::{model::Task, scanner::SharedStore, store::Store};

pub fn html_report(store: &SharedStore, path: &str) -> Result<String, String> {
    let db = store
        .lock()
        .map_err(|_| "Workspace lock failed".to_string())?;
    render_html(&db, path)
}

pub fn pdf_report(store: &SharedStore, path: &str) -> Result<Vec<u8>, String> {
    let html = html_report(store, path)?;
    let bytes = crate::chromium::render_pdf(&html)?;
    if !bytes.starts_with(b"%PDF") {
        return Err("PDF output was not a valid document.".into());
    }
    Ok(bytes)
}

fn report_template(path: &str) -> &'static str {
    let Some(query) = path.split_once('?').map(|(_, query)| query) else {
        return "technical";
    };
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key == "template" {
            return match value {
                "executive" => "executive",
                "remediation" => "remediation",
                "technical" => "technical",
                _ => "technical",
            };
        }
    }
    "technical"
}

fn render_html(db: &Store, path: &str) -> Result<String, String> {
    let tasks = selected_tasks(db, path)?;
    let template = report_template(path);
    let mut document = String::new();
    document.push_str(STYLE);
    document.push_str(&cover(db, &tasks));
    document.push_str(&summary(db, &tasks));
    if template != "executive" {
        document.push_str(&method(&tasks));
    }
    if template == "remediation" {
        document.push_str(&remediation_chapter(&tasks));
    } else {
        for task in &tasks {
            document.push_str(&task_section(db, task));
        }
        if template == "technical" {
            let scoped = !task_ids(path)?.is_empty();
            document.push_str(&activity(db, scoped.then_some(tasks.as_slice())));
        }
    }
    document.push_str("<section class=\"chapter\"><h2>Limitations</h2><ul><li>UDP discovery is opt-in; silence means unknown, not open. ICMP silence does not establish a down host. OS/edge signatures are unverified service claims. Cumo FID v1 groups features rather than establishing product identity.</li><li>A conventional port name is not proof of the service.</li><li>Exposure findings are observations. They are not confirmed vulnerabilities or exploit results.</li><li>Credential results retain the username and password-list index only. Password values and dictionary rows are omitted.</li><li>Screenshots show the captured page at scan time. A missing image is reported with its capture error.</li></ul></section></body></html>");
    Ok(document)
}

fn remediation_chapter(tasks: &[&Task]) -> String {
    let mut rows = String::new();
    for task in tasks {
        for finding in &task.findings {
            rows.push_str(&format!(
                "<tr><td>{}</td><td class=\"mono\">{}:{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(&finding.severity),
                esc(&finding.host),
                finding.port,
                esc(&finding.title),
                esc(&finding.status),
                esc(&finding.evidence),
                esc(&finding.recommendation)
            ));
        }
    }
    format!(
        "<section class=\"chapter\"><h2>Remediation plan</h2><p>Findings selected for operator follow-up. Passwords are never included.</p><table><thead><tr><th>Severity</th><th>Endpoint</th><th>Finding</th><th>Status</th><th>Evidence</th><th>Recommended action</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

fn selected_tasks<'a>(db: &'a Store, path: &str) -> Result<Vec<&'a Task>, String> {
    let ids = task_ids(path)?;
    if ids.is_empty() {
        return Ok(db.workspace.tasks.iter().collect());
    }
    let mut tasks = Vec::new();
    for id in ids {
        let task = db
            .workspace
            .tasks
            .iter()
            .find(|task| task.id == id)
            .ok_or_else(|| "Task not found".to_string())?;
        tasks.push(task);
    }
    Ok(tasks)
}

fn task_ids(path: &str) -> Result<Vec<String>, String> {
    let Some(query) = path.split_once('?').map(|(_, query)| query) else {
        return Ok(Vec::new());
    };
    let mut ids = Vec::new();
    for pair in query.split('&') {
        let Some((key, value)) = pair.split_once('=') else {
            continue;
        };
        if key != "tasks" {
            continue;
        }
        let value = percent_decode(value)?;
        if value.is_empty() {
            return Err("Select at least one task".into());
        }
        for id in value.split(',') {
            if id.is_empty()
                || id.len() > 80
                || !id.chars().all(|character| {
                    character.is_ascii_alphanumeric() || character == '-' || character == '_'
                })
            {
                return Err("Task selection is invalid".into());
            }
            if !ids.iter().any(|selected| selected == id) {
                ids.push(id.to_owned());
            }
        }
    }
    if ids.len() > 200 {
        return Err("Select at most 200 tasks".into());
    }
    Ok(ids)
}

fn percent_decode(value: &str) -> Result<String, String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[index + 1..index + 3])
                .map_err(|_| "Task selection is invalid".to_string())?;
            decoded.push(
                u8::from_str_radix(hex, 16).map_err(|_| "Task selection is invalid".to_string())?,
            );
            index += 3;
        } else if bytes[index] == b'+' {
            decoded.push(b' ');
            index += 1;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| "Task selection is invalid".into())
}

fn cover(db: &Store, tasks: &[&Task]) -> String {
    let settings = &db.workspace.settings;
    let heading = if settings.report_cover_title.trim().is_empty() {
        "Network assessment report".to_owned()
    } else {
        esc(settings.report_cover_title.trim())
    };
    let title = if tasks.len() == 1 {
        esc(&tasks[0].name)
    } else {
        format!("{} assessment tasks", tasks.len())
    };
    let blurb = if settings.report_cover_blurb.trim().is_empty() {
        "This document records discovery scope, open services, identification evidence, exposure observations, credential-audit outcomes and captured web interfaces.".to_owned()
    } else {
        esc(settings.report_cover_blurb.trim())
    };
    let org = if settings.report_org_name.trim().is_empty() {
        String::new()
    } else {
        format!(
            "<p class=\"cover-org\">{}</p>",
            esc(settings.report_org_name.trim())
        )
    };
    let logo = if settings.report_logo_png_base64.trim().is_empty() {
        String::new()
    } else {
        let compact: String = settings
            .report_logo_png_base64
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        format!(
            "<img class=\"cover-logo\" alt=\"Organization logo\" src=\"data:image/png;base64,{compact}\">"
        )
    };
    format!(
        "<section class=\"cover\">{logo}{org}<p class=\"eyebrow\">Cumo · Attack Surface Mapping</p><h1>{heading}</h1><p class=\"lede\">{title}</p><p>{blurb}</p><p class=\"prepared\">Generated {now} UTC<br>Cumo 0.1.0 · Cuma KURT · AGPL-3.0-only</p></section>",
        now = format_unix(crate::store::now())
    )
}

fn summary(db: &Store, tasks: &[&Task]) -> String {
    let hosts: usize = tasks
        .iter()
        .map(|task| {
            task.assets
                .iter()
                .filter(|a| !a.host.starts_with("local-link:"))
                .count()
        })
        .sum();
    let services: usize = tasks
        .iter()
        .flat_map(|task| &task.assets)
        .map(|asset| asset.services.iter().filter(|s| s.is_endpoint()).count())
        .sum();
    let findings: Vec<_> = tasks.iter().flat_map(|task| &task.findings).collect();
    let mut counts = [0usize; 5];
    for finding in &findings {
        let index = match finding.severity.as_str() {
            "critical" => 0,
            "high" => 1,
            "medium" => 2,
            "low" => 3,
            _ => 4,
        };
        counts[index] += 1;
    }
    let matches: usize = tasks
        .iter()
        .flat_map(|task| &task.assets)
        .flat_map(|asset| &asset.services)
        .map(|service| service.audit.matches.len())
        .sum();
    let mut highlights = String::new();
    let mut ranked = findings.clone();
    ranked.sort_by_key(|finding| match finding.severity.as_str() {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    });
    for finding in ranked.into_iter().take(8) {
        highlights.push_str(&format!(
            "<li><strong>{}</strong> · {}:{} · {}</li>",
            esc(&finding.severity),
            esc(&finding.host),
            finding.port,
            esc(&finding.title)
        ));
    }
    if highlights.is_empty() {
        highlights.push_str("<li>No exposure findings were recorded. This does not establish the absence of vulnerabilities.</li>");
    }
    format!(
        "<section class=\"chapter\"><h2>1. Executive summary</h2><div class=\"stats\"><div><b>{tasks}</b><span>Tasks</span></div><div><b>{hosts}</b><span>Target evidence records</span></div><div><b>{services}</b><span>Open services</span></div><div><b>{}</b><span>Findings</span></div><div><b>{matches}</b><span>Accepted credential sets</span></div></div><h3>Findings by severity</h3><table><thead><tr><th>Critical</th><th>High</th><th>Medium</th><th>Low</th><th>Info</th></tr></thead><tbody><tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr></tbody></table><h3>Priority observations</h3><ul>{highlights}</ul><p class=\"note\">Current workspace settings: scan mode {mode}, pcap rate {rate} packets/second, socket concurrency {concurrency}, random scan IP {random}, deep analysis {deep}, timeout {timeout} ms, analysis workers {workers}.</p></section>",
        findings.len(),
        counts[0],
        counts[1],
        counts[2],
        counts[3],
        counts[4],
        mode = esc(&db.workspace.settings.scan_mode),
        rate = db.workspace.settings.scan_rate,
        concurrency = db.workspace.settings.socket_concurrency,
        random = on_off(db.workspace.settings.random_scan_ip),
        deep = on_off(db.workspace.settings.deep_analysis),
        timeout = db.workspace.settings.timeout_ms,
        workers = db.workspace.settings.workers,
        tasks = tasks.len(),
    )
}

fn method(tasks: &[&Task]) -> String {
    let names = tasks
        .iter()
        .map(|task| format!("<li>{} · {}</li>", esc(&task.name), esc(&task.status)))
        .collect::<String>();
    format!(
        "<section class=\"chapter\"><h2>2. Scope and method</h2><p>Cumo probes selected IPv4/IPv6 targets. URL TCP targets retain their scheme, port and path. Optional directed UDP, ICMP echo, mDNS and SSDP probes produce separate evidence. IPv6 discovery uses socket connections. Pcap mode sends rate-limited SYN probes and continues with socket connections when a raw socket is unavailable. Deep analysis reads a banner, records identification evidence, runs unauthenticated exposure checks and captures HTTP or HTTPS pages. Credential auditing, when enabled on a task, attempts only the selected bounded authentication checks. Nuclei, when selected, evaluates web templates and reports matcher observations rather than automatically confirmed exploitability. Its request counts, diagnostic counts and partial/failure status are included per task.</p><ul>{names}</ul></section>"
    )
}

fn task_section(db: &Store, task: &Task) -> String {
    let rules = match &task.rule_ids {
        Some(ids) if ids.is_empty() => "No exposure rules selected".to_owned(),
        Some(ids) => esc(&ids.join(", ")),
        None => "All executable exposure rules".to_owned(),
    };
    let audit = if task.audit.enabled {
        format!(
            "Enabled · {} profile · source {} · protocols {} · maximum {} attempts · delay {} ms · HTTP path {} · domain {}",
            esc(&task.audit.safety_profile),
            esc(&task.audit.dictionary_source),
            if task.audit.protocols.is_empty() {
                "detected services".to_owned()
            } else {
                esc(&task.audit.protocols.join(", "))
            },
            task.audit.max_attempts,
            task.audit.delay_ms,
            esc(&task.audit.http_path),
            if task.audit.domain.is_empty() {
                "not set".to_owned()
            } else {
                esc(&task.audit.domain)
            }
        )
    } else {
        "Disabled".to_owned()
    };
    let mut services = String::new();
    if !task
        .assets
        .iter()
        .any(|asset| asset.services.iter().any(|service| service.is_endpoint()))
    {
        services.push_str("<p>No open TCP services were recorded.</p>");
    } else {
        services.push_str("<table><thead><tr><th>Host</th><th>Port</th><th>Service</th><th>Basis</th><th>Product</th><th>Findings</th></tr></thead><tbody>");
        for asset in &task.assets {
            for service in asset.services.iter().filter(|s| s.is_endpoint()) {
                let product = [
                    service.fingerprint.vendor.as_deref().unwrap_or(""),
                    service.fingerprint.product.as_deref().unwrap_or(""),
                    service.fingerprint.version.as_deref().unwrap_or(""),
                ]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>()
                .join(" ");
                let count = task
                    .findings
                    .iter()
                    .filter(|finding| finding.host == asset.host && finding.port == service.port)
                    .count();
                services.push_str(&format!(
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(&asset.host),
                    service.port,
                    esc(&service.name),
                    esc(&service.basis),
                    esc(if product.is_empty() {
                        "Unknown"
                    } else {
                        &product
                    }),
                    count
                ));
            }
        }
        services.push_str("</tbody></table>");
    }
    let mut findings = String::new();
    if task.findings.is_empty() {
        findings.push_str("<p>No exposure findings were recorded for this task.</p>");
    }
    for finding in &task.findings {
        findings.push_str(&format!(
            "<article class=\"card\"><h4><span class=\"severity {}\">{}</span> {}</h4><p>{host}:{port} · status {status} · rule {rule} · class {finding_type} · CVE {cve} · CVSS {cvss} · CISA KEV {kev}</p><h5>Evidence</h5><pre>{evidence}</pre><h5>Recommended follow-up</h5><p>{recommendation}</p><p>{references}</p></article>",
            severity_class(&finding.severity),
            esc(&finding.severity),
            esc(&finding.title),
            host = esc(&finding.host),
            port = finding.port,
            status = esc(&finding.status),
            rule = esc(&finding.rule_id),
            evidence = esc(&finding.evidence),
            recommendation = esc(&finding.recommendation),
            finding_type = esc(&finding.finding_type),
            cve = esc(finding.vulnerability_id.as_deref().unwrap_or("—")),
            cvss = finding.cvss_score.map_or_else(|| "—".into(), |score| score.to_string()),
            kev = if finding.known_exploited { "yes" } else { "no" },
            references = finding.references.iter().filter(|url|url.starts_with("https://")||url.starts_with("http://")).map(|url|format!("<a href=\"{}\" rel=\"noopener noreferrer\">{}</a>",esc(url),esc(url))).collect::<Vec<_>>().join(" · "),
        ));
    }
    let mut hosts = String::new();
    for asset in &task.assets {
        hosts.push_str(&format!(
            "<article class=\"host\"><h3>{}</h3><p><strong>Tags:</strong> {}<br><strong>Notes:</strong> {}</p>",
            esc(&asset.host),
            esc(if asset.tags.is_empty() { "None" } else { &asset.tags }),
            esc(if asset.notes.is_empty() { "None" } else { &asset.notes })
        ));
        if asset.discovery.address.is_some()
            || !asset.discovery.host_checks.is_empty()
            || asset.host.starts_with("local-link:")
        {
            hosts.push_str(&format!(
                "<h4>Advanced discovery</h4><pre>{}</pre>",
                esc(&serde_json::to_string_pretty(&asset.discovery).unwrap_or_default())
            ));
        }
        for service in asset.services.iter().filter(|s| s.is_endpoint()) {
            hosts.push_str(&service_detail(db, service));
        }
        for legacy in asset.services.iter().filter(|s| s.port == 0) {
            hosts.push_str(&format!(
                "<h4>Legacy host/link observations</h4><pre>{}</pre>",
                esc(
                    &serde_json::to_string_pretty(&legacy.fingerprint.protocol_checks)
                        .unwrap_or_default()
                )
            ));
        }
        hosts.push_str("</article>");
    }
    format!(
        "<section class=\"chapter\"><h2>Task · {name}</h2><table class=\"facts\"><tbody><tr><th>Identifier</th><td>{id}</td></tr><tr><th>Status</th><td>{status}</td></tr><tr><th>Progress</th><td>{checked} / {total} · {phase}</td></tr><tr><th>Created</th><td>{created}</td></tr><tr><th>Scheduled</th><td>{scheduled}</td></tr><tr><th>Finished</th><td>{finished}</td></tr><tr><th>Targets</th><td><pre>{targets}</pre></td></tr><tr><th>Exclusions</th><td><pre>{exclusions}</pre></td></tr><tr><th>TCP ports</th><td><pre>{ports}</pre></td></tr><tr><th>Advanced discovery options</th><td><pre>{advanced}</pre></td></tr><tr><th>Discovery</th><td>{mode} · random scan IP {random} · deep analysis {deep}</td></tr><tr><th>Vulnerability analysis</th><td>{assessments}</td></tr><tr><th>Exposure rules</th><td>{rules}</td></tr><tr><th>Credential auditing</th><td>{audit}</td></tr><tr><th>Nuclei web assessment</th><td><pre>{nuclei}</pre></td></tr><tr><th>Scan error</th><td>{error}</td></tr></tbody></table><h3>Service inventory</h3>{services}<h3>Exposure findings</h3>{findings}<h3>Host and service evidence</h3>{hosts}</section>",
        name = esc(&task.name),
        id = esc(&task.id),
        status = esc(&task.status),
        checked = task.checked,
        total = task.total,
        phase = esc(if task.phase.is_empty() {
            "discovery"
        } else {
            &task.phase
        }),
        created = format_unix(task.created_at),
        scheduled = if task.scheduled_at == 0 {
            "Not scheduled".to_owned()
        } else {
            format_unix(task.scheduled_at)
        },
        finished = task
            .finished_at
            .map(format_unix)
            .unwrap_or_else(|| "Not finished".into()),
        targets = esc(&task.targets),
        exclusions = esc(if task.exclusions.is_empty() {
            "None"
        } else {
            &task.exclusions
        }),
        ports = esc(if task.advanced.tcp {
            &task.ports
        } else {
            "TCP discovery disabled"
        }),
        advanced = esc(&serde_json::to_string_pretty(&task.advanced).unwrap_or_default()),
        mode = esc(if task.discovery_mode.is_empty() {
            "Not started"
        } else {
            &task.discovery_mode
        }),
        random = on_off(task.random_scan_ip),
        deep = on_off(task.deep_analysis),
        assessments = on_off(task.assessments),
        nuclei = esc(&serde_json::to_string_pretty(&task.nuclei_report).unwrap_or_default()),
        error = esc(task.error.as_deref().unwrap_or("None")),
    )
}

fn service_detail(db: &Store, service: &crate::model::Service) -> String {
    let fingerprint = &service.fingerprint;
    let product = [
        fingerprint.vendor.as_deref().unwrap_or(""),
        fingerprint.product.as_deref().unwrap_or(""),
        fingerprint.version.as_deref().unwrap_or(""),
    ]
    .into_iter()
    .filter(|part| !part.is_empty())
    .collect::<Vec<_>>()
    .join(" ");
    let technologies = if fingerprint.technologies.is_empty() {
        "<p>No supported technology signature was observed.</p>".to_owned()
    } else {
        fingerprint
            .technologies
            .iter()
            .map(|technology| {
                format!(
                    "<p><strong>{} {}</strong></p><pre>{}</pre>",
                    esc(&technology.name),
                    esc(technology.version.as_deref().unwrap_or("")),
                    esc(&technology.evidence)
                )
            })
            .collect()
    };
    let identification = fingerprint
        .evidence
        .iter()
        .map(|item| format!("<pre>{}</pre>", esc(item)))
        .collect::<String>();
    let errors = fingerprint
        .errors
        .iter()
        .map(|item| format!("<p class=\"warn\">{}</p>", esc(item)))
        .collect::<String>();
    let observations = if service.exposure_observations.is_empty() {
        "<p>No exposure probe marker was recorded on this service.</p>".to_owned()
    } else {
        service
            .exposure_observations
            .iter()
            .map(|observation| {
                format!(
                    "<p><strong>{}</strong> · {} {} · HTTP {} · markers {}</p><p>Probe: {} · prefix {}</p>",
                    esc(&observation.kind),
                    esc(&observation.scheme),
                    esc(&observation.path),
                    observation.status_code,
                    esc(&observation.markers.join(", ")),
                    esc(&observation.probe),
                    esc(&observation.hex_prefix)
                )
            })
            .collect()
    };
    let matches = if service.audit.matches.is_empty() {
        "<p>No credential set was accepted.</p>".to_owned()
    } else {
        service
            .audit
            .matches
            .iter()
            .map(|matched| {
                let username = if matched.username.is_empty() {
                    "password entry"
                } else {
                    &matched.username
                };
                format!(
                    "<li>{} · {} · password-list index {} · profile {}</li>",
                    esc(&matched.protocol),
                    esc(username),
                    matched.password_index + 1,
                    esc(matched
                        .factory_profile
                        .as_deref()
                        .or(matched.dictionary_profile.as_deref())
                        .unwrap_or("custom list"))
                )
            })
            .collect::<String>()
    };
    let audit_errors = service
        .audit
        .errors
        .iter()
        .map(|error| format!("<p class=\"warn\">{}</p>", esc(error)))
        .collect::<String>();
    let mut pages = String::new();
    if service.web_pages.is_empty() {
        pages.push_str("<p>No HTTP or HTTPS response was recorded.</p>");
    }
    for page in &service.web_pages {
        let image = page
            .screenshot
            .as_deref()
            .and_then(|name| db.read_screenshot(name).ok())
            .map(|bytes| {
                format!(
                    "<img alt=\"Captured web interface\" src=\"data:image/png;base64,{}\">",
                    base64(&bytes)
                )
            })
            .unwrap_or_default();
        let capture_error = page
            .screenshot_error
            .as_deref()
            .map(|error| format!("<p class=\"warn\">Screenshot: {}</p>", esc(error)))
            .unwrap_or_default();
        pages.push_str(&format!(
            "<div class=\"page\"><p><strong>{}</strong><br>HTTP {} · {} · {}</p>{image}{capture_error}</div>",
            esc(&page.url),
            page.status_code,
            esc(&page.content_type),
            esc(if page.title.is_empty() { "Untitled" } else { &page.title })
        ));
    }
    let probe_error = service
        .web_probe_error
        .as_deref()
        .map(|error| format!("<p class=\"warn\">{}</p>", esc(error)))
        .unwrap_or_default();
    format!(
        "<section class=\"service\"><h4>TCP {port} · {name}</h4><p><strong>Identification basis:</strong> {basis}</p><pre>{evidence}</pre>{probe_error}<p><strong>Verified service:</strong> {verified}<br><strong>Software:</strong> {product}<br><strong>Operating system:</strong> {os}<br><strong>Hostname:</strong> {hostname}<br><strong>MAC / interface registrant:</strong> {mac}</p><h5>Advanced identity evidence</h5><pre>{advanced_identity}</pre><h5>Technologies</h5>{technologies}<h5>Identification evidence</h5>{identification}{errors}<h5>Exposure probe observations</h5>{observations}<h5>Credential audit</h5><p>{attempts} attempts · {accepted} accepted sets</p><ul>{matches}</ul>{audit_errors}<h5>Web interfaces</h5>{pages}</section>",
        port = service.port,
        name = esc(&service.name),
        basis = esc(&service.basis),
        evidence = esc(&service.evidence),
        advanced_identity=esc(&serde_json::json!({"service_detection":fingerprint.service_detection,"tcp_stack":fingerprint.tcp_stack,"protocol_checks":fingerprint.protocol_checks,"identity_evidence":fingerprint.identity_evidence,"os_hints":fingerprint.os_hints,"cdn_waf":fingerprint.edge_services,"web_feature_ids":fingerprint.web_fids,"safe_observation":fingerprint.safe_observation,"inventory_checks":fingerprint.inventory_checks}).to_string()),
        verified = esc(fingerprint.service_name.as_deref().unwrap_or("Unknown")),
        product = esc(if product.is_empty() {
            "Unknown"
        } else {
            &product
        }),
        os = esc(fingerprint.operating_system.as_deref().unwrap_or("Unknown")),
        hostname = esc(fingerprint.hostname.as_deref().unwrap_or("Unknown")),
        mac = esc(
            &match (&fingerprint.mac_address, &fingerprint.hardware_vendor) {
                (Some(mac), Some(vendor)) => format!("{mac} · {vendor}"),
                (Some(mac), None) => mac.clone(),
                (None, Some(vendor)) => vendor.clone(),
                (None, None) => "Unknown".into(),
            }
        ),
        attempts = service.audit.attempts,
        accepted = service.audit.matches.len(),
    )
}

fn activity(db: &Store, tasks: Option<&[&Task]>) -> String {
    if db.workspace.events.is_empty() {
        return "<section class=\"chapter\"><h2>Activity appendix</h2><p>No workspace events were recorded.</p></section>".into();
    }
    let rows = db
        .workspace
        .events
        .iter()
        .rev()
        .filter(|event| {
            tasks.is_none_or(|tasks| {
                tasks
                    .iter()
                    .any(|task| crate::task_log::belongs(&event.message, &task.id))
            })
        })
        .take(300)
        .map(|event| {
            format!(
                "<tr><td>{}</td><td>{}</td></tr>",
                format_unix(event.timestamp),
                esc(&event.message)
            )
        })
        .collect::<String>();
    format!(
        "<section class=\"chapter\"><h2>Activity appendix</h2><p>The latest events within the report scope, in chronological order. Dictionary row text is not written to this log.</p><table><thead><tr><th>Time (UTC)</th><th>Event</th></tr></thead><tbody>{rows}</tbody></table></section>"
    )
}

fn on_off(value: bool) -> &'static str {
    if value { "on" } else { "off" }
}

fn severity_class(value: &str) -> &'static str {
    match value {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        "info" => "info",
        _ => "info",
    }
}

fn esc(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn format_unix(seconds: u64) -> String {
    crate::time_format::unix_utc(seconds)
}

fn base64(data: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let value = match chunk {
            [a, b, c] => ((*a as u32) << 16) | ((*b as u32) << 8) | (*c as u32),
            [a, b] => ((*a as u32) << 16) | ((*b as u32) << 8),
            [a] => (*a as u32) << 16,
            _ => 0,
        };
        out.push(TABLE[((value >> 18) & 63) as usize] as char);
        out.push(TABLE[((value >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((value >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(value & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

const STYLE: &str = r#"<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Cumo network assessment</title><style>
body{margin:0;color:#1d2b26;font:12.5px/1.55 "Segoe UI",sans-serif;background:#fff}
h1,h2,h3,h4,h5,p{margin:0 0 10px}h1{font-size:34px;line-height:1.15;letter-spacing:-.4px}h2{font-size:20px;margin-top:4px;padding-bottom:6px;border-bottom:2px solid #167861}h3{font-size:16px;margin-top:18px}h4{font-size:14px;margin-top:14px}h5{font-size:12px;margin-top:12px;color:#31584b}
.cover{min-height:250mm;padding:18mm 8mm;background:linear-gradient(165deg,#0f3d32 0%,#167861 58%,#e7f3ee 58%,#fff 100%);color:#fff;page-break-after:always}.cover-logo{display:block;max-height:28mm;max-width:70mm;margin:0 0 10mm;object-fit:contain}.cover-org{font-size:16px;font-weight:650;margin:0 0 8mm;color:#e7f3ee}
.cover .lede,.cover p:not(.eyebrow):not(.prepared){max-width:130mm;color:#e7f3ee}.eyebrow{letter-spacing:.16em;text-transform:uppercase;font-size:11px;color:#b7e0d2}
.prepared{margin-top:28mm;color:#23483c!important}.chapter{page-break-before:always}
table{width:100%;border-collapse:collapse;margin:8px 0 16px}th,td{border:1px solid #d5e2db;padding:6px 8px;vertical-align:top;text-align:left}th{background:#eef6f2;font-weight:650}
.facts th{width:28%;background:#f7faf8}.stats{display:flex;gap:8px;margin:12px 0}.stats div{flex:1;border:1px solid #d5e2db;border-top:3px solid #167861;padding:8px}.stats b{display:block;font-size:18px}
pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f7f5;border:1px solid #e1ebe6;padding:8px;font:10.5px/1.45 ui-monospace,monospace}
.note,.warn{background:#f3f8f5;border-left:3px solid #167861;padding:8px 10px}.warn{border-color:#a15c12;background:#fff8f0}
.card,.service,.host{break-inside:avoid;margin:10px 0 14px}.severity{display:inline-block;padding:1px 6px;border-radius:99px;color:#fff;font-size:10px;text-transform:uppercase}
.critical{background:#8d1d18}.high{background:#b45309}.medium{background:#a16207}.low{background:#3f6212}.info{background:#1d4e89}
img{display:block;width:100%;max-height:150mm;object-fit:contain;border:1px solid #d5e2db;margin:8px 0}
ul{margin-top:0} 
</style></head><body>"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::*;
    use std::fs;
    use std::sync::{Arc, Mutex};

    #[test]
    fn report_includes_evidence_and_omits_passwords() {
        let directory =
            std::env::temp_dir().join(format!("cumo-report-html-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        {
            let mut db = store.lock().unwrap();
            let mut task = empty_task();
            task.audit.passwords.push("secret-report-value".into());
            task.findings.push(Finding {
                id: "f1".into(),
                host: "203.0.113.10".into(),
                port: 80,
                title: "Example <exposure>".into(),
                severity: "high".into(),
                evidence: "marker-one".into(),
                recommendation: "Restrict access.".into(),
                rule_id: "example".into(),
                status: "open".into(),
                history: Vec::new(),
                finding_type: "exposure_observation".into(),
                confidence: "observed".into(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                references: Vec::new(),
            });
            task.advanced.tcp = false;
            task.advanced.upnp = true;
            task.assets.push(Asset {
                host: "::1".into(),
                services: vec![],
                notes: String::new(),
                tags: String::new(),
                discovery: crate::advanced::Report {
                    host_checks: vec![],
                    identity_evidence: vec![],
                    address: Some("::1".into()),
                    ping: None,
                    liveness: None,
                    udp: vec![crate::advanced::UdpObservation {
                        port: 1900,
                        status: "responded".into(),
                        protocol: "SSDP / UPnP".into(),
                        evidence: "<script>untrusted-advertisement</script>".into(),
                        records: vec![],
                    }],
                    os_fingerprint: None,
                    network_path: None,
                    neighbor: None,
                },
            });
            db.workspace.tasks.push(task);
            db.workspace.events.push(Event {
                timestamp: 0,
                message: "Task task-1: Scan continued in socket mode".into(),
            });
        }
        let html = html_report(&store, "/api/report.html?tasks=task-1").unwrap();
        assert!(html.contains("Network assessment report"));
        assert!(html.contains("Example &lt;exposure&gt;"));
        assert!(html.contains("marker-one"));
        assert!(html.contains("SSDP / UPnP"));
        assert!(html.contains("TCP discovery disabled"));
        assert!(html.contains("&lt;script&gt;untrusted-advertisement&lt;/script&gt;"));
        assert!(!html.contains("<script>untrusted-advertisement"));
        assert!(html.contains("Restrict access."));
        assert!(html.contains("Scan continued in socket mode"));
        assert!(html.contains("1970-01-01"));
        assert!(!html.contains("secret-report-value"));
        assert!(html_report(&store, "/api/report.html?tasks=missing").is_err());
        let executive =
            html_report(&store, "/api/report.html?tasks=task-1&template=executive").unwrap();
        assert!(executive.contains("Network assessment report"));
        assert!(!executive.contains("Activity appendix"));
        let remediation =
            html_report(&store, "/api/report.html?tasks=task-1&template=remediation").unwrap();
        assert!(remediation.contains("Remediation plan"));
        assert!(remediation.contains("Example &lt;exposure&gt;"));
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn task_selection_is_unique_and_scopes_activity() {
        let directory = std::env::temp_dir().join(crate::operations::id("cumo-report-scope"));
        let mut db = Store::open(&directory).unwrap();
        db.workspace.tasks.push(empty_task());
        db.event("Task task-1: selected-task-event".into());
        db.event("Task task-10: unrelated-task-event".into());
        db.event("Unrelated workspace configuration event".into());
        let path = "/api/report.html?tasks=task-1,task-1&tasks=task-1";
        assert_eq!(selected_tasks(&db, path).unwrap().len(), 1);
        let scoped = render_html(&db, path).unwrap();
        assert!(scoped.contains("selected-task-event"));
        assert!(!scoped.contains("unrelated-task-event"));
        assert!(!scoped.contains("Unrelated workspace configuration event"));
        let full = render_html(&db, "/api/report.html").unwrap();
        assert!(full.contains("unrelated-task-event"));
        assert!(full.contains("Unrelated workspace configuration event"));
        drop(db);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn pdf_report_is_a_valid_document() {
        let directory =
            std::env::temp_dir().join(format!("cumo-report-pdf-{}", std::process::id()));
        let _ = fs::remove_dir_all(&directory);
        let store = Arc::new(Mutex::new(Store::open(&directory).unwrap()));
        store.lock().unwrap().workspace.tasks.push(empty_task());
        let pdf = pdf_report(&store, "/api/report.pdf").unwrap();
        assert!(pdf.starts_with(b"%PDF"));
        assert!(pdf.len() > 1000);
        drop(store);
        fs::remove_dir_all(directory).unwrap();
    }

    fn empty_task() -> Task {
        Task {
            safe_discovery: None,
            nuclei: None,
            nuclei_report: Default::default(),
            id: "task-1".into(),
            name: "Example assessment".into(),
            targets: "203.0.113.10".into(),
            exclusions: String::new(),
            ports: "80".into(),
            status: "completed".into(),
            created_at: 0,
            scheduled_at: 0,
            finished_at: Some(86_400),
            checked: 1,
            total: 1,
            assets: vec![],
            findings: vec![],
            error: None,
            assessments: true,
            advanced: Default::default(),
            rule_ids: None,
            custom_rule_snapshot: Vec::new(),
            phase: "completed".into(),
            discovery_mode: "socket".into(),
            random_scan_ip: true,
            deep_analysis: true,
            audit: crate::auth::AuditConfig::default(),
            append_mode: false,
            network_interface: String::new(),
            http_proxy: String::new(),
        }
    }
}
