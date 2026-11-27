// SPDX-License-Identifier: AGPL-3.0-only
//! Offline exports of recorded Active Directory evidence.
use crate::{
    ad::{Coverage, DcReport, Finding, Report},
    scanner::SharedStore,
    time_format::unix_utc,
};
use serde_json::{Value, json};
use std::fmt::Write;

mod docx;
mod xlsx;

const PREFIX: &str = "/api/ad/reports/";
const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;
const PRIORITY_LIMIT: usize = 20;

#[derive(Clone, Copy)]
enum Language {
    En,
    Tr,
}

impl Language {
    fn text<'a>(self, en: &'a str, tr: &'a str) -> &'a str {
        match self {
            Self::En => en,
            Self::Tr => tr,
        }
    }
}

#[derive(Clone, Copy)]
enum Format {
    Html { technical: bool },
    Pdf { technical: bool },
    Docx { technical: bool },
    Csv,
    Xlsx,
    JsonLines,
    Cef,
    Xml,
}

impl Format {
    fn parse(value: &str) -> Option<Self> {
        Some(match value {
            "technical-html" => Self::Html { technical: true },
            "executive-html" => Self::Html { technical: false },
            "technical-pdf" => Self::Pdf { technical: true },
            "executive-pdf" => Self::Pdf { technical: false },
            "technical-docx" => Self::Docx { technical: true },
            "executive-docx" => Self::Docx { technical: false },
            "csv" => Self::Csv,
            "xlsx" => Self::Xlsx,
            "jsonl" => Self::JsonLines,
            "cef" => Self::Cef,
            "xml" => Self::Xml,
            _ => return None,
        })
    }

    fn is_binary(self) -> bool {
        matches!(self, Self::Pdf { .. } | Self::Docx { .. } | Self::Xlsx)
    }

    fn metadata(self) -> (&'static str, &'static str) {
        match self {
            Self::Html { technical: true } => {
                ("cumo-ad-technical.html", "text/html; charset=utf-8")
            }
            Self::Html { technical: false } => {
                ("cumo-ad-executive.html", "text/html; charset=utf-8")
            }
            Self::Pdf { technical: true } => ("cumo-ad-technical.pdf", "application/pdf"),
            Self::Pdf { technical: false } => ("cumo-ad-executive.pdf", "application/pdf"),
            Self::Docx { technical: true } => ("cumo-ad-technical.docx", docx::MIME),
            Self::Docx { technical: false } => ("cumo-ad-executive.docx", docx::MIME),
            Self::Xlsx => ("cumo-ad-inventory.xlsx", xlsx::MIME),
            Self::Csv => ("cumo-ad-findings.csv", "text/csv; charset=utf-8"),
            Self::JsonLines => ("cumo-ad-evidence.jsonl", "application/x-ndjson"),
            Self::Cef => ("cumo-ad-evidence.cef", "text/plain; charset=utf-8"),
            Self::Xml => ("cumo-ad-evidence.xml", "application/xml"),
        }
    }
}

struct ExportRequest<'a> {
    id: &'a str,
    format: Format,
    language: Language,
}

pub(crate) struct Attachment {
    pub filename: &'static str,
    pub mime: &'static str,
    pub bytes: Vec<u8>,
}

fn parse_export(path: &str) -> Option<Result<ExportRequest<'_>, String>> {
    let (base, query) = path.split_once('?').unwrap_or((path, ""));
    let (id, format) = base.strip_prefix(PREFIX)?.split_once("/export/")?;
    Some((|| {
        if id.is_empty()
            || id.len() > 128
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err("Invalid AD report identifier".into());
        }
        let format = Format::parse(format).ok_or("Unknown AD export format")?;
        let mut languages = query
            .split('&')
            .filter_map(|parameter| parameter.strip_prefix("language="));
        let language = match languages.next() {
            None | Some("en") => Language::En,
            Some("tr") => Language::Tr,
            _ => return Err("AD report language must be en or tr".into()),
        };
        if languages.next().is_some() {
            return Err("Specify the AD report language once".into());
        }
        Ok(ExportRequest {
            id,
            format,
            language,
        })
    })())
}

pub(crate) fn binary_route(path: &str) -> bool {
    let base = path.split_once('?').map_or(path, |(base, _)| base);
    base.strip_prefix(PREFIX)
        .and_then(|rest| rest.split_once("/export/"))
        .and_then(|(_, format)| Format::parse(format))
        .is_some_and(Format::is_binary)
}

pub(crate) fn text_export(store: &SharedStore, path: &str) -> Option<Result<Value, String>> {
    let request = parse_export(path)?;
    Some(request.and_then(|request| {
        if request.format.is_binary() {
            return Err("Use the HTTP attachment endpoint for binary AD exports".into());
        }
        let Attachment {
            filename,
            mime,
            bytes,
        } = export(store, request)?;
        let document = String::from_utf8(bytes).map_err(|_| "Invalid AD export text encoding")?;
        Ok(json!({"filename":filename,"mime":mime,"document":document}))
    }))
}

pub(crate) fn binary_export(store: &SharedStore, path: &str) -> Result<Attachment, String> {
    let request = parse_export(path).ok_or("Unknown binary AD export route")??;
    if !request.format.is_binary() {
        return Err("Unknown binary AD export format".into());
    }
    export(store, request)
}

fn export(store: &SharedStore, request: ExportRequest<'_>) -> Result<Attachment, String> {
    let report = {
        let db = store.lock().map_err(|_| "Workspace lock failed")?;
        db.workspace
            .ad_reports
            .iter()
            .find(|report| report.id == request.id)
            .cloned()
    }
    .ok_or("AD report not found")?;
    let language = request.language;
    let bytes = match request.format {
        Format::Html { technical } => html(&report, language, technical)?.into_bytes(),
        Format::Pdf { technical } => {
            let document = html(&report, language, technical)?;
            let bytes = crate::chromium::render_pdf(&document)?;
            if !bytes.starts_with(b"%PDF") {
                return Err("PDF output was not a valid document".into());
            }
            bytes
        }
        Format::Docx { technical } => docx::render(&report, language, technical)?,
        Format::Xlsx => xlsx::render(&report, language)?,
        Format::Csv => csv(&report, language)?.into_bytes(),
        Format::JsonLines => json_lines(&report)?.into_bytes(),
        Format::Cef => cef(&report)?.into_bytes(),
        Format::Xml => xml(&report)?.into_bytes(),
    };
    within_limit(bytes.len())?;
    let (filename, mime) = request.format.metadata();
    Ok(Attachment {
        filename,
        mime,
        bytes,
    })
}

fn within_limit(length: usize) -> Result<(), String> {
    if length > MAX_EXPORT_BYTES {
        return Err(
            "AD export exceeds 16 MiB. Use the executive view or select a smaller assessment"
                .into(),
        );
    }
    Ok(())
}

fn escape(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&apos;"),
            '\t' | '\r' | '\n' => escaped.push(ch),
            '\u{fffe}' | '\u{ffff}' => escaped.push(' '),
            ch if ch.is_control() => escaped.push(' '),
            ch => escaped.push(ch),
        }
    }
    escaped
}

fn severity_rank(severity: &str) -> u8 {
    match severity {
        "critical" => 10,
        "high" => 8,
        "medium" => 5,
        "low" => 3,
        _ => 0,
    }
}

fn severity_label(language: Language, severity: &str) -> &str {
    match severity {
        "critical" => language.text("Critical", "Kritik"),
        "high" => language.text("High", "Yüksek"),
        "medium" => language.text("Medium", "Orta"),
        "low" => language.text("Low", "Düşük"),
        "info" => language.text("Informational", "Bilgi"),
        other => other,
    }
}

fn status_label(language: Language, status: &str) -> &str {
    match status {
        "confirmed_misconfiguration" => language.text(
            "Confirmed misconfiguration",
            "Doğrulanmış yapılandırma hatası",
        ),
        "risk_indicator" => language.text("Risk indicator", "Risk göstergesi"),
        "not_assessed" => language.text("Not assessed", "Değerlendirilmedi"),
        "search_completed" => language.text("Search completed", "Sorgu tamamlandı"),
        "search_incomplete" => language.text("Partial search", "Sorgu kısmi"),
        other => other,
    }
}

fn title(language: Language, technical: bool) -> &'static str {
    if technical {
        language.text(
            "Active Directory technical assessment",
            "Active Directory teknik değerlendirme",
        )
    } else {
        language.text(
            "Active Directory executive summary",
            "Active Directory yönetici özeti",
        )
    }
}

fn priorities(report: &Report) -> Vec<&Finding> {
    let mut findings: Vec<_> = report
        .findings
        .iter()
        .filter(|finding| finding.status != "not_assessed")
        .collect();
    findings.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| {
                (b.status == "confirmed_misconfiguration")
                    .cmp(&(a.status == "confirmed_misconfiguration"))
            })
            .then_with(|| {
                (&a.controller, &a.check_id, &a.affected_object).cmp(&(
                    &b.controller,
                    &b.check_id,
                    &b.affected_object,
                ))
            })
    });
    findings.truncate(PRIORITY_LIMIT);
    findings
}

fn summary(report: &Report, language: Language) -> Vec<(&'static str, String)> {
    let counts = |status: &str| {
        report
            .findings
            .iter()
            .filter(|finding| finding.status == status)
            .count()
    };
    let queries = report
        .controllers
        .iter()
        .flat_map(|dc| dc.coverage.values());
    let total = queries.clone().count();
    let completed = queries.filter(|row| row.complete).count();
    vec![
        (
            language.text("Report ID", "Rapor kimliği"),
            report.id.clone(),
        ),
        (
            language.text("Recorded at (UTC)", "Kayıt zamanı (UTC)"),
            unix_utc(report.created_at),
        ),
        (language.text("Scope", "Kapsam"), report.scope.clone()),
        (
            language.text("Domains", "Etki alanları"),
            report.domains.join(", "),
        ),
        (
            language.text("Controllers", "Etki alanı denetleyicileri"),
            report.controllers.len().to_string(),
        ),
        (
            language.text(
                "Confirmed misconfigurations",
                "Doğrulanmış yapılandırma hataları",
            ),
            counts("confirmed_misconfiguration").to_string(),
        ),
        (
            language.text(
                "Completed / recorded directory queries",
                "Tamamlanan / kayıtlı dizin sorguları",
            ),
            if total == 0 {
                language.text("Not recorded", "Kaydedilmemiş").into()
            } else {
                format!("{completed} / {total}")
            },
        ),
        (
            language.text("Risk indicators", "Risk göstergeleri"),
            counts("risk_indicator").to_string(),
        ),
        (
            language.text("Not assessed", "Değerlendirilmedi"),
            counts("not_assessed").to_string(),
        ),
        (
            language.text("Truncated evidence", "Kesilmiş kanıt"),
            if report.truncated {
                language.text("Yes", "Evet")
            } else {
                language.text("No", "Hayır")
            }
            .to_owned(),
        ),
        (
            language.text("Omitted findings", "Atlanan bulgular"),
            report.omitted_findings.to_string(),
        ),
    ]
}

fn policy_lines(dc: &DcReport, language: Language) -> Vec<(&'static str, String)> {
    let Some(policy) = &dc.password_policy else {
        return Vec::new();
    };
    [
        (
            language.text("Minimum password length", "En kısa parola uzunluğu"),
            policy.minimum_length.map(u64::from),
        ),
        (
            language.text("Password history length", "Parola geçmişi uzunluğu"),
            policy.history_length.map(u64::from),
        ),
        (
            language.text("Account lockout threshold", "Hesap kilitleme eşiği"),
            policy.lockout_threshold.map(u64::from),
        ),
        (
            language.text(
                "Maximum password age (seconds)",
                "En uzun parola yaşı (saniye)",
            ),
            policy.maximum_age_seconds,
        ),
        (
            language.text(
                "Account lockout duration (seconds)",
                "Hesap kilitleme süresi (saniye)",
            ),
            policy.lockout_duration_seconds,
        ),
        (
            language.text("Machine account quota", "Makine hesabı kotası"),
            policy.machine_account_quota.map(u64::from),
        ),
        (
            language.text(
                "Minimum password age (seconds)",
                "Asgari parola yaşı (saniye)",
            ),
            policy.minimum_age_seconds,
        ),
        (
            language.text(
                "Lockout observation window (seconds)",
                "Kilitlenme gözlem aralığı (saniye)",
            ),
            policy.lockout_window_seconds,
        ),
    ]
    .into_iter()
    .map(|(key, value)| {
        (
            key,
            value.map_or_else(
                || language.text("Not recorded", "Kaydedilmedi").to_owned(),
                |value| value.to_string(),
            ),
        )
    })
    .chain(
        [
            (
                language.text("Password complexity", "Parola karmaşıklığı"),
                policy.complexity_enabled,
            ),
            (
                language.text(
                    "Reversible password encryption",
                    "Tersine çevrilebilir parola şifrelemesi",
                ),
                policy.reversible_encryption_enabled,
            ),
        ]
        .into_iter()
        .map(|(label, value)| {
            (
                label,
                match value {
                    Some(true) => language.text("Enabled", "Etkin"),
                    Some(false) => language.text("Disabled", "Devre dışı"),
                    None => language.text("Not recorded", "Kaydedilmedi"),
                }
                .to_owned(),
            )
        }),
    )
    .collect()
}

fn inventory_lines(
    dc: &DcReport,
    language: Language,
) -> impl Iterator<Item = (&'static str, String)> {
    let t = |en, tr| language.text(en, tr);
    [
        (
            "disabled_users",
            t("Disabled users", "Devre dışı kullanıcılar"),
        ),
        (
            "inactive_enabled_users_180d",
            t(
                "Enabled users with last logon at least 180 days ago",
                "Son oturumu en az 180 gün önce olan etkin kullanıcılar",
            ),
        ),
        (
            "enabled_users_password_age_365d",
            t(
                "Enabled users with password age of at least 365 days",
                "Parola yaşı en az 365 gün olan etkin kullanıcılar",
            ),
        ),
        (
            "disabled_computers",
            t("Disabled computers", "Devre dışı bilgisayarlar"),
        ),
        (
            "inactive_computers_90d",
            t(
                "Computers with last logon at least 90 days ago",
                "Son oturumu en az 90 gün önce olan bilgisayarlar",
            ),
        ),
        (
            "inactive_computers_180d",
            t(
                "Computers with last logon at least 180 days ago",
                "Son oturumu en az 180 gün önce olan bilgisayarlar",
            ),
        ),
        ("security_groups", t("Security groups", "Güvenlik grupları")),
        (
            "disabled_group_policies",
            t(
                "Group policies with both sections disabled",
                "İki bölümü de devre dışı grup ilkeleri",
            ),
        ),
    ]
    .into_iter()
    .filter_map(move |(key, label)| {
        let metric = dc.inventory_metrics.get(key)?;
        let value = if metric.readable == 0 {
            language
                .text("No readable values", "Okunabilir değer yok")
                .to_owned()
        } else {
            format!(
                "{} / {} {}",
                metric.matched,
                metric.readable,
                language.text("readable", "okunabilir")
            )
        };
        Some((label, value))
    })
}

fn no_findings(language: Language) -> &'static str {
    language.text("No findings in this view.", "Bu görünümde bulgu yok.")
}

fn limitation(language: Language) -> &'static str {
    language.text(
        "Recorded observations describe the selected assessment. Review collection limits and unassessed controls before drawing conclusions about the environment.",
        "Kayıtlı gözlemler seçilen değerlendirmeyi açıklar. Ortam hakkında sonuç çıkarmadan önce veri toplama sınırlarını ve değerlendirilmeyen kontrolleri inceleyin.",
    )
}

fn html(report: &Report, language: Language, technical: bool) -> Result<String, String> {
    let t = |en, tr| language.text(en, tr);
    let title = title(language, technical);
    let mut output = format!(
        r#"<!doctype html><html lang="{}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'"><title>{title}</title>
<style>
:root{{font:16px/1.5 system-ui,sans-serif;color:#18302a;background:#f3f6f4}}
body{{max-width:64rem;margin:auto;padding:2rem}} h1,h2,h3{{line-height:1.2}} h2{{margin-top:2rem}}
header,article{{background:#fff;border:1px solid #bccdc5;border-radius:.55rem;padding:1rem 1.3rem;margin:1rem 0}}
dl{{display:grid;grid-template-columns:minmax(9rem,1fr) 3fr;gap:.3rem 1rem}} dt{{font-weight:600}} dd{{margin:0}}
pre{{background:#f3f6f4;padding:.65rem;border-radius:.3rem;white-space:pre-wrap}}
dd,pre,h3{{overflow-wrap:anywhere}} .status{{border-left:4px solid #1d7060;padding:.4rem .7rem}}
@media(max-width:40rem){{body{{padding:1rem}}dl{{display:block}}dd{{margin-bottom:.5rem}}}}
@media print{{:root,header,article{{background:white}}body{{padding:0}}h2,h3,dt{{break-after:avoid}}}}
</style></head><body><header><p>CUMO · ACTIVE DIRECTORY</p><h1>{title}</h1><dl>"#,
        t("en", "tr")
    );
    for (label, value) in summary(report, language) {
        html_pair(&mut output, label, &value);
    }
    write!(output, "</dl><p>{}</p></header>", limitation(language)).unwrap();

    if technical {
        write!(
            output,
            "<section><h2>{}</h2>",
            t(
                "Controllers and collection coverage",
                "Denetleyiciler ve veri toplama kapsamı"
            )
        )
        .unwrap();
        for dc in &report.controllers {
            html_controller(&mut output, dc, language);
            within_limit(output.len())?;
        }
        output.push_str("</section>");
    }

    let rows = if technical {
        report.findings.iter().collect()
    } else {
        priorities(report)
    };
    let label = if technical {
        t("Recorded findings", "Kayıtlı bulgular")
    } else {
        t("Remediation priorities", "Düzeltme öncelikleri")
    };
    write!(output, "<section><h2>{label}</h2>").unwrap();
    if rows.is_empty() {
        write!(output, "<p>{}</p>", no_findings(language)).unwrap();
    }
    if !technical {
        write!(
            output,
            "<p>{}</p>",
            t(
                "Up to 20 observed items ordered by recorded severity.",
                "Kayıtlı önem derecesine göre en çok 20 gözlem."
            )
        )
        .unwrap();
    }
    for row in rows {
        html_finding(&mut output, row, language, technical);
        within_limit(output.len())?;
    }
    output.push_str("</section></body></html>");
    within_limit(output.len())?;
    Ok(output)
}

fn html_pair(output: &mut String, label: &str, value: &str) {
    write!(
        output,
        "<dt>{}</dt><dd>{}</dd>",
        escape(label),
        escape(value)
    )
    .unwrap();
}

fn html_controller(output: &mut String, dc: &DcReport, language: Language) {
    let t = |en, tr| language.text(en, tr);
    write!(
        output,
        "<article><h3>{} · {}</h3><dl>",
        escape(&dc.address),
        escape(&dc.hostname)
    )
    .unwrap();
    for (label, value) in [
        (t("Domain", "Etki alanı"), &dc.domain),
        (t("Forest", "Orman"), &dc.forest),
        (t("Directory type", "Dizin türü"), &dc.directory_type),
    ] {
        html_pair(output, label, value);
    }
    for (key, value) in &dc.services {
        html_pair(output, key, value);
    }
    for (key, status) in &dc.checks {
        html_pair(output, key, status_label(language, status));
    }
    output.push_str("</dl>");
    if !dc.coverage.is_empty() {
        write!(
            output,
            "<h4>{}</h4><dl>",
            t("Query coverage", "Sorgu kapsamı")
        )
        .unwrap();
        for (name, row) in &dc.coverage {
            html_pair(output, name, &coverage_description(row, language));
        }
        output.push_str("</dl>");
    }
    if dc.password_policy.is_some() {
        write!(
            output,
            "<h4>{}</h4><dl>",
            t(
                "Recorded domain defaults",
                "Kayıtlı etki alanı varsayılanları"
            )
        )
        .unwrap();
        for (label, value) in policy_lines(dc, language) {
            html_pair(output, label, &value);
        }
        output.push_str("</dl>");
    }
    if !dc.inventory_metrics.is_empty() {
        write!(
            output,
            "<h4>{}</h4><dl>",
            t("Directory posture metrics", "Dizin yapılandırma ölçümleri")
        )
        .unwrap();
        for (label, value) in inventory_lines(dc, language) {
            html_pair(output, label, &value);
        }
        output.push_str("</dl>");
    }
    if let Some(healthcheck) = &dc.healthcheck {
        html_healthcheck(output, healthcheck, language);
    }
    if let Some(inventory) = &dc.named_inventory {
        write!(
            output,
            "<h4>{}</h4><p>{} · {} {}</p><dl>",
            t("Directory users", "Dizin kullanıcıları"),
            inventory.users.len(),
            inventory.omitted_users,
            t("omitted from the roster", "listede yer almayan kayıt")
        )
        .unwrap();
        for user in &inventory.users {
            let values = [
                user.display_name.as_deref(),
                user.principal_name.as_deref(),
                user.enabled.map(|enabled| {
                    if enabled {
                        t("Enabled", "Etkin")
                    } else {
                        t("Disabled", "Devre dışı")
                    }
                }),
            ];
            html_pair(
                output,
                &user.account,
                &values.into_iter().flatten().collect::<Vec<_>>().join(" · "),
            );
        }
        output.push_str("</dl>");
        for (key, label) in [
            ("VisibleComputers", t("Computers", "Bilgisayarlar")),
            ("VisibleGroups", t("Groups", "Gruplar")),
            ("VisibleGroupPolicies", t("Group policies", "Grup ilkeleri")),
            (
                "VisibleOrganizationalUnits",
                t("Organizational units", "Kuruluş birimleri"),
            ),
        ] {
            if let Some(list) = inventory.objects.get(key) {
                write!(
                    output,
                    "<h4>{label}</h4><p>{} · {} {}</p><dl>",
                    list.entries.len(),
                    list.omitted,
                    t("omitted from the roster", "listede yer almayan kayıt")
                )
                .unwrap();
                for entry in &list.entries {
                    html_pair(output, &entry.name, entry.detail.as_deref().unwrap_or("—"));
                }
                output.push_str("</dl>");
            }
        }
        for (group, title) in [
            (
                &inventory.domain_admins,
                t(
                    "Direct Domain Admins membership",
                    "Doğrudan Domain Admins üyeliği",
                ),
            ),
            (
                &inventory.enterprise_admins,
                t(
                    "Direct Enterprise Admins membership",
                    "Doğrudan Enterprise Admins üyeliği",
                ),
            ),
        ] {
            write!(output, "<h4>{title}</h4>").unwrap();
            if let Some(group) = group {
                write!(
                    output,
                    "<p>{} · {}</p><ul>",
                    escape(&group.group_dn),
                    if group.complete {
                        t(
                            "Complete for direct members",
                            "Doğrudan üyeler için tamamlandı",
                        )
                    } else {
                        t(
                            "Partial or unreadable membership",
                            "Kısmi veya okunamayan üyelik",
                        )
                    }
                )
                .unwrap();
                for dn in &group.direct_members {
                    write!(output, "<li>{}</li>", escape(dn)).unwrap();
                }
                output.push_str("</ul>");
            } else {
                write!(
                    output,
                    "<p>{}</p>",
                    t(
                        "Group membership was not assessed.",
                        "Grup üyeliği değerlendirilemedi."
                    )
                )
                .unwrap();
            }
        }
    }
    if !dc.root_dse.is_empty() {
        output.push_str("<details open><summary>RootDSE</summary><dl>");
        for (key, values) in &dc.root_dse {
            html_pair(output, key, &values.join(", "));
        }
        output.push_str("</dl></details>");
    }
    output.push_str("</article>");
}

fn html_healthcheck(
    output: &mut String,
    summary: &crate::ad_healthcheck::Summary,
    language: Language,
) {
    let t = |en, tr| language.text(en, tr);
    write!(
        output,
        "<h4>{}</h4><dl>",
        t(
            "PingCastle-compatible healthcheck",
            "PingCastle uyumlu sağlık denetimi"
        )
    )
    .unwrap();
    html_pair(
        output,
        t("Risk score", "Risk puanı"),
        &summary.score.to_string(),
    );
    html_pair(
        output,
        t("Maturity level", "Olgunluk düzeyi"),
        &summary.maturity.to_string(),
    );
    html_pair(
        output,
        t("Assessed rules", "Değerlendirilen kurallar"),
        &summary.assessed.to_string(),
    );
    html_pair(
        output,
        t("Triggered rules", "Tetiklenen kurallar"),
        &summary.risky.to_string(),
    );
    html_pair(
        output,
        t(
            "Rules without collected evidence",
            "Kanıtı toplanmayan kurallar",
        ),
        &summary.not_assessed.to_string(),
    );
    for (category, score) in &summary.categories {
        html_pair(output, category, &score.to_string());
    }
    output.push_str("</dl>");
    let triggered = summary
        .rules
        .iter()
        .filter(|rule| rule.status == "risk")
        .collect::<Vec<_>>();
    if !triggered.is_empty() {
        write!(
            output,
            "<h5>{}</h5><table><thead><tr><th>{}</th><th>{}</th><th>{}</th><th>{}</th></tr></thead><tbody>",
            t("Triggered rules", "Tetiklenen kurallar"),
            t("Rule", "Kural"),
            t("Category", "Kategori"),
            t("Points", "Puan"),
            t("Observed value", "Gözlenen değer")
        )
        .unwrap();
        for rule in triggered {
            write!(
                output,
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                escape(&format!("{} · {}", rule.id, rule.title)),
                escape(&rule.category),
                rule.points,
                escape(
                    &rule
                        .value
                        .map(|value| value.to_string())
                        .unwrap_or_default()
                )
            )
            .unwrap();
            if !rule.details.is_empty() {
                write!(
                    output,
                    "<tr><td colspan=\"4\"><pre>{}</pre></td></tr>",
                    escape(&rule.details.join("\n"))
                )
                .unwrap();
            }
        }
        output.push_str("</tbody></table>");
    }
    let gaps = summary
        .rules
        .iter()
        .filter(|rule| rule.status == "not_assessed")
        .count();
    if gaps > 0 {
        write!(
            output,
            "<details><summary>{} ({gaps})</summary><ul>",
            t(
                "Rules that need evidence outside this assessment",
                "Bu değerlendirme kapsamı dışında kanıt gerektiren kurallar"
            )
        )
        .unwrap();
        for rule in summary
            .rules
            .iter()
            .filter(|rule| rule.status == "not_assessed")
        {
            write!(
                output,
                "<li>{} · {}</li>",
                escape(&format!("{} · {}", rule.id, rule.title)),
                escape(&rule.note)
            )
            .unwrap();
        }
        output.push_str("</ul></details>");
    }
}

fn coverage_description(row: &Coverage, language: Language) -> String {
    let t = |en, tr| language.text(en, tr);
    format!(
        "{} {} · {} {} · {} B · {} {} · {} {}",
        row.entries,
        t("entries", "kayıt"),
        row.pages,
        t("pages", "sayfa"),
        row.response_bytes,
        row.range_requests,
        t("continuations", "devam sorgusu"),
        if row.complete {
            t("Complete", "Tamamlandı")
        } else {
            t("Partial", "Kısmi")
        },
        row.limit_reason
    )
}

fn html_finding(output: &mut String, finding: &Finding, language: Language, technical: bool) {
    write!(
        output,
        "<article><h3>{}</h3><p class=\"status\">{} · {}</p><dl>",
        escape(&finding.title),
        escape(severity_label(language, &finding.severity)),
        escape(status_label(language, &finding.status))
    )
    .unwrap();
    for (label, value) in finding_fields(finding, language, technical) {
        html_pair(output, label, value);
    }
    if technical {
        write!(
            output,
            "</dl><details open><summary>{}</summary><pre>{}</pre></details>",
            language.text("Observed evidence", "Gözlenen kanıt"),
            escape(&finding.evidence)
        )
        .unwrap();
    } else {
        output.push_str("</dl>");
    }
    output.push_str("</article>");
}

fn finding_fields(
    finding: &Finding,
    language: Language,
    technical: bool,
) -> Vec<(&'static str, &str)> {
    let t = |en, tr| language.text(en, tr);
    let mut rows = vec![
        (
            t("Control ID", "Kontrol kimliği"),
            finding.check_id.as_str(),
        ),
        (t("Domain", "Etki alanı"), &finding.domain),
        (
            t("Controller", "Etki alanı denetleyicisi"),
            &finding.controller,
        ),
        (
            t("Affected object", "Etkilenen nesne"),
            &finding.affected_object,
        ),
        (t("Impact", "Etki"), &finding.impact),
        (t("Remediation", "Düzeltme"), &finding.remediation),
    ];
    if technical {
        rows.extend([
            (t("Description", "Açıklama"), finding.description.as_str()),
            (
                t("Severity rationale", "Önem derecesi gerekçesi"),
                &finding.severity_reason,
            ),
            (
                t("Read-only check", "Salt okunur kontrol"),
                &finding.readonly_check,
            ),
        ]);
    }
    rows
}

fn csv_cell(output: &mut String, value: &str) {
    output.push('"');
    let leading = value
        .trim_start_matches(|ch: char| ch.is_whitespace() || ch.is_control() || ch == '\u{feff}');
    if leading.starts_with(['=', '+', '-', '@', '＝', '＋', '－', '＠']) {
        output.push('\'');
    }
    for ch in value.chars() {
        match ch {
            '"' => output.push_str("\"\""),
            '\r' | '\n' | '\t' => output.push(ch),
            ch if ch.is_control() => output.push(' '),
            ch => output.push(ch),
        }
    }
    output.push('"');
}

fn csv_row(output: &mut String, row: &[&str]) {
    for (index, value) in row.iter().enumerate() {
        if index > 0 {
            output.push(',');
        }
        csv_cell(output, value);
    }
    output.push_str("\r\n");
}

fn csv(report: &Report, language: Language) -> Result<String, String> {
    let mut output = String::new();
    csv_row(&mut output, language.text(
        "Report ID|Recorded at UTC|Truncated|Omitted findings|Domain|Controller|Control ID|Title|Severity|Status|Affected object|Description|Severity rationale|Evidence|Read-only check|Impact|Remediation",
        "Rapor kimliği|Kayıt zamanı UTC|Kesilmiş kanıt|Atlanan bulgular|Etki alanı|Etki alanı denetleyicisi|Kontrol kimliği|Başlık|Önem derecesi|Durum|Etkilenen nesne|Açıklama|Önem derecesi gerekçesi|Kanıt|Salt okunur kontrol|Etki|Düzeltme"
    ).split('|').collect::<Vec<_>>().as_slice());
    let created_at = unix_utc(report.created_at);
    let omitted = report.omitted_findings.to_string();
    for row in &report.findings {
        csv_row(
            &mut output,
            &[
                &report.id,
                &created_at,
                if report.truncated { "true" } else { "false" },
                &omitted,
                &row.domain,
                &row.controller,
                &row.check_id,
                &row.title,
                &row.severity,
                &row.status,
                &row.affected_object,
                &row.description,
                &row.severity_reason,
                &row.evidence,
                &row.readonly_check,
                &row.impact,
                &row.remediation,
            ],
        );
        within_limit(output.len())?;
    }
    // PingCastle-compatible rule results use the same columns as findings. Points map to a
    // severity band only for ordering; the score itself stays in the evidence column.
    for controller in &report.controllers {
        let Some(healthcheck) = &controller.healthcheck else {
            continue;
        };
        for rule in &healthcheck.rules {
            let value = rule
                .value
                .map(|value| value.to_string())
                .unwrap_or_default();
            let severity = match rule.points {
                0 => "info",
                1..=9 => "low",
                10..=19 => "medium",
                20..=29 => "high",
                _ => "critical",
            };
            csv_row(
                &mut output,
                &[
                    &report.id,
                    &created_at,
                    if report.truncated { "true" } else { "false" },
                    &omitted,
                    &controller.domain,
                    &controller.address,
                    &rule.id,
                    &rule.title,
                    severity,
                    &rule.status,
                    &value,
                    &format!(
                        "{} {} rule in the {} category; observed value {}",
                        rule.model, rule.category, rule.category, value
                    ),
                    &format!(
                        "{} point(s) at maturity level {}",
                        rule.points, rule.maturity
                    ),
                    &rule.details.join("; "),
                    "Read-only AD healthcheck; bounded LDAP collection",
                    &rule.note,
                    &format!("Review the {} rule with a directory administrator", rule.id),
                ],
            );
            within_limit(output.len())?;
        }
    }
    Ok(output)
}

fn json_lines(report: &Report) -> Result<String, String> {
    let mut output = String::new();
    let metadata = json!({"event":"assessment","report_id":report.id,"created_at":report.created_at,
       "scope":report.scope,"domains":report.domains,"truncated":report.truncated,
       "omitted_findings":report.omitted_findings,"controller_count":report.controllers.len(),"finding_count":report.findings.len()});
    writeln!(output, "{metadata}").unwrap();
    for controller in &report.controllers {
        let event = json!({"event":"controller","report_id":report.id,"created_at":report.created_at,"controller":controller});
        writeln!(output, "{event}").unwrap();
        within_limit(output.len())?;
    }
    for finding in &report.findings {
        let event = json!({"event":"finding","report_id":report.id,"created_at":report.created_at,"finding":finding});
        writeln!(output, "{event}").unwrap();
        within_limit(output.len())?;
    }
    Ok(output)
}

fn cef_value(output: &mut String, value: &str, header: bool) {
    for ch in value.chars() {
        match ch {
            '\\' => output.push_str("\\\\"),
            '|' if header => output.push_str("\\|"),
            '=' if !header => output.push_str("\\="),
            '\r' if !header => output.push_str("\\r"),
            '\n' if !header => output.push_str("\\n"),
            ch if ch.is_control() => output.push(' '),
            ch => output.push(ch),
        }
    }
}

fn cef(report: &Report) -> Result<String, String> {
    let mut output = String::new();
    for finding in &report.findings {
        output.push_str("CEF:0|Cumo|Active Directory|1|");
        cef_value(&mut output, &finding.check_id, true);
        output.push('|');
        cef_value(&mut output, &finding.title, true);
        let severity = if finding.status == "not_assessed" {
            0
        } else {
            severity_rank(&finding.severity)
        };
        write!(
            output,
            "|{severity}|rt={}",
            report.created_at.saturating_mul(1000)
        )
        .unwrap();
        for (key, value) in [
            ("externalId", report.id.as_str()),
            ("dhost", finding.controller.as_str()),
            ("cs1Label", "Observation status"),
            ("cs1", finding.status.as_str()),
        ] {
            write!(output, " {key}=").unwrap();
            cef_value(&mut output, value, false);
        }
        output.push('\n');
        within_limit(output.len())?;
    }
    Ok(output)
}

fn xml(report: &Report) -> Result<String, String> {
    let mut output = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<ad-assessment version="1" id="{}" created-at="{}" truncated="{}" omitted-findings="{}"><scope>{}</scope>"#,
        escape(&report.id),
        report.created_at,
        report.truncated,
        report.omitted_findings,
        escape(&report.scope)
    );
    for domain in &report.domains {
        xml_field(&mut output, "domain", domain);
    }
    for controller in &report.controllers {
        write!(output, "<controller><address>{}</address><hostname>{}</hostname><domain>{}</domain><forest>{}</forest><directory-type>{}</directory-type>",
            escape(&controller.address),escape(&controller.hostname),escape(&controller.domain),escape(&controller.forest),escape(&controller.directory_type)).unwrap();
        for (name, status) in &controller.services {
            write!(
                output,
                "<service name=\"{}\">{}</service>",
                escape(name),
                escape(status)
            )
            .unwrap();
        }
        for (name, values) in &controller.root_dse {
            write!(output, "<root-dse name=\"{}\">", escape(name)).unwrap();
            for value in values {
                xml_field(&mut output, "value", value);
            }
            output.push_str("</root-dse>");
        }
        if let Some(policy) = &controller.password_policy {
            output.push_str("<password-policy>");
            let fields = [
                ("minimum-length", policy.minimum_length.map(u64::from)),
                ("history-length", policy.history_length.map(u64::from)),
                ("lockout-threshold", policy.lockout_threshold.map(u64::from)),
                ("maximum-age-seconds", policy.maximum_age_seconds),
                ("lockout-duration-seconds", policy.lockout_duration_seconds),
                ("minimum-age-seconds", policy.minimum_age_seconds),
                ("lockout-window-seconds", policy.lockout_window_seconds),
                (
                    "machine-account-quota",
                    policy.machine_account_quota.map(u64::from),
                ),
            ];
            for (name, value) in fields {
                if let Some(value) = value {
                    write!(output, "<{name}>{value}</{name}>").unwrap();
                }
            }
            for (name, value) in [
                ("complexity-enabled", policy.complexity_enabled),
                (
                    "reversible-encryption-enabled",
                    policy.reversible_encryption_enabled,
                ),
            ] {
                if let Some(value) = value {
                    write!(output, "<{name}>{value}</{name}>").unwrap();
                }
            }
            output.push_str("</password-policy>");
        }
        for (name, metric) in &controller.inventory_metrics {
            write!(
                output,
                "<inventory-metric name=\"{}\" matched=\"{}\" readable=\"{}\"/>",
                escape(name),
                metric.matched,
                metric.readable
            )
            .unwrap();
        }
        for (name, status) in &controller.checks {
            write!(
                output,
                "<check name=\"{}\">{}</check>",
                escape(name),
                escape(status)
            )
            .unwrap();
        }
        for (name, row) in &controller.coverage {
            write!(output,"<coverage query=\"{}\" entries=\"{}\" pages=\"{}\" response-bytes=\"{}\" continuations=\"{}\" complete=\"{}\"><reason>{}</reason></coverage>",
                escape(name),row.entries,row.pages,row.response_bytes,row.range_requests,row.complete,escape(&row.limit_reason)).unwrap();
        }
        if let Some(summary) = &controller.healthcheck {
            write!(
                output,
                "<healthcheck score=\"{}\" maturity=\"{}\" assessed=\"{}\" triggered=\"{}\" not-assessed=\"{}\">",
                summary.score,
                summary.maturity,
                summary.assessed,
                summary.risky,
                summary.not_assessed
            )
            .unwrap();
            for (category, score) in &summary.categories {
                write!(
                    output,
                    "<category name=\"{}\" score=\"{}\"/>",
                    escape(category),
                    score
                )
                .unwrap();
            }
            for rule in &summary.rules {
                write!(
                    output,
                    "<rule id=\"{}\" category=\"{}\" model=\"{}\" status=\"{}\" points=\"{}\" maturity=\"{}\" source=\"{}\">",
                    escape(&rule.id),
                    escape(&rule.category),
                    escape(&rule.model),
                    escape(&rule.status),
                    rule.points,
                    rule.maturity,
                    escape(&rule.source)
                )
                .unwrap();
                if let Some(value) = rule.value {
                    write!(output, "<value>{value}</value>").unwrap();
                }
                for detail in &rule.details {
                    write!(output, "<detail>{}</detail>", escape(detail)).unwrap();
                }
                if !rule.note.is_empty() {
                    write!(output, "<note>{}</note>", escape(&rule.note)).unwrap();
                }
                output.push_str("</rule>");
            }
            output.push_str("</healthcheck>");
        }
        output.push_str("</controller>");
        within_limit(output.len())?;
    }
    for finding in &report.findings {
        output.push_str("<finding>");
        for (name, value) in [
            ("control", finding.check_id.as_str()),
            ("title", &finding.title),
            ("severity", &finding.severity),
            ("status", &finding.status),
            ("controller", &finding.controller),
            ("domain", &finding.domain),
            ("affected-object", &finding.affected_object),
            ("description", &finding.description),
            ("severity-reason", &finding.severity_reason),
            ("read-only-check", &finding.readonly_check),
            ("evidence", &finding.evidence),
            ("impact", &finding.impact),
            ("remediation", &finding.remediation),
        ] {
            xml_field(&mut output, name, value);
        }
        output.push_str("</finding>");
        within_limit(output.len())?;
    }
    output.push_str("</ad-assessment>");
    Ok(output)
}

fn xml_field(output: &mut String, name: &str, value: &str) {
    write!(output, "<{name}>{}</{name}>", escape(value)).unwrap();
}

#[cfg(test)]
mod tests;
