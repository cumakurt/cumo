// SPDX-License-Identifier: AGPL-3.0-only
use super::{Language, docx::stored_zip, escape, within_limit};
use crate::ad::{DcReport, DomainAdminMembership, Report};
use std::fmt::Write;

pub(super) const MIME: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";

const XML: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#;
const MAIN_NS: &str = "http://schemas.openxmlformats.org/spreadsheetml/2006/main";
const REL_NS: &str = "http://schemas.openxmlformats.org/officeDocument/2006/relationships";
const PACKAGE_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const CONTENT_NS: &str = "http://schemas.openxmlformats.org/package/2006/content-types";

struct Sheet {
    name: &'static str,
    entries: String,
}

impl Sheet {
    fn new(name: &'static str, headers: &[&str]) -> Self {
        let mut sheet = Self {
            name,
            entries: format!(r#"{XML}<worksheet xmlns="{MAIN_NS}"><sheetData>"#),
        };
        sheet.row(headers);
        sheet
    }

    fn row(&mut self, values: &[&str]) {
        self.entries.push_str("<row>");
        for value in values {
            // Directory strings are literal text even when they begin with a formula character.
            write!(
                self.entries,
                r#"<c t="inlineStr"><is><t xml:space="preserve">{}</t></is></c>"#,
                escape(value)
            )
            .unwrap();
        }
        self.entries.push_str("</row>");
    }
}

fn roster_status(language: Language, completed: bool, omitted: usize) -> &'static str {
    if completed && omitted == 0 {
        language.text("Complete", "Tamamlandı")
    } else {
        language.text("Partial", "Kısmi")
    }
}

fn admin_rows(
    sheet: &mut Sheet,
    dc: &DcReport,
    group: Option<&DomainAdminMembership>,
    language: Language,
) {
    let Some(group) = group else {
        sheet.row(&[
            &dc.address,
            &dc.domain,
            "",
            "",
            language.text("Not assessed", "Değerlendirilmedi"),
            "",
        ]);
        return;
    };
    let omitted = group.omitted_members.to_string();
    let status = roster_status(language, group.complete, group.omitted_members);
    let members = group.direct_members.iter().map(String::as_str);
    for member in members.chain(group.direct_members.is_empty().then_some("")) {
        sheet.row(&[
            &dc.address,
            &dc.domain,
            &group.group_dn,
            member,
            status,
            &omitted,
        ]);
    }
}

pub(super) fn render(report: &Report, language: Language) -> Result<Vec<u8>, String> {
    let t = |en, tr| language.text(en, tr);
    let dc_header = t("Controller", "Etki alanı denetleyicisi");
    let domain = t("Domain", "Etki alanı");
    let status = t("Status", "Durum");
    let omitted = t("Omitted", "Atlanan");
    let admin_headers = &[
        dc_header,
        domain,
        t("Group DN", "Grup DN"),
        t("Direct member DN", "Doğrudan üye DN"),
        status,
        omitted,
    ];
    let mut users = Sheet::new(
        "Users",
        &[
            dc_header,
            domain,
            t("Account", "Hesap"),
            t("Display name", "Görünen ad"),
            "UPN",
            status,
        ],
    );
    let mut domain_admins = Sheet::new("Domain Admins", admin_headers);
    let mut enterprise_admins = Sheet::new("Enterprise Admins", admin_headers);
    let mut objects = [
        (
            "VisibleGroups",
            Sheet::new("Groups", &[dc_header, domain, t("Name", "Ad")]),
        ),
        (
            "VisibleComputers",
            Sheet::new(
                "Computers",
                &[
                    dc_header,
                    domain,
                    t("Name", "Ad"),
                    t("Operating system", "İşletim sistemi"),
                ],
            ),
        ),
        (
            "VisibleGroupPolicies",
            Sheet::new("GPOs", &[dc_header, domain, t("Name", "Ad")]),
        ),
        (
            "VisibleOrganizationalUnits",
            Sheet::new("OUs", &[dc_header, domain, "DN"]),
        ),
    ];
    let mut healthcheck = Sheet::new(
        "Healthcheck",
        &[
            dc_header,
            domain,
            t("Rule", "Kural"),
            t("Category", "Kategori"),
            t("Model", "Model"),
            status,
            t("Points", "Puan"),
            t("Observed value", "Gözlenen değer"),
            t("Threshold", "Eşik"),
            t("Maturity", "Olgunluk"),
            t("Source", "Kaynak"),
            t("Details", "Ayrıntılar"),
            t("Note", "Not"),
        ],
    );
    let mut coverage = Sheet::new(
        "Coverage",
        &[
            t("Report ID", "Rapor kimliği"),
            dc_header,
            domain,
            t("Sheet", "Sayfa"),
            status,
            t("Recorded", "Kaydedilen"),
            omitted,
            t("Details", "Ayrıntılar"),
        ],
    );
    if report.controllers.is_empty() {
        coverage.row(&[
            &report.id,
            "",
            "",
            "",
            t("Not assessed", "Değerlendirilmedi"),
            "",
            "",
            t("No controllers recorded", "Denetleyici kaydedilmedi"),
        ]);
    }

    for dc in &report.controllers {
        let roster = dc.named_inventory.as_ref();
        let mut cover = |sheet: &str, key: &str, counts: Option<(usize, usize)>, details: &str| {
            let completed = dc
                .checks
                .get(key)
                .is_some_and(|state| state == "search_completed");
            let (status, recorded, omitted) =
                match counts.filter(|_| completed || dc.coverage.contains_key(key)) {
                    Some((recorded, omitted)) => (
                        roster_status(language, completed, omitted),
                        recorded.to_string(),
                        omitted.to_string(),
                    ),
                    None => (
                        t("Not assessed", "Değerlendirilmedi"),
                        String::new(),
                        String::new(),
                    ),
                };
            coverage.row(&[
                &report.id,
                &dc.address,
                &dc.domain,
                sheet,
                status,
                &recorded,
                &omitted,
                details,
            ]);
        };
        for user in roster.into_iter().flat_map(|roster| &roster.users) {
            users.row(&[
                &dc.address,
                &dc.domain,
                &user.account,
                user.display_name.as_deref().unwrap_or_default(),
                user.principal_name.as_deref().unwrap_or_default(),
                match user.enabled {
                    Some(true) => t("Enabled", "Etkin"),
                    Some(false) => t("Disabled", "Devre dışı"),
                    None => t("Not recorded", "Kaydedilmedi"),
                },
            ]);
            within_limit(users.entries.len())?;
        }
        cover(
            users.name,
            "VisibleUsers",
            roster.map(|roster| (roster.users.len(), roster.omitted_users)),
            "",
        );
        for (key, sheet) in &mut objects {
            let objects = roster.and_then(|roster| roster.objects.get(*key));
            for object in objects.into_iter().flat_map(|objects| &objects.entries) {
                let mut values = vec![dc.address.as_str(), &dc.domain, &object.name];
                if *key == "VisibleComputers" {
                    values.push(object.detail.as_deref().unwrap_or_default());
                }
                sheet.row(&values);
                within_limit(sheet.entries.len())?;
            }
            cover(
                sheet.name,
                key,
                objects.map(|list| (list.entries.len(), list.omitted)),
                "",
            );
        }

        for (key, group, sheet) in [
            (
                "DomainAdmins",
                roster.and_then(|r| r.domain_admins.as_ref()),
                &mut domain_admins,
            ),
            (
                "EnterpriseAdmins",
                roster.and_then(|r| r.enterprise_admins.as_ref()),
                &mut enterprise_admins,
            ),
        ] {
            admin_rows(sheet, dc, group, language);
            let details = if key == "EnterpriseAdmins"
                && !dc.forest.is_empty()
                && !dc.forest.eq_ignore_ascii_case(&dc.domain)
            {
                t(
                    "Requires a controller in the forest root domain",
                    "Orman kökündeki etki alanının denetleyicisi gerekli",
                )
            } else {
                t("Direct members", "Doğrudan üyeler")
            };
            cover(
                sheet.name,
                key,
                group.map(|group| (group.direct_members.len(), group.omitted_members)),
                details,
            );
        }
        if let Some(summary) = &dc.healthcheck {
            let address = dc.address.as_str();
            for rule in &summary.rules {
                healthcheck.row(&[
                    address,
                    &dc.domain,
                    &rule.id,
                    &rule.category,
                    &rule.model,
                    &rule.status,
                    &rule.points.to_string(),
                    &rule
                        .value
                        .map(|value| value.to_string())
                        .unwrap_or_default(),
                    &rule
                        .threshold
                        .map(|value| value.to_string())
                        .unwrap_or_default(),
                    &rule.maturity.to_string(),
                    &rule.source,
                    &rule.details.join("; "),
                    &rule.note,
                ]);
                within_limit(healthcheck.entries.len())?;
            }
        }
        within_limit(
            users.entries.len()
                + domain_admins.entries.len()
                + enterprise_admins.entries.len()
                + healthcheck.entries.len()
                + objects
                    .iter()
                    .map(|(_, sheet)| sheet.entries.len())
                    .sum::<usize>()
                + coverage.entries.len(),
        )?;
    }

    let [(_, groups), (_, computers), (_, gpos), (_, ous)] = objects;
    package([
        users,
        groups,
        domain_admins,
        enterprise_admins,
        computers,
        gpos,
        ous,
        healthcheck,
        coverage,
    ])
}

fn package(sheets: impl IntoIterator<Item = Sheet>) -> Result<Vec<u8>, String> {
    let mut types = format!(
        r#"{XML}<Types xmlns="{CONTENT_NS}"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>"#
    );
    let root = format!(
        r#"{XML}<Relationships xmlns="{PACKAGE_NS}"><Relationship Id="rId1" Type="{REL_NS}/officeDocument" Target="xl/workbook.xml"/></Relationships>"#
    );
    let mut workbook = format!(r#"{XML}<workbook xmlns="{MAIN_NS}" xmlns:r="{REL_NS}"><sheets>"#);
    let mut relationships = format!(r#"{XML}<Relationships xmlns="{PACKAGE_NS}">"#);
    let mut parts = Vec::new();
    for (index, mut sheet) in sheets.into_iter().enumerate() {
        let id = index + 1;
        let target = format!("worksheets/sheet{id}.xml");
        write!(
            workbook,
            r#"<sheet name="{}" sheetId="{id}" r:id="rId{id}"/>"#,
            sheet.name
        )
        .unwrap();
        write!(
            relationships,
            r#"<Relationship Id="rId{id}" Type="{REL_NS}/worksheet" Target="{target}"/>"#
        )
        .unwrap();
        write!(types, r#"<Override PartName="/xl/{target}" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>"#).unwrap();
        sheet.entries.push_str("</sheetData></worksheet>");
        parts.push((format!("xl/{target}"), sheet.entries));
    }
    workbook.push_str("</sheets></workbook>");
    relationships.push_str("</Relationships>");
    types.push_str("</Types>");
    parts.extend([
        ("[Content_Types].xml".into(), types),
        ("_rels/.rels".into(), root),
        ("xl/workbook.xml".into(), workbook),
        ("xl/_rels/workbook.xml.rels".into(), relationships),
    ]);
    // Each stored ZIP entry adds at most 76 bytes plus twice its filename.
    within_limit(
        22 + parts
            .iter()
            .map(|(name, xml)| 76 + 2 * name.len() + xml.len())
            .sum::<usize>(),
    )?;
    let records: Vec<_> = parts
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_bytes()))
        .collect();
    Ok(stored_zip(&records))
}
