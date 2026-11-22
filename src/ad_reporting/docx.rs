// SPDX-License-Identifier: AGPL-3.0-only
//! Minimal OOXML document with three fixed records in an uncompressed ZIP package.
use super::{
    Language, Report, coverage_description, escape, finding_fields, inventory_lines, limitation,
    no_findings, policy_lines, priorities, severity_label, status_label, title, within_limit,
};
use std::fmt::Write;

pub(super) const MIME: &str =
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document";

const TYPES: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
</Types>"#;
const RELS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>"#;

pub(super) fn render(
    report: &Report,
    language: Language,
    technical: bool,
) -> Result<Vec<u8>, String> {
    let t = |en, tr| language.text(en, tr);
    let mut xml = String::from(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>"#,
    );
    paragraph(&mut xml, title(language, technical), Some(36));
    for (label, value) in super::summary(report, language) {
        field(&mut xml, label, &value);
    }
    paragraph(&mut xml, limitation(language), None);

    if technical {
        paragraph(
            &mut xml,
            t(
                "Controllers and collection coverage",
                "Denetleyiciler ve veri toplama kapsamı",
            ),
            Some(28),
        );
        for dc in &report.controllers {
            paragraph(
                &mut xml,
                &format!("{} · {}", dc.address, dc.hostname),
                Some(24),
            );
            field(&mut xml, t("Domain", "Etki alanı"), &dc.domain);
            field(&mut xml, t("Forest", "Orman"), &dc.forest);
            field(
                &mut xml,
                t("Directory type", "Dizin türü"),
                &dc.directory_type,
            );
            for (name, value) in &dc.services {
                field(&mut xml, name, value);
            }
            for (name, status) in &dc.checks {
                field(&mut xml, name, status_label(language, status));
            }
            for (name, coverage) in &dc.coverage {
                field(&mut xml, name, &coverage_description(coverage, language));
            }
            for (label, value) in policy_lines(dc, language) {
                field(&mut xml, label, &value);
            }
            for (label, value) in inventory_lines(dc, language) {
                field(&mut xml, label, &value);
            }
            for (name, values) in &dc.root_dse {
                field(&mut xml, &format!("RootDSE / {name}"), &values.join(", "));
            }
            within_limit(xml.len())?;
        }
    }

    paragraph(
        &mut xml,
        if technical {
            t("Recorded findings", "Kayıtlı bulgular")
        } else {
            t("Remediation priorities", "Düzeltme öncelikleri")
        },
        Some(28),
    );
    let rows = if technical {
        report.findings.iter().collect()
    } else {
        priorities(report)
    };
    if rows.is_empty() {
        paragraph(&mut xml, no_findings(language), None);
    }
    if !technical {
        paragraph(
            &mut xml,
            t(
                "Up to 20 observed items ordered by recorded severity.",
                "Kayıtlı önem derecesine göre en çok 20 gözlem.",
            ),
            None,
        );
    }
    for row in rows {
        paragraph(&mut xml, &row.title, Some(24));
        paragraph(
            &mut xml,
            &format!(
                "{} · {}",
                severity_label(language, &row.severity),
                status_label(language, &row.status)
            ),
            None,
        );
        for (label, value) in finding_fields(row, language, technical) {
            field(&mut xml, label, value);
        }
        if technical {
            field(
                &mut xml,
                t("Observed evidence", "Gözlenen kanıt"),
                &row.evidence,
            );
        }
        within_limit(xml.len())?;
    }
    xml.push_str("</w:body></w:document>");
    within_limit(xml.len())?;
    Ok(stored_zip(&[
        ("[Content_Types].xml", TYPES.as_bytes()),
        ("_rels/.rels", RELS.as_bytes()),
        ("word/document.xml", xml.as_bytes()),
    ]))
}

fn field(xml: &mut String, label: &str, value: &str) {
    paragraph(xml, &format!("{label}: {value}"), None);
}

fn paragraph(xml: &mut String, value: &str, heading_size: Option<u8>) {
    xml.push_str("<w:p><w:r>");
    if let Some(size) = heading_size {
        write!(xml, "<w:rPr><w:b/><w:sz w:val=\"{size}\"/></w:rPr>").unwrap();
    }
    for (index, line) in value.split('\n').enumerate() {
        if index != 0 {
            xml.push_str("<w:br/>");
        }
        write!(xml, "<w:t xml:space=\"preserve\">{}</w:t>", escape(line)).unwrap();
    }
    xml.push_str("</w:r></w:p>");
}

// ZIP's IEEE CRC-32, used only to detect corrupted document records.
fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = u32::MAX;
    for &byte in bytes {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    !crc
}

fn push16(output: &mut Vec<u8>, values: &[u16]) {
    for value in values {
        output.extend_from_slice(&value.to_le_bytes());
    }
}

fn push32(output: &mut Vec<u8>, values: &[u32]) {
    for value in values {
        output.extend_from_slice(&value.to_le_bytes());
    }
}

pub(super) fn stored_zip(records: &[(&str, &[u8])]) -> Vec<u8> {
    let mut output = Vec::new();
    let mut directory = Vec::new();
    for &(name, contents) in records {
        // Fixed ASCII filenames, no compression, extras, comments or attributes.
        let offset = output.len() as u32;
        let namesize = name.len() as u16;
        let size = contents.len() as u32;
        let crc = crc32(contents);
        let flags_method_time_and_date = [0, 0, 0, 33]; // 1980-01-01
        push32(&mut output, &[0x0403_4b50]);
        push16(&mut output, &[20]);
        push16(&mut output, &flags_method_time_and_date);
        push32(&mut output, &[crc, size, size]);
        push16(&mut output, &[namesize, 0]);
        output.extend_from_slice(name.as_bytes());
        output.extend_from_slice(contents);

        push32(&mut directory, &[0x0201_4b50]);
        push16(&mut directory, &[20, 20]);
        push16(&mut directory, &flags_method_time_and_date);
        push32(&mut directory, &[crc, size, size]);
        push16(&mut directory, &[namesize, 0, 0, 0, 0]);
        push32(&mut directory, &[0, offset]);
        directory.extend_from_slice(name.as_bytes());
    }
    let offset = output.len() as u32;
    output.extend_from_slice(&directory);
    push32(&mut output, &[0x0605_4b50]);
    let records = records.len() as u16;
    push16(&mut output, &[0, 0, records, records]);
    push32(&mut output, &[directory.len() as u32, offset]);
    push16(&mut output, &[0]);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn zip_has_compatible_layout_and_integrity_fields() {
        let zip = stored_zip(&[("a", b"123456789"), ("b", b"other"), ("c", b"")]);
        assert_eq!(&zip[..4], b"PK\x03\x04");
        assert_eq!(&zip[14..18], &0xcbf4_3926_u32.to_le_bytes());
        assert_eq!(&zip[30..40], b"a123456789");
        let end = zip.len() - 22;
        assert_eq!(&zip[end..end + 4], b"PK\x05\x06");
        assert_eq!(&zip[end + 8..end + 12], &[3, 0, 3, 0]);
        let directory = u32::from_le_bytes(zip[end + 16..end + 20].try_into().unwrap()) as usize;
        assert_eq!(&zip[directory..directory + 4], b"PK\x01\x02");
    }
}
