// SPDX-License-Identifier: AGPL-3.0-only
//! Single Informix SELECT (Advanced or fixed metadata) with mandatory redaction.
//!
//! Requires `secret_extraction` or extended checks plus one supplied audit
//! account. Cell values are replaced with `[redacted]` except safe metadata
//! column names from the fixed default query.
use crate::{
    auth::AuditConfig,
    native_informix_session::{self, MAX_ROWS},
    native_wire::Endpoint,
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-informix-query";
const TITLE: &str = "Informix bounded SELECT advertisements";
const EVIDENCE: &str = "One explicit audit SQLI session under secret_extraction or extended checks ran a single SELECT (operator-supplied Advanced query or the fixed DBINFO hostname/version metadata query). At most 32 rows are retained; non-metadata cell values are replaced with [redacted] before ResultRow construction. Credentials and raw cell bytes never enter evidence, details or export.";
const DEFAULT_SQL: &str =
    "SELECT FIRST 1 DBINFO('dbhostname') hostname, DBINFO('version','full') version FROM systables";
const REDACTED: &str = "[redacted]";
const SAFE_COLUMNS: &[&str] = &["hostname", "version", "server_version", "dbhostname"];

pub fn validate_audit(audit: &AuditConfig) -> Result<(), String> {
    crate::native_informix_tables::validate_audit(audit)
}

pub fn validate_query(query: &str) -> Result<(), String> {
    if query.is_empty() {
        return Ok(());
    }
    native_informix_session::validate_select(query)
}

fn redact(column: &str, value: &str) -> String {
    let lower = column.to_ascii_lowercase();
    if SAFE_COLUMNS.iter().any(|name| lower == *name)
        && value.len() <= 128
        && !value.chars().any(char::is_control)
    {
        value.to_owned()
    } else {
        REDACTED.into()
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    instance: &str,
    database: &str,
    query: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if let Err(reason) = validate_audit(audit) {
        return vec![native_informix_session::unassessed(ID, TITLE, &reason)];
    }
    if let Err(reason) = validate_query(query) {
        return vec![native_informix_session::unassessed(ID, TITLE, &reason)];
    }
    if !endpoint.is_unicast() {
        return vec![native_informix_session::unassessed(
            ID,
            TITLE,
            "selected endpoint is not unicast",
        )];
    }
    let instance = if instance.is_empty() {
        "nmap_probe"
    } else {
        instance
    };
    let database = if database.is_empty() {
        "sysmaster"
    } else {
        database
    };
    let sql = if query.trim().is_empty() {
        DEFAULT_SQL
    } else {
        query.trim()
    };
    match native_informix_session::run_select(
        endpoint,
        &audit.usernames[0],
        &audit.passwords[0],
        instance,
        database,
        sql,
        timeout,
        active,
    ) {
        Ok(result) => {
            let mut ads = Vec::new();
            for row in result.rows.into_iter().take(MAX_ROWS) {
                let mut parts = Vec::new();
                for (index, value) in row.into_iter().enumerate() {
                    let name = result
                        .columns
                        .get(index)
                        .map(|c| c.name.as_str())
                        .unwrap_or("col");
                    parts.push(format!("{name}={}", redact(name, &value)));
                }
                if !parts.is_empty() {
                    ads.push(parts.join(" "));
                }
            }
            let mut details = BTreeMap::new();
            details.insert("Database".into(), vec![database.into()]);
            details.insert(
                "Query".into(),
                vec![if query.trim().is_empty() {
                    "fixed DBINFO metadata".into()
                } else {
                    "operator-supplied SELECT".into()
                }],
            );
            details.insert("Result advertisements".into(), ads);
            details.insert(
                "Redaction".into(),
                vec![format!(
                    "Non-metadata cells replaced with {REDACTED}; at most {MAX_ROWS} rows"
                )],
            );
            vec![native_informix_session::observed(
                ID, TITLE, EVIDENCE, details,
            )]
        }
        Err(crate::native_wire::Error::Cancelled) => Vec::new(),
        Err(error) => vec![native_informix_session::unassessed(
            ID,
            TITLE,
            error.reason(),
        )],
    }
}

#[cfg(test)]
#[path = "native_informix_query_tests.rs"]
mod tests;
