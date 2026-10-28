// SPDX-License-Identifier: AGPL-3.0-only
//! Informix systables/syscolumns schema advertisements (no user-row dumps).
//!
//! Requires `secret_extraction` or extended checks plus one supplied audit
//! account. Retains table/column names and advertised row counts only.
use crate::{
    auth::AuditConfig,
    native_informix_session::{self, MAX_ROWS},
    native_wire::Endpoint,
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-informix-tables";
const TITLE: &str = "Informix table/column schema advertisements";
const EVIDENCE: &str = "One explicit audit SQLI session under secret_extraction or extended checks ran a fixed read-only systables/syscolumns SELECT FIRST 32 for user tables (tabid>99, tabtype=T). Retained fields are table name, column name and advertised nrows only; no SELECT * row dump of user data. Credentials never enter ResultRow evidence or details.";
const SQL: &str = "SELECT FIRST 32 cast(tabname as char(20)) table_name, cast(colname as char(20)) column_name, cast(cast(nrows as int) as char(20)) row_count FROM informix.systables st, informix.syscolumns sc WHERE sc.tabid = st.tabid and st.tabid > 99 and st.tabtype='T' ORDER BY table_name, column_name";

pub fn validate_audit(audit: &AuditConfig) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.usernames.len() != 1
        || audit.passwords.len() != 1
        || audit.usernames[0].is_empty()
        || audit.usernames[0].len() > 64
        || audit.passwords[0].len() > 64
        || [&audit.usernames[0], &audit.passwords[0]]
            .iter()
            .any(|v| v.chars().any(char::is_control))
    {
        return Err(
            "Informix tables requires an enabled audit with exactly one username/password pair and factory defaults disabled"
                .into(),
        );
    }
    Ok(())
}

pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    instance: &str,
    database: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if let Err(reason) = validate_audit(audit) {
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
    match native_informix_session::run_select(
        endpoint,
        &audit.usernames[0],
        &audit.passwords[0],
        instance,
        database,
        SQL,
        timeout,
        active,
    ) {
        Ok(result) => {
            let mut ads = Vec::new();
            for row in result.rows.into_iter().take(MAX_ROWS) {
                if row.len() >= 2 {
                    let table = row[0].chars().take(64).collect::<String>();
                    let column = row[1].chars().take(64).collect::<String>();
                    let count = row.get(2).map(|v| v.chars().take(16).collect::<String>());
                    ads.push(match count {
                        Some(count) if !count.is_empty() => {
                            format!("{table}.{column} rows={count}")
                        }
                        _ => format!("{table}.{column}"),
                    });
                }
            }
            let mut details = BTreeMap::new();
            details.insert("Database".into(), vec![database.into()]);
            details.insert("Schema advertisements".into(), ads);
            details.insert(
                "Coverage".into(),
                vec![format!(
                    "At most {MAX_ROWS} table/column ads from fixed systables join; user data rows discarded"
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
#[path = "native_informix_tables_tests.rs"]
mod tests;
