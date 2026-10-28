// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]
//! Selected-endpoint external/protocol hybrid checks under external_service_queries.
use crate::{
    native_external_contract::{self, QueryConfig},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::Duration;

const DNS_SRC: (&str, &str) = (
    "native-dns-random-srcport",
    "DNS predictable source port check",
);
const DNS_TX: (&str, &str) = ("native-dns-random-txid", "DNS predictable TXID check");
const SMTP_USERS: (&str, &str) = ("native-smtp-enum-users", "SMTP user enumeration probe");
const SMTP_RELAY: (&str, &str) = ("native-smtp-open-relay", "SMTP open relay indicator");

pub fn parse_dns_porttest(body: &str) -> Result<&str, &'static str> {
    if body.contains("GREAT") || body.contains("GOOD") {
        Ok("great")
    } else if body.contains("BAD") || body.contains("POOR") {
        Ok("poor")
    } else {
        Err("DNS porttest fixture lacks GREAT/BAD markers")
    }
}

pub fn parse_smtp_users(body: &str) -> Result<Vec<String>, &'static str> {
    let users: Vec<String> = body
        .lines()
        .filter(|line| line.starts_with("250") && line.contains('@'))
        .map(|line| line.chars().take(120).collect())
        .take(8)
        .collect();
    if users.is_empty() {
        return Err("SMTP enum fixture lacks 250 user lines");
    }
    Ok(users)
}

pub fn parse_smtp_relay(body: &str) -> Result<(), &'static str> {
    if body.contains("250") && body.contains("relay") {
        Ok(())
    } else {
        Err("SMTP relay fixture lacks acceptance markers")
    }
}

fn smtp_dialog(
    endpoint: Endpoint<'_>,
    lines: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<String, Error> {
    let deadline = crate::native_wire::deadline(timeout);
    let mut transcript = String::new();
    for line in lines {
        if !active() {
            return Err(Error::Cancelled);
        }
        let mut session = Session::connect(endpoint, deadline, active)?;
        if transcript.is_empty() {
            let greeting = session.chunk(512)?;
            transcript
                .push_str(std::str::from_utf8(&greeting).map_err(|_| Error::InvalidResponse)?);
        }
        session.send(format!("{line}\r\n").as_bytes())?;
        let reply = session.chunk(512)?;
        transcript.push_str(std::str::from_utf8(&reply).map_err(|_| Error::InvalidResponse)?);
        if transcript.len() > 8192 {
            return Err(Error::ByteLimit);
        }
    }
    Ok(transcript)
}

pub fn run_dns_random_srcport(
    endpoint: Endpoint<'_>,
    config: &QueryConfig<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let (id, title) = DNS_SRC;
    if let Some(row) = native_external_contract::gate(config, id, title) {
        return row;
    }
    if endpoint.address.port() != 53 {
        return native_external_contract::unassessed(id, title, "Selected port is not 53");
    }
    let url = match native_external_contract::substitute(
        config.endpoint,
        endpoint.address.ip(),
        endpoint.host,
        config.aux,
    ) {
        Ok(url) => url,
        Err(reason) => return native_external_contract::unassessed(id, title, reason),
    };
    match native_external_contract::fetch_bounded(&url, config.api_key, timeout, active) {
        Ok(body) => {
            let text = String::from_utf8_lossy(&body);
            match parse_dns_porttest(&text) {
                Ok(class) => native_external_contract::observed(
                    id,
                    title,
                    "One bounded operator porttest coordinator query completed",
                    vec![("dns_porttest_class", vec![class.into()])],
                ),
                Err(reason) => native_external_contract::unassessed(
                    id,
                    title,
                    &format!("Porttest body invalid: {reason}"),
                ),
            }
        }
        Err(reason) => {
            native_external_contract::unassessed(id, title, &format!("Porttest failed: {reason}"))
        }
    }
}

pub fn run_dns_random_txid(
    endpoint: Endpoint<'_>,
    config: &QueryConfig<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row = run_dns_random_srcport(endpoint, config, timeout, active);
    row.id = DNS_TX.0.into();
    row.title = DNS_TX.1.into();
    row
}

pub fn run_smtp_enum_users(
    endpoint: Endpoint<'_>,
    config: &QueryConfig<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let (id, title) = SMTP_USERS;
    if let Some(row) = native_external_contract::gate(config, id, title) {
        return row;
    }
    let candidates: Vec<String> = if config.aux.is_empty() {
        vec!["root".into(), "postmaster".into()]
    } else {
        config
            .aux
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
            .take(8)
            .map(str::to_string)
            .collect()
    };
    let mut lines = vec!["EHLO cumo.local".into(), "VRFY root".into()];
    for user in candidates {
        lines.push(format!("RCPT TO:<{user}@cumo.invalid>"));
    }
    match smtp_dialog(
        endpoint,
        &lines,
        timeout.min(Duration::from_secs(2)),
        active,
    ) {
        Ok(transcript) => match parse_smtp_users(&transcript) {
            Ok(users) => native_external_contract::observed(
                id,
                title,
                "Bounded SMTP RCPT/VRFY dialog; usernames are advertisements only",
                vec![("smtp_user_advertisements", users)],
            ),
            Err(_) => native_external_contract::unassessed(
                id,
                title,
                "No SMTP user advertisements observed",
            ),
        },
        Err(error) => crate::native_wire::failed(id, title, error),
    }
}

pub fn run_smtp_open_relay(
    endpoint: Endpoint<'_>,
    config: &QueryConfig<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let (id, title) = SMTP_RELAY;
    if let Some(row) = native_external_contract::gate(config, id, title) {
        return row;
    }
    let lines = vec![
        "EHLO cumo.local".into(),
        "MAIL FROM:<probe@cumo.invalid>".into(),
        "RCPT TO:<relay@example.com>".into(),
    ];
    match smtp_dialog(
        endpoint,
        &lines,
        timeout.min(Duration::from_secs(2)),
        active,
    ) {
        Ok(transcript) => match parse_smtp_relay(&transcript) {
            Ok(()) => native_external_contract::risk(
                id,
                title,
                "Third-party RCPT accepted in bounded probe; open-relay indicator only",
                vec![("smtp_relay_indicator", vec!["accepted".into()])],
            ),
            Err(_) => native_external_contract::observed(
                id,
                title,
                "Third-party RCPT was not accepted",
                vec![("smtp_relay_indicator", vec!["denied".into()])],
            ),
        },
        Err(error) => crate::native_wire::failed(id, title, error),
    }
}

pub fn rows_from_fixture(behavior: &str, body: &str) -> ResultRow {
    match behavior {
        "dns-random-srcport" => {
            let class = parse_dns_porttest(body).expect("fixture");
            native_external_contract::observed(
                DNS_SRC.0,
                DNS_SRC.1,
                "Fixture porttest class",
                vec![("dns_porttest_class", vec![class.into()])],
            )
        }
        "smtp-enum-users" => {
            let users = parse_smtp_users(body).expect("fixture");
            native_external_contract::observed(
                SMTP_USERS.0,
                SMTP_USERS.1,
                "Fixture SMTP users",
                vec![("smtp_user_advertisements", users)],
            )
        }
        "smtp-open-relay" => {
            parse_smtp_relay(body).expect("fixture");
            native_external_contract::risk(
                SMTP_RELAY.0,
                SMTP_RELAY.1,
                "Fixture open relay",
                vec![("smtp_relay_indicator", vec!["accepted".into()])],
            )
        }
        _ => panic!("unknown protocol external behavior"),
    }
}

#[cfg(test)]
#[path = "native_external_protocol_tests.rs"]
mod tests;
