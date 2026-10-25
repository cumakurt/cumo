// SPDX-License-Identifier: AGPL-3.0-only
//! Advertised mail NTLM Type-1/Type-2 metadata. No Type-3 or credentials.
use crate::{
    native_wire::{Error, Session},
    protocol_checks::ResultRow,
};
use std::collections::BTreeMap;
fn advertised(protocol: &str, capabilities: &BTreeMap<String, Vec<String>>) -> bool {
    capabilities
        .get(if protocol == "SMTP" {
            "EHLO capabilities"
        } else {
            "Capabilities"
        })
        .into_iter()
        .flatten()
        .any(|line| {
            if protocol == "IMAP" {
                return line
                    .split_whitespace()
                    .any(|value| value.eq_ignore_ascii_case("AUTH=NTLM"));
            }
            let normalized = line.replacen('=', " ", 1);
            let mut words = normalized.split_whitespace();
            words.next().is_some_and(|word| {
                word.eq_ignore_ascii_case(if protocol == "SMTP" { "AUTH" } else { "SASL" })
            }) && words.any(|word| word.eq_ignore_ascii_case("NTLM"))
        })
}
fn continuation(protocol: &str, line: &str) -> bool {
    if protocol == "SMTP" {
        line == "334" || line.starts_with("334 ")
    } else {
        line == "+" || line.starts_with("+ ")
    }
}
fn exchange(
    session: &mut Session<'_>,
    protocol: &str,
) -> Result<BTreeMap<String, Vec<String>>, Error> {
    session.send(if protocol == "IMAP" {
        b"cumo2 AUTHENTICATE NTLM\r\n"
    } else {
        b"AUTH NTLM\r\n"
    })?;
    if !continuation(protocol, &session.line()?) {
        return Err(Error::InvalidResponse);
    }
    let type1 = crate::digest::base64_encode(&crate::auth_attempt::ntlm_type1());
    session.send(format!("{type1}\r\n").as_bytes())?;
    let line = session.line()?;
    let encoded = if protocol == "SMTP" {
        line.strip_prefix("334 ")
    } else {
        line.strip_prefix("+ ")
    }
    .ok_or(Error::InvalidResponse)?;
    crate::native_ntlm::parse_base64(encoded)
}
pub fn assess(
    session: &mut Session<'_>,
    protocol: &str,
    capabilities: &BTreeMap<String, Vec<String>>,
) -> Option<ResultRow> {
    if !advertised(protocol, capabilities) {
        return None;
    }
    let id = format!("native-{}-ntlm-info", protocol.to_ascii_lowercase());
    let title = format!("{protocol} NTLM target metadata");
    Some(match exchange(session,protocol) {
        Ok(details)=>ResultRow {id,title,status:"observed".into(),severity:"info".into(),details,
            evidence:"The endpoint advertised NTLM and returned a validated Type-2 after credential-free Type-1 negotiation on the same capability connection. Names/version/time are advertisements. Challenge bytes were discarded; no Type-3, credentials, mailbox or message operation was sent".into(),
            recommendation:"Review intentional NTLM metadata disclosure and authentication policy; independently verify advertised identity".into()},
        Err(error)=>crate::native_wire::failed(&id,&title,error),
    })
}
#[cfg(test)]
#[path = "native_mail_ntlm_tests.rs"]
mod tests;
