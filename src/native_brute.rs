// SPDX-License-Identifier: AGPL-3.0-only
//! Phase B brute/enum cohort (generated installer source — copied to src/native_brute.rs).
use crate::{
    auth::AuditConfig,
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    thread,
    time::{Duration, Instant},
};

pub const REDACTED: &str = "[redacted]";
const EVIDENCE_TAIL: &str = "Explicit brute_force with a custom audit dictionary, factory defaults disabled on sensitive paths, attempts capped by audit.max_attempts with audit.delay_ms spacing. Passwords never enter evidence or export ([redacted] only).";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptClass {
    Accepted,
    Denied,
    Unclassified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)] // Framed profiles remain for registry evolution; live dials use Unsupported.
pub enum TextProfile {
    Generic,
    Imap,
    Pop3,
    Redis,
    Ldap,
    Telnet,
    Irc,
    IrcSasl,
    Mongo,
    Rsync,
    Rexec,
    Rlogin,
    Sip,
    Xmpp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecialKind {
    Domcon,
    Informix,
    Msgrpc,
    MikrotikPass,
    Mmouse,
    Netbus,
    Oracle,
}

#[derive(Debug, Clone, Copy)]
pub enum Backend {
    Auth(&'static str),
    Text(TextProfile),
    UsernameEnum,
    Special(SpecialKind),
    /// Protocol lacks a bounded dial in this cohort; no credential bytes are sent.
    Unsupported(&'static str),
}

#[derive(Debug, Clone, Copy)]
pub struct Spec {
    #[allow(dead_code)]
    pub behavior: &'static str,
    pub check_id: &'static str,
    pub title: &'static str,
    pub ports: &'static [u16],
    pub names: &'static [&'static str],
    pub backend: Backend,
}

#[path = "native_brute_specs.rs"]
mod specs;
use specs::{SPEC_COUNT, SPECS};

#[cfg_attr(not(test), allow(dead_code))]
pub fn spec_count() -> usize {
    SPEC_COUNT
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn all_specs() -> &'static [Spec] {
    SPECS
}

pub fn validate_brute_audit(audit: &AuditConfig, username_only: bool) -> Result<(), String> {
    if !audit.enabled
        || audit.factory_defaults
        || audit.dictionary_source != "custom"
        || audit.max_attempts == 0
    {
        return Err(
            "Brute requires enabled custom audit, factory defaults off and max_attempts > 0".into(),
        );
    }
    if username_only {
        if audit.usernames.is_empty() || audit.usernames.len() > 8 {
            return Err("Username enum requires at most eight usernames".into());
        }
    } else if audit.usernames.is_empty()
        || audit.passwords.is_empty()
        || audit.usernames.len() > 8
        || audit.passwords.len() > 8
    {
        return Err("Brute requires at most eight usernames and eight passwords".into());
    }
    Ok(())
}

pub fn classify_line_response(response: &str) -> AttemptClass {
    // Prefer the last non-empty line so greetings (for example POP3 "+OK") do not
    // mask the authentication reply.
    let last = response
        .lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or(response.trim());
    let upper = last.to_ascii_uppercase();
    if upper.starts_with("+OK")
        || upper.starts_with("230 ")
        || upper.starts_with("235 ")
        || upper == "OK"
        || upper.starts_with("OK ")
        || upper.contains("A001 OK")
        || upper.contains("AUTHENTICATION SUCCESSFUL")
    {
        AttemptClass::Accepted
    } else if upper.starts_with("-ERR")
        || upper.starts_with("535 ")
        || upper.starts_with("ERR")
        || upper.contains("A001 NO")
        || upper.contains("FAIL")
        || upper.contains("INVALID PASSWORD")
        || upper.contains("AUTHENTICATION FAILED")
    {
        AttemptClass::Denied
    } else {
        AttemptClass::Unclassified
    }
}

pub fn classify_enum_marker(response: &str, username: &str) -> AttemptClass {
    let upper = response.to_ascii_uppercase();
    let user = username.to_ascii_uppercase();
    if upper.contains(&user) && upper.contains("VALID") {
        AttemptClass::Accepted
    } else if upper.contains("UNKNOWN") {
        AttemptClass::Denied
    } else {
        AttemptClass::Unclassified
    }
}

fn summary_row(spec: &Spec, accepted: usize, denied: usize, other: usize) -> ResultRow {
    ResultRow {
        id: spec.check_id.into(),
        title: spec.title.into(),
        status: if accepted > 0 {
            "risk_indicator".into()
        } else if denied > 0 {
            "observed".into()
        } else {
            "not_assessed".into()
        },
        severity: if accepted > 0 {
            "medium".into()
        } else {
            "info".into()
        },
        details: BTreeMap::from([
            ("Accepted attempts".into(), vec![accepted.to_string()]),
            ("Denied attempts".into(), vec![denied.to_string()]),
            ("Unclassified outcomes".into(), vec![other.to_string()]),
            (
                "Password retention".into(),
                vec![format!("All supplied passwords stored as {REDACTED}")],
            ),
        ]),
        evidence: format!("{}. {EVIDENCE_TAIL}", spec.title),
        recommendation:
            "Restrict exposed authentication surfaces and review suggested accounts independently."
                .into(),
    }
}

fn unassessed(spec: &Spec, reason: &str) -> ResultRow {
    ResultRow {
        id: spec.check_id.into(),
        title: spec.title.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!("{} not assessed: {reason}. {EVIDENCE_TAIL}", spec.title),
        ..Default::default()
    }
}

fn matches_spec(spec: &Spec, service_name: &str, port: u16) -> bool {
    spec.ports.contains(&port)
        || spec
            .names
            .iter()
            .any(|name| service_name.to_ascii_uppercase().contains(name))
}

pub fn matching_specs(service_name: &str, port: u16) -> Vec<&'static Spec> {
    SPECS
        .iter()
        .filter(|spec| matches_spec(spec, service_name, port))
        .collect()
}

fn read_line(session: &mut Session<'_>, limit: usize) -> Result<String, Error> {
    let mut buf = Vec::new();
    while buf.len() < limit {
        let chunk = session.chunk(1)?;
        buf.extend_from_slice(&chunk);
        if chunk == [b'\n'] || chunk.is_empty() {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn text_probe(
    profile: TextProfile,
    session: &mut Session<'_>,
    user: &str,
    pass: &str,
) -> Result<String, Error> {
    let _ = read_line(session, 512)?;
    let lines: Vec<String> = match profile {
        TextProfile::Pop3 => vec![format!("USER {user}\r\n"), format!("PASS {pass}\r\n")],
        TextProfile::Imap => vec![format!("a001 LOGIN {user} {pass}\r\n")],
        TextProfile::Redis => {
            if user.is_empty() || user == "default" {
                vec![format!("AUTH {pass}\r\n")]
            } else {
                vec![format!("AUTH {user} {pass}\r\n")]
            }
        }
        TextProfile::Irc => vec![
            format!("PASS {pass}\r\n"),
            format!("NICK {user}\r\n"),
            format!("USER {user} 0 * :{user}\r\n"),
        ],
        TextProfile::IrcSasl => vec![
            format!("CAP REQ :sasl\r\n"),
            format!("NICK {user}\r\n"),
            format!("USER {user} 0 * :{user}\r\n"),
        ],
        TextProfile::Telnet | TextProfile::Generic => {
            vec![format!("{user}\r\n"), format!("{pass}\r\n")]
        }
        TextProfile::Ldap
        | TextProfile::Mongo
        | TextProfile::Rsync
        | TextProfile::Rexec
        | TextProfile::Rlogin
        | TextProfile::Sip
        | TextProfile::Xmpp => {
            return Err(Error::InvalidResponse);
        }
    };
    let mut out = String::new();
    for line in lines {
        session.send(line.as_bytes())?;
        out.push_str(&read_line(session, 1024)?);
    }
    Ok(out)
}

fn auth_probe(
    host: &str,
    port: u16,
    protocol: &str,
    user: &str,
    pass: &str,
    path: &str,
    active: &mut dyn FnMut() -> bool,
) -> AttemptClass {
    let request = json!({"host":host,"port":port,"protocol":protocol,"username":user,"password":pass,"path":path});
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(crate::auth_attempt::perform_with_evidence(
            &request,
            &mut || true,
        ));
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while active() && Instant::now() < deadline {
        match rx.try_recv() {
            Ok(Ok((ok, _))) => {
                return if ok {
                    AttemptClass::Accepted
                } else {
                    AttemptClass::Denied
                };
            }
            Ok(Err(_)) => return AttemptClass::Denied,
            Err(std::sync::mpsc::TryRecvError::Empty) => thread::sleep(Duration::from_millis(25)),
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break,
        }
    }
    AttemptClass::Unclassified
}

fn credential_pairs(audit: &AuditConfig) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for u in &audit.usernames {
        for p in &audit.passwords {
            if seen.insert((u.clone(), p.clone())) {
                out.push((u.clone(), p.clone()));
            }
        }
    }
    out
}

fn run_spec(
    spec: &Spec,
    endpoint: Endpoint<'_>,
    host: &str,
    audit: &AuditConfig,
    options: &crate::advanced::Options,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let enum_only = matches!(spec.backend, Backend::UsernameEnum);
    if let Err(reason) = validate_brute_audit(audit, enum_only) {
        return unassessed(spec, &reason);
    }
    if let Backend::Unsupported(reason) = spec.backend {
        return unassessed(spec, reason);
    }
    if let Backend::Special(kind) = spec.backend
        && !matches!(kind, SpecialKind::Informix)
    {
        return unassessed(
            spec,
            "Special protocol dial is not wired in this cohort; no credential was sent",
        );
    }
    let mut accepted = 0;
    let mut denied = 0;
    let mut other = 0;
    let pairs: Vec<(String, String)> = if enum_only {
        audit
            .usernames
            .iter()
            .map(|u| (u.clone(), String::new()))
            .collect()
    } else {
        credential_pairs(audit)
    };
    for (attempts, (user, pass)) in pairs.into_iter().enumerate() {
        if !active() || attempts >= audit.max_attempts {
            break;
        }
        if attempts > 0 && !crate::auth::delay_ms(audit.delay_ms, &mut *active) {
            break;
        }
        let class = match spec.backend {
            Backend::Auth(proto) => auth_probe(
                host,
                endpoint.address.port(),
                proto,
                &user,
                &pass,
                audit.http_path.as_str(),
                &mut *active,
            ),
            Backend::Text(profile) => {
                match Session::connect(
                    endpoint,
                    Instant::now() + Duration::from_secs(5),
                    &mut *active,
                ) {
                    Ok(mut s) => match text_probe(profile, &mut s, &user, &pass) {
                        Ok(body) => classify_line_response(&body),
                        Err(_) => AttemptClass::Unclassified,
                    },
                    Err(_) => AttemptClass::Unclassified,
                }
            }
            Backend::UsernameEnum => {
                match Session::connect(
                    endpoint,
                    Instant::now() + Duration::from_secs(5),
                    &mut *active,
                ) {
                    Ok(mut s) => {
                        if s.send(format!("USER {user}\r\n").as_bytes()).is_err() {
                            AttemptClass::Unclassified
                        } else {
                            match read_line(&mut s, 512) {
                                Ok(body) => classify_enum_marker(&body, &user),
                                Err(_) => AttemptClass::Unclassified,
                            }
                        }
                    }
                    Err(_) => AttemptClass::Unclassified,
                }
            }
            Backend::Special(SpecialKind::Informix) => {
                match Session::connect(
                    endpoint,
                    Instant::now() + Duration::from_secs(5),
                    &mut *active,
                ) {
                    Ok(mut s) => match crate::native_informix_session::connect_request(
                        &user,
                        &pass,
                        &options.informix_instance,
                    ) {
                        Ok(pkt) => match s.send(&pkt) {
                            Ok(()) => match s.chunk(64) {
                                Ok(chunk) => {
                                    classify_line_response(&String::from_utf8_lossy(&chunk))
                                }
                                Err(_) => AttemptClass::Unclassified,
                            },
                            Err(_) => AttemptClass::Unclassified,
                        },
                        Err(_) => AttemptClass::Unclassified,
                    },
                    Err(_) => AttemptClass::Unclassified,
                }
            }
            Backend::Special(_) | Backend::Unsupported(_) => AttemptClass::Unclassified,
        };
        match class {
            AttemptClass::Accepted => accepted += 1,
            AttemptClass::Denied => denied += 1,
            AttemptClass::Unclassified => other += 1,
        }
    }
    summary_row(spec, accepted, denied, other)
}

pub fn run_configured(
    endpoint: Endpoint<'_>,
    service_name: &str,
    options: &crate::advanced::Options,
    audit: &AuditConfig,
    _timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !options.brute_force || !active() {
        return Vec::new();
    }
    let host = endpoint.host.to_string();
    matching_specs(service_name, endpoint.address.port())
        .into_iter()
        .map(|spec| run_spec(spec, endpoint, &host, audit, options, active))
        .collect()
}

pub fn rows_from_audit_report(
    service_name: &str,
    port: u16,
    report: &crate::auth::AuditReport,
) -> Vec<ResultRow> {
    if report.attempts == 0 {
        return Vec::new();
    }
    matching_specs(service_name, port)
        .iter()
        .filter(|s| matches!(s.backend, Backend::Auth(_)))
        .map(|spec| {
            summary_row(
                spec,
                report.matches.len(),
                report.attempts.saturating_sub(report.matches.len()),
                0,
            )
        })
        .collect()
}

#[cfg(test)]
#[path = "native_brute_tests.rs"]
mod tests;
