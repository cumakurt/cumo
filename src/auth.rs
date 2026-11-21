// SPDX-License-Identifier: AGPL-3.0-only
// Cuma KURT <cumakurt@gmail.com>
//! Explicitly configured, bounded credential verification. Secrets never enter reports.
#[path = "dictionary.rs"]
mod dictionary;
use crate::model::Service;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

const PROTOCOLS: &[&str] = &[
    "smtp",
    "smtps",
    "smtp-starttls",
    "ftp",
    "ftps",
    "http-basic",
    "https-basic",
    "http-form",
    "https-form",
    "ssh",
    "rdp",
    "mysql",
    "postgres",
    "mssql",
    "smb",
    "snmp",
    "mqtt",
    "vnc",
];

#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditConfig {
    pub enabled: bool,
    #[serde(default = "enabled_factory_defaults")]
    pub factory_defaults: bool,
    /// The request UI offers conservative and balanced caps; `custom` preserves
    /// imported/older tasks whose profile was not recorded.
    #[serde(default = "conservative_audit_profile")]
    pub safety_profile: String,
    /// auto: custom lists when provided, otherwise exact per-protocol bundled pairs.
    pub dictionary_source: String,
    pub protocols: Vec<String>,
    pub usernames: Vec<String>,
    #[serde(skip_serializing)]
    pub passwords: Vec<String>,
    pub domain: String,
    pub http_path: String,
    /// Additional public CA roots scoped to SQL Server audit TLS verification.
    pub mssql_ca_certificates: String,
    /// Additional public roots for explicit OMP/GMP inventory TLS verification.
    pub omp_ca_certificates: String,
    #[serde(default = "default_form_username_field")]
    pub form_username_field: String,
    #[serde(default = "default_form_password_field")]
    pub form_password_field: String,
    pub max_attempts: usize,
    pub delay_ms: u64,
    /// Non-secret record of how credential inputs were resolved when the task was
    /// accepted. `passwords` is never serialized and is cleared when a scan stops,
    /// so the intended source must not be inferred from the secret vector later.
    #[serde(default)]
    pub credential_mode: String,
}
fn default_form_username_field() -> String {
    "username".into()
}
fn default_form_password_field() -> String {
    "password".into()
}
impl std::fmt::Debug for AuditConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditConfig")
            .field("factory_defaults", &self.factory_defaults)
            .field("enabled", &self.enabled)
            .field("safety_profile", &self.safety_profile)
            .field("dictionary_source", &self.dictionary_source)
            .field("protocols", &self.protocols)
            .field("usernames", &self.usernames)
            .field("passwords", &"[REDACTED]")
            .field("domain", &self.domain)
            .field("http_path", &self.http_path)
            .field("form_username_field", &self.form_username_field)
            .field("form_password_field", &self.form_password_field)
            .field("max_attempts", &self.max_attempts)
            .field("delay_ms", &self.delay_ms)
            .finish()
    }
}
impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            factory_defaults: true,
            safety_profile: "conservative".into(),
            dictionary_source: "auto".into(),
            protocols: vec![],
            usernames: vec![],
            passwords: vec![],
            domain: String::new(),
            http_path: "/".into(),
            mssql_ca_certificates: String::new(),
            omp_ca_certificates: String::new(),
            form_username_field: default_form_username_field(),
            form_password_field: default_form_password_field(),
            max_attempts: 3,
            delay_ms: 2000,
            credential_mode: String::new(),
        }
    }
}
fn enabled_factory_defaults() -> bool {
    true
}
fn conservative_audit_profile() -> String {
    "conservative".into()
}

/// Preserve saved limits from older task backups while new API requests default
/// to the conservative profile.
pub fn migrate_legacy_audit_profiles(value: &mut serde_json::Value) {
    let Some(tasks) = value
        .get_mut("tasks")
        .and_then(serde_json::Value::as_array_mut)
    else {
        return;
    };
    for task in tasks {
        let Some(audit) = task
            .get_mut("audit")
            .and_then(serde_json::Value::as_object_mut)
        else {
            continue;
        };
        if !audit.contains_key("safety_profile") {
            let profile = if audit
                .get("enabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false)
            {
                "custom"
            } else {
                "conservative"
            };
            audit.insert("safety_profile".into(), profile.into());
        }
    }
}
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
pub struct AuditReport {
    pub attempts: usize,
    pub matches: Vec<CredentialMatch>,
    pub errors: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CredentialMatch {
    pub protocol: String,
    pub username: String,
    pub password_index: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dictionary_profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub factory_profile: Option<String>,
    /// Redacted cookie names observed on an accepted HTTP(S) session (values never stored).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub cookie_names: Vec<String>,
}

pub fn validate_report(report: &AuditReport) -> Result<(), String> {
    for matched in &report.matches {
        if let Some(id) = &matched.factory_profile {
            if let Some(profile) = crate::factory_credentials::profile(id) {
                if matched.dictionary_profile.is_some()
                    || !profile.protocols.contains(&matched.protocol.as_str())
                    || profile
                        .pairs
                        .get(matched.password_index)
                        .is_none_or(|(user, _)| *user != matched.username)
                {
                    return Err("Invalid factory credential match provenance".into());
                }
            } else if let Some(record) = crate::manufacturer_defaults::record(id) {
                if matched.dictionary_profile.is_some()
                    || matched.password_index != 0
                    || !record.supports(&matched.protocol)
                    || !dataset_username_matches(record, &matched.protocol, &matched.username)
                {
                    return Err("Invalid manufacturer default credential provenance".into());
                }
            } else {
                return Err("Unknown factory credential profile".into());
            }
        }
    }
    Ok(())
}

fn dataset_username_matches(
    record: &crate::manufacturer_defaults::Credential,
    protocol: &str,
    username: &str,
) -> bool {
    username == record.username
        || (protocol == "rdp"
            && username
                .rsplit_once('\\')
                .is_some_and(|(_, user)| user == record.username))
}

pub fn dictionary_catalog(overrides: &BTreeMap<String, String>) -> serde_json::Value {
    dictionary::catalog(overrides)
}

pub fn dictionary_document(
    profile: &str,
    overrides: &BTreeMap<String, String>,
) -> Result<serde_json::Value, String> {
    dictionary::document(profile, overrides)
}

pub fn replace_dictionary(
    overrides: &mut BTreeMap<String, String>,
    profile: &str,
    content: &str,
) -> Result<bool, String> {
    dictionary::replace(overrides, profile, content)
}

pub fn reset_dictionary(
    overrides: &mut BTreeMap<String, String>,
    profile: &str,
) -> Result<(), String> {
    dictionary::reset(overrides, profile)
}

pub fn validate_stored_dictionaries(overrides: &BTreeMap<String, String>) -> Result<(), String> {
    dictionary::validate_stored(overrides)
}

pub fn uses_bundled_dictionary(config: &AuditConfig) -> bool {
    if !config.credential_mode.is_empty() {
        return config.credential_mode == "bundled";
    }
    config.dictionary_source == "bundled"
        || (config.dictionary_source == "auto"
            && config.usernames.is_empty()
            && config.passwords.is_empty())
}

/// Resolve the credential workflow while the secret vector is still available.
pub fn classify_credential_mode(config: &AuditConfig) -> &'static str {
    if !config.enabled {
        return "";
    }
    if config.usernames.is_empty() && config.passwords.len() == 1 {
        return "password_only";
    }
    if config.dictionary_source == "bundled"
        || (config.dictionary_source == "auto"
            && config.usernames.is_empty()
            && config.passwords.is_empty())
    {
        return "bundled";
    }
    "supplied"
}

/// Imported documents never carry secrets, so only an explicit dictionary source
/// can be trusted there. Everything else requires fresh credentials on rerun.
pub fn classify_imported_credential_mode(config: &AuditConfig) -> &'static str {
    if !config.enabled {
        return "";
    }
    if config.dictionary_source == "bundled" {
        "bundled"
    } else {
        "supplied"
    }
}

pub fn matched_password(
    config: &AuditConfig,
    matched: &CredentialMatch,
    overrides: &BTreeMap<String, String>,
) -> Option<String> {
    if let Some(id) = &matched.factory_profile {
        if let Some(profile) = crate::factory_credentials::profile(id) {
            let (username, password) = profile.pairs.get(matched.password_index)?;
            if !config.factory_defaults
                || !profile.protocols.contains(&matched.protocol.as_str())
                || *username != matched.username
            {
                return None;
            }
            return Some((*password).into());
        }
        let record = crate::manufacturer_defaults::record(id)?;
        if !config.factory_defaults
            || matched.password_index != 0
            || !record.supports(&matched.protocol)
            || !dataset_username_matches(record, &matched.protocol, &matched.username)
        {
            return None;
        }
        return Some(record.password.into());
    }
    if let Some(profile) = &matched.dictionary_profile {
        if !uses_bundled_dictionary(config) {
            return None;
        }
        dictionary::owned_pairs(profile, overrides)
            .get(matched.password_index)
            .map(|(_, password)| password.clone())
    } else {
        config.passwords.get(matched.password_index).cloned()
    }
}

pub fn validate(config: &AuditConfig) -> Result<(), String> {
    validate_config(config, false)
}

/// Only the explicitly opted-in NetBus inventory uses a password-only envelope.
/// Normal credential auditors still require both input lists.
pub fn validate_netbus_inventory(config: &AuditConfig) -> Result<(), String> {
    validate_config(config, password_only_netbus(config))
}
pub fn password_only_netbus(config: &AuditConfig) -> bool {
    if !config.credential_mode.is_empty() {
        return config.enabled && config.credential_mode == "password_only";
    }
    config.enabled && config.usernames.is_empty() && config.passwords.len() == 1
}
fn validate_config(config: &AuditConfig, password_only: bool) -> Result<(), String> {
    if config.omp_ca_certificates.len() > 65536
        || (!config.omp_ca_certificates.is_empty()
            && crate::tls::validate_ca_certificates(&config.omp_ca_certificates).is_err())
    {
        return Err(
            "Management TLS trust requires at most eight public PEM CA certificates within 64 KiB"
                .into(),
        );
    }
    if config.mssql_ca_certificates.len() > 65536
        || (!config.mssql_ca_certificates.is_empty()
            && crate::tls::validate_ca_certificates(&config.mssql_ca_certificates).is_err())
    {
        return Err("SQL Server trust roots must contain at most eight public PEM CA certificates within 64 KiB".into());
    }
    if !config.enabled {
        return Ok(());
    }
    if !config.http_path.starts_with('/')
        || config.http_path.starts_with("//")
        || config.http_path.len() > 2048
        || config.http_path.chars().any(char::is_control)
    {
        return Err("HTTP Basic/form path must be a relative server path starting with / and contain no control characters".into());
    }
    for (label, field) in [
        ("username", &config.form_username_field),
        ("password", &config.form_password_field),
    ] {
        if field.is_empty()
            || field.len() > 64
            || !field
                .chars()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-')
        {
            return Err(format!(
                "HTTP form {label} field names must be 1–64 ASCII letters, digits, '_' or '-'."
            ));
        }
    }
    if config.form_username_field == config.form_password_field {
        return Err("HTTP form username and password field names must differ.".into());
    }
    if !["auto", "bundled", "custom"].contains(&config.dictionary_source.as_str()) {
        return Err("Unknown credential dictionary source; choose auto, bundled or custom.".into());
    }
    let (attempt_cap, delay_floor) = match config.safety_profile.as_str() {
        "conservative" => (3, 2000),
        "balanced" => (10, 1000),
        "custom" => (100, 250),
        _ => {
            return Err(
                "Choose the conservative, balanced or custom credential audit profile.".into(),
            );
        }
    };
    if !uses_bundled_dictionary(config)
        && ((config.usernames.is_empty() && !password_only) || config.passwords.is_empty())
    {
        return Err(
            "Credential auditing requires explicitly supplied usernames and passwords.".into(),
        );
    }
    if !(1..=100).contains(&config.max_attempts) || !(250..=10000).contains(&config.delay_ms) {
        return Err(
            "Credential auditing requires 1–100 attempts and a delay of 250–10000 ms.".into(),
        );
    }
    if config.max_attempts > attempt_cap || config.delay_ms < delay_floor {
        return Err(format!(
            "The {} profile permits at most {attempt_cap} attempts per service and requires at least {delay_floor} ms between attempts.",
            config.safety_profile
        ));
    }
    if config.usernames.len() > 100
        || config.passwords.len() > 100
        || config.protocols.len() > PROTOCOLS.len()
    {
        return Err(
            "Too many credential audit inputs (maximum 100 usernames and 100 passwords).".into(),
        );
    }
    if config
        .usernames
        .iter()
        .any(|s| s.is_empty() || s.len() > 256 || s.contains(['\r', '\n', '\0', ':']))
        || config
            .passwords
            .iter()
            .any(|s| s.len() > 1024 || s.contains(['\r', '\n', '\0']))
        || config.domain.len() > 256
        || config.domain.contains(['\r', '\n', '\0'])
    {
        return Err("Invalid credential input length or control characters.".into());
    }
    if config
        .protocols
        .iter()
        .any(|p| !PROTOCOLS.contains(&p.as_str()))
    {
        return Err(format!(
            "Unsupported credential audit protocol; choose {}.",
            PROTOCOLS.join(", ")
        ));
    }
    Ok(())
}

fn detected_protocols(service: &Service) -> Vec<&'static str> {
    let name = service.name.to_ascii_lowercase();
    let mut protocols = vec![];
    if name.contains("smtp") || [25, 465, 587].contains(&service.port) {
        protocols.push(if service.port == 465 || name.contains("smtps") {
            "smtps"
        } else {
            "smtp-starttls"
        });
    }
    if (name.contains("ftp") && !name.contains("sftp")) || [21, 990].contains(&service.port) {
        protocols.push(if service.port == 990 || name.contains("ftps") {
            "ftps"
        } else {
            "ftp"
        });
    }
    if name.contains("ssh") || name.contains("sftp") || service.port == 22 {
        protocols.push("ssh");
    }
    if name.contains("rdp") || service.port == 3389 {
        protocols.push("rdp");
    }
    if name.contains("mysql") || service.port == 3306 {
        protocols.push("mysql");
    }
    if name.contains("postgres") || service.port == 5432 {
        protocols.push("postgres");
    }
    if name.contains("mssql") || name.contains("sql server") || service.port == 1433 {
        protocols.push("mssql");
    }
    if name.contains("smb") || [139, 445].contains(&service.port) {
        protocols.push("smb");
    }
    if name.contains("snmp") || service.port == 161 {
        protocols.push("snmp");
    }
    if name.contains("mqtt") || [1883, 8883].contains(&service.port) {
        protocols.push("mqtt");
    }
    if name.contains("vnc") || service.port == 5900 {
        protocols.push("vnc");
    }
    for page in &service.web_pages {
        let basic = if page.scheme == "https" {
            "https-basic"
        } else {
            "http-basic"
        };
        let form = if page.scheme == "https" {
            "https-form"
        } else {
            "http-form"
        };
        for protocol in [basic, form] {
            if !protocols.contains(&protocol) {
                protocols.push(protocol);
            }
        }
    }
    if service.web_pages.is_empty() && name.contains("http") {
        let https = name.contains("https");
        protocols.push(if https { "https-basic" } else { "http-basic" });
        protocols.push(if https { "https-form" } else { "http-form" });
    }
    protocols
}

pub(crate) fn without_snmp(config: &AuditConfig) -> AuditConfig {
    let mut selected = config.clone();
    selected.protocols = if config.protocols.is_empty() {
        PROTOCOLS
            .iter()
            .filter(|protocol| **protocol != "snmp")
            .map(|protocol| (*protocol).to_owned())
            .collect()
    } else {
        config
            .protocols
            .iter()
            .filter(|protocol| protocol.as_str() != "snmp")
            .cloned()
            .collect()
    };
    if selected.protocols.is_empty() {
        selected.enabled = false;
    }
    selected
}

pub(crate) fn snmp_udp_service(probe: &crate::advanced::UdpObservation) -> Option<Service> {
    if probe.status != "responded"
        || (probe.port != 161 && !probe.protocol.to_ascii_uppercase().starts_with("SNMP"))
    {
        return None;
    }
    serde_json::from_value(serde_json::json!({"port":probe.port,"protocol":"UDP","name":"SNMP","evidence":"Selected responding UDP probe; SNMP credential acceptance and metadata require fresh validation","basis":"Explicit credential audit scope"})).ok()
}

pub fn supports_service(service: &Service) -> bool {
    !detected_protocols(service).is_empty()
}

#[cfg(test)]
fn worker(request: &serde_json::Value, should_continue: &dyn Fn() -> bool) -> Result<bool, String> {
    let (sender, receiver) = mpsc::channel();
    let request = request.clone();
    thread::spawn(move || {
        let _ = sender.send(crate::auth_attempt::perform(&request));
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if !should_continue() || Instant::now() >= deadline {
            return Err("Credential audit attempt stopped or timed out.".into());
        }
        match receiver.try_recv() {
            Ok(result) => return result,
            Err(mpsc::TryRecvError::Empty) => thread::sleep(Duration::from_millis(50)),
            Err(mpsc::TryRecvError::Disconnected) => {
                return Err("Credential audit worker failed.".into());
            }
        }
    }
}

pub(crate) fn delay_ms(ms: u64, mut should_continue: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_millis(ms);
    while Instant::now() < deadline {
        if !should_continue() {
            return false;
        }
        thread::sleep(
            Duration::from_millis(50).min(deadline.saturating_duration_since(Instant::now())),
        );
    }
    should_continue()
}

#[cfg(test)]
pub fn audit_service(
    host: &str,
    service: &Service,
    config: &AuditConfig,
    overrides: &BTreeMap<String, String>,
    should_continue: &dyn Fn() -> bool,
    on_progress: &dyn Fn(usize, &str),
) -> AuditReport {
    audit_service_with(
        host,
        service,
        config,
        overrides,
        should_continue,
        on_progress,
        &worker,
    )
}
pub fn audit_service_with_evidence(
    host: &str,
    service: &Service,
    config: &AuditConfig,
    overrides: &BTreeMap<String, String>,
    should_continue: &dyn Fn() -> bool,
    on_progress: &dyn Fn(usize, &str),
) -> (AuditReport, Vec<crate::protocol_checks::ResultRow>) {
    let evidence = std::cell::RefCell::new(Vec::new());
    let runner = |request: &serde_json::Value, control: &dyn Fn() -> bool| {
        let (sender, receiver) = mpsc::channel();
        let request = request.clone();
        let cancelled = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_cancelled = cancelled.clone();
        struct Cancel(std::sync::Arc<std::sync::atomic::AtomicBool>);
        impl Drop for Cancel {
            fn drop(&mut self) {
                self.0.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        }
        let _cancel = Cancel(cancelled);
        thread::spawn(move || {
            let _ = sender.send(crate::auth_attempt::perform_with_evidence(
                &request,
                &mut || !worker_cancelled.load(std::sync::atomic::Ordering::Relaxed),
            ));
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if !control() || Instant::now() >= deadline {
                return Err("Credential audit attempt stopped or timed out.".into());
            }
            match receiver.try_recv() {
                Ok(Ok((accepted, rows))) => {
                    evidence.borrow_mut().extend(rows);
                    return Ok(accepted);
                }
                Ok(Err(error)) => return Err(error),
                Err(mpsc::TryRecvError::Disconnected) => {
                    return Err("Credential audit worker failed.".into());
                }
                Err(mpsc::TryRecvError::Empty) => thread::sleep(Duration::from_millis(50)),
            }
        }
    };
    let report = audit_service_with(
        host,
        service,
        config,
        overrides,
        should_continue,
        on_progress,
        &runner,
    );
    let mut evidence = evidence.into_inner();
    if let Some(row) = http_factory_finding(&report) {
        evidence.push(row);
    }
    (report, evidence)
}
// This projection is called only with the report produced by the live runner;
// imported/saved credential matches are never reinterpreted as fresh evidence.
fn http_factory_finding(report: &AuditReport) -> Option<crate::protocol_checks::ResultRow> {
    if validate_report(report).is_err() {
        return None;
    }
    let mut profiles = std::collections::BTreeSet::new();
    for matched in &report.matches {
        if !matches!(matched.protocol.as_str(), "http-basic" | "https-basic") {
            continue;
        }
        let Some(id) = matched.factory_profile.as_deref() else {
            continue;
        };
        let Some((product, profile_id)) = crate::factory_credentials::profile(id)
            .map(|profile| (profile.product, profile.id))
            .or_else(|| {
                crate::manufacturer_defaults::record(id).map(|record| (record.product, record.id))
            })
        else {
            continue;
        };
        profiles.insert(format!(
            "{product}; profile {profile_id}; {}",
            matched.protocol
        ));
    }
    if profiles.is_empty() {
        return None;
    }
    Some(crate::protocol_checks::ResultRow{id:"native-http-default-account".into(),title:"HTTP accepted documented factory-account profile".into(),status:"risk_indicator".into(),severity:"medium".into(),details:BTreeMap::from([("Fresh accepted documented profiles".into(),profiles.into_iter().collect())]),evidence:"A fresh explicitly enabled credential audit accepted a documented factory-account pair for a matching identified product and selected HTTP Basic endpoint. The existing per-task protocol, candidate, attempt and delay limits apply. Profile names and protocol only are retained here; no username, secret, password index, cookie value or saved-credential replay is added. No extra attempt is made by this analysis projection. Accepted credentials do not prove factory configuration, effective authorization, privilege, complete account coverage or a vulnerability. Only the product-specific factory profiles actually supported by the live audit are assessed".into(),recommendation:"Review the accepted documented default account and restrict or replace unintended default access through the product's normal administration process.".into()})
}
type AttemptRunner<'a> = dyn Fn(&serde_json::Value, &dyn Fn() -> bool) -> Result<bool, String> + 'a;
fn audit_service_with(
    host: &str,
    service: &Service,
    config: &AuditConfig,
    overrides: &BTreeMap<String, String>,
    should_continue: &dyn Fn() -> bool,
    on_progress: &dyn Fn(usize, &str),
    attempt: &AttemptRunner<'_>,
) -> AuditReport {
    let mut report = AuditReport::default();
    if !config.enabled {
        return report;
    }
    if let Err(error) = validate(config) {
        report.errors.push(error);
        return report;
    }
    let host = match crate::targets::Target::parse(host) {
        Ok(target) => target.host,
        Err(_) => {
            report
                .errors
                .push("Credential audit target is invalid.".into());
            return report;
        }
    };
    let factory_profiles = if config.factory_defaults {
        crate::factory_credentials::matching(service)
    } else {
        Vec::new()
    };
    let dataset_records = if config.factory_defaults {
        crate::manufacturer_defaults::matching_any(service)
    } else {
        Vec::new()
    };
    let mut protocols = detected_protocols(service);
    if !config.protocols.is_empty() {
        protocols.retain(|p| {
            config
                .protocols
                .iter()
                .any(|selected| selected == p || (selected == "smtp" && *p == "smtp-starttls"))
        });
    }
    for protocol in protocols {
        let dataset_matches = dataset_records
            .iter()
            .copied()
            .filter(|record| record.supports(protocol))
            .collect::<Vec<_>>();
        let bundled_profile = if uses_bundled_dictionary(config) {
            match dictionary::profile(protocol, service) {
                Some(profile) => Some(profile),
                None => {
                    if !factory_profiles
                        .iter()
                        .any(|p| p.protocols.contains(&protocol))
                        && dataset_matches.is_empty()
                    {
                        report.errors.push(format!("{protocol}: no bundled dictionary was shipped for this protocol; supply a custom credential list."));
                        continue;
                    }
                    None
                }
            }
        } else {
            None
        };
        let bundled_rows = bundled_profile
            .map(|profile| dictionary::owned_pairs(profile, overrides))
            .unwrap_or_default();
        let credentials: Vec<(&str, &str, usize)> = if bundled_profile.is_some() {
            bundled_rows
                .iter()
                .enumerate()
                .map(|(index, (user, password))| (user.as_str(), password.as_str(), index))
                .collect()
        } else {
            config
                .usernames
                .iter()
                .flat_map(|user| {
                    config
                        .passwords
                        .iter()
                        .enumerate()
                        .map(move |(index, password)| (user.as_str(), password.as_str(), index))
                })
                .collect()
        };
        let mut candidates = factory_profiles
            .iter()
            .filter(|p| p.protocols.contains(&protocol))
            .flat_map(|p| {
                p.pairs
                    .iter()
                    .enumerate()
                    .map(move |(index, (user, password))| {
                        (*user, *password, index, Some(p.id), None, p.path)
                    })
            })
            .collect::<Vec<_>>();
        candidates.extend(dataset_matches.into_iter().map(|record| {
            (
                record.username,
                record.password,
                0,
                Some(record.id),
                None,
                config.http_path.as_str(),
            )
        }));
        candidates.extend(credentials.into_iter().map(|(user, password, index)| {
            (
                user,
                password,
                index,
                None,
                bundled_profile,
                config.http_path.as_str(),
            )
        }));
        let mut seen = std::collections::BTreeSet::new();
        for (username, password, password_index, factory_profile, dictionary_profile, path) in
            candidates
        {
            if !seen.insert((username, password, path)) {
                continue;
            }

            if report.attempts >= config.max_attempts || !should_continue() {
                return report;
            }
            if report.attempts > 0 && !delay_ms(config.delay_ms, &mut || should_continue()) {
                return report;
            }
            let login = if config.domain.is_empty() || protocol != "rdp" {
                username.to_owned()
            } else {
                format!("{}\\{}", config.domain, username)
            };
            // Keep requests on the selected host/port; only a validated relative path is accepted.
            let request = serde_json::json!({
                "host":host,
                "port":service.port,
                "protocol":protocol,
                "username":login,
                "password":password,
                "path":path,
                "domain":config.domain,
                "mssql_ca_certificates":config.mssql_ca_certificates,
                "form_username_field":config.form_username_field,
                "form_password_field":config.form_password_field
            });
            report.attempts += 1;
            on_progress(report.attempts, protocol);
            match attempt(&request, should_continue) {
                Ok(true) => {
                    report.matches.push(CredentialMatch {
                        protocol: protocol.into(),
                        username: login,
                        password_index,
                        dictionary_profile: dictionary_profile.map(str::to_owned),
                        factory_profile: factory_profile.map(str::to_owned),
                        cookie_names: Vec::new(),
                    });
                    break;
                }
                Ok(false) => {}
                Err(error) => {
                    report.errors.push(format!("{protocol}: {error}"));
                    break;
                }
            }
        }
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture_service(name: &str, port: u16) -> Service {
        serde_json::from_value(serde_json::json!({"port":port,"protocol":"tcp","name":name,"evidence":"fixture","basis":"fixture"})).unwrap()
    }
    #[test]
    fn factory_defaults_precede_dictionaries_and_accepted_results_keep_provenance() {
        let mut service = fixture_service("HTTPS", 15672);
        service.fingerprint.product = Some("RabbitMQ Management".into());
        let config = AuditConfig {
            enabled: true,
            safety_profile: "custom".into(),
            max_attempts: 1,
            delay_ms: 250,
            ..Default::default()
        };
        let report = audit_service_with(
            "127.0.0.1",
            &service,
            &config,
            &BTreeMap::new(),
            &|| true,
            &|_, _| {},
            &|request, _| {
                assert_eq!(request["username"], "guest");
                assert_eq!(request["password"], "guest");
                assert_eq!(request["path"], "/api/whoami");
                assert_eq!(request["port"], 15672);
                Ok(true)
            },
        );
        assert_eq!(report.attempts, 1);
        assert_eq!(
            report.matches[0].factory_profile.as_deref(),
            Some("rabbitmq-factory-guest")
        );
        assert!(report.matches[0].dictionary_profile.is_none());
        assert!(validate_report(&report).is_ok());
        assert_eq!(
            matched_password(&config, &report.matches[0], &BTreeMap::new()).as_deref(),
            Some("guest")
        );
        let denied = audit_service_with(
            "127.0.0.1",
            &service,
            &config,
            &BTreeMap::new(),
            &|| true,
            &|_, _| {},
            &|_, _| Ok(false),
        );
        assert_eq!(denied.attempts, 1);
        assert!(denied.matches.is_empty());
        let disabled = AuditConfig {
            enabled: false,
            ..config.clone()
        };
        assert_eq!(
            audit_service_with(
                "127.0.0.1",
                &service,
                &disabled,
                &BTreeMap::new(),
                &|| true,
                &|_, _| {},
                &|_, _| panic!("Disabled audit sent a request")
            )
            .attempts,
            0
        );
        let mut forged = report;
        forged.matches[0].factory_profile = Some("unknown-profile".into());
        assert!(validate_report(&forged).is_err());
    }
    #[test]
    fn factory_candidates_are_deduplicated_and_share_the_existing_budget() {
        let mut service = fixture_service("SSH", 22);
        service.fingerprint.product = Some("FortiGate".into());
        let config = AuditConfig {
            enabled: true,
            safety_profile: "custom".into(),
            dictionary_source: "custom".into(),
            usernames: vec!["admin".into()],
            passwords: vec![String::new()],
            max_attempts: 2,
            delay_ms: 250,
            ..Default::default()
        };
        let calls = std::cell::RefCell::new(Vec::new());
        let report = audit_service_with(
            "127.0.0.1",
            &service,
            &config,
            &BTreeMap::new(),
            &|| true,
            &|_, _| {},
            &|request, _| {
                calls.borrow_mut().push((
                    request["username"].as_str().unwrap().to_owned(),
                    request["password"].as_str().unwrap().to_owned(),
                ));
                Ok(false)
            },
        );
        // The curated profile and the imported catalog both document admin with
        // a blank password, so the shared path deduplicates that pair and the
        // second budget slot goes to the next catalog candidate.
        assert_eq!(
            calls.borrow().as_slice(),
            &[
                ("admin".into(), String::new()),
                ("maintainer".into(), "admin".into())
            ]
        );
        assert_eq!(report.attempts, 2);
        let mut config = config;
        config.factory_defaults = false;
        let report = audit_service_with(
            "127.0.0.1",
            &service,
            &config,
            &BTreeMap::new(),
            &|| true,
            &|_, _| {},
            &|_, _| Ok(true),
        );
        assert!(report.matches[0].factory_profile.is_none());
    }

    #[test]
    fn imported_manufacturer_defaults_keep_provenance_and_require_the_opt_in() {
        let mut service = fixture_service("HTTPS", 443);
        service.fingerprint.product = Some("iDRAC".into());
        service.fingerprint.vendor = Some("Dell".into());
        let config = AuditConfig {
            enabled: true,
            safety_profile: "custom".into(),
            max_attempts: 1,
            delay_ms: 250,
            ..Default::default()
        };
        let report = audit_service_with(
            "127.0.0.1",
            &service,
            &config,
            &BTreeMap::new(),
            &|| true,
            &|_, _| {},
            &|request, _| {
                assert_eq!(request["username"], "root");
                assert_eq!(request["password"], "calvin");
                Ok(true)
            },
        );
        assert_eq!(report.attempts, 1);
        assert_eq!(report.matches.len(), 1);
        let profile = report.matches[0].factory_profile.as_deref().unwrap();
        assert!(profile.starts_with("default:"), "{profile}");
        assert!(validate_report(&report).is_ok());
        assert_eq!(
            matched_password(&config, &report.matches[0], &BTreeMap::new()).as_deref(),
            Some("calvin")
        );
        let disabled = AuditConfig {
            factory_defaults: false,
            ..config
        };
        assert!(matched_password(&disabled, &report.matches[0], &BTreeMap::new()).is_none());
    }

    #[test]
    fn audit_pipeline_preserves_dictionary_pairs_caps_and_redaction() {
        use std::cell::RefCell;
        let mut dictionaries = BTreeMap::new();
        dictionaries.insert(
            "ftp".into(),
            "fixture-a:first-value\nfixture-b:second-value\nfixture-c:third-value".into(),
        );
        let config = AuditConfig {
            enabled: true,
            safety_profile: "custom".into(),
            dictionary_source: "bundled".into(),
            max_attempts: 2,
            delay_ms: 250,
            ..Default::default()
        };
        let calls = RefCell::new(Vec::new());
        let result = audit_service_with(
            "127.0.0.1",
            &fixture_service("FTP", 21),
            &config,
            &dictionaries,
            &|| true,
            &|_, _| {},
            &|request, _| {
                calls.borrow_mut().push((
                    request["username"].as_str().unwrap().to_owned(),
                    request["password"].as_str().unwrap().to_owned(),
                ));
                Ok(request["username"] == "fixture-b")
            },
        );
        assert_eq!(result.attempts, 2);
        assert_eq!(result.matches.len(), 1);
        assert_eq!(result.matches[0].password_index, 1);
        assert_eq!(
            calls.borrow().as_slice(),
            &[
                ("fixture-a".into(), "first-value".into()),
                ("fixture-b".into(), "second-value".into())
            ]
        );
        let json = serde_json::to_string(&result).unwrap();
        assert!(!json.contains("first-value"));
        assert!(!json.contains("second-value"));
        let limited = audit_service_with(
            "127.0.0.1",
            &fixture_service("FTP", 21),
            &config,
            &dictionaries,
            &|| true,
            &|_, _| {},
            &|_, _| Ok(false),
        );
        assert_eq!(limited.attempts, 2);
        assert!(limited.matches.is_empty());
    }
    #[test]
    fn audit_pipeline_canonicalizes_urls_and_honors_cancellation_and_errors() {
        use std::cell::Cell;
        let config = AuditConfig {
            enabled: true,
            safety_profile: "custom".into(),
            dictionary_source: "custom".into(),
            usernames: vec!["fixture".into()],
            passwords: vec!["first-value".into(), "second-value".into()],
            max_attempts: 2,
            delay_ms: 250,
            ..Default::default()
        };
        let active = Cell::new(true);
        let result = audit_service_with(
            "https://[::1]:8443/private",
            &fixture_service("HTTPS", 8443),
            &config,
            &BTreeMap::new(),
            &|| active.get(),
            &|_, _| {},
            &|request, _| {
                assert_eq!(request["host"], "::1");
                assert_eq!(request["protocol"], "https-basic");
                assert_eq!(request["port"], 8443);
                active.set(false);
                Ok(false)
            },
        );
        assert_eq!(result.attempts, 1);
        assert!(result.matches.is_empty());
        let result = audit_service_with(
            "127.0.0.1",
            &fixture_service("FTP", 21),
            &config,
            &BTreeMap::new(),
            &|| true,
            &|_, _| {},
            &|_, _| Err("Fixture transport error".into()),
        );
        assert_eq!(result.attempts, 1);
        assert_eq!(result.errors.len(), 1);
        assert!(result.matches.is_empty());
        assert_eq!(
            detected_protocols(&fixture_service("SFTP", 2222)),
            vec!["ssh"]
        );
    }

    #[test]
    fn defaults_disabled_and_secrets_never_serialized() {
        let mut config = AuditConfig::default();
        assert!(!config.enabled);
        config.passwords.push("secret-test-value".into());
        assert!(
            !serde_json::to_string(&config)
                .unwrap()
                .contains("secret-test-value")
        );
        let parsed: AuditConfig =
            serde_json::from_str(r#"{"passwords":["input-secret"]}"#).unwrap();
        assert_eq!(parsed.passwords, ["input-secret"]);
    }
    #[test]
    fn cancellation_prevents_any_attempt_and_debug_redacts_passwords() {
        let service: Service = serde_json::from_value(serde_json::json!({
            "port": 22, "protocol": "tcp", "name": "ssh", "evidence": "", "basis": "test"
        }))
        .unwrap();
        let config = AuditConfig {
            enabled: true,
            usernames: vec!["tester".into()],
            passwords: vec!["NEVER-LOG-ME".into()],
            ..Default::default()
        };
        assert_eq!(
            audit_service(
                "127.0.0.1",
                &service,
                &config,
                &BTreeMap::new(),
                &|| false,
                &|_, _| {}
            )
            .attempts,
            0
        );
        assert!(!format!("{config:?}").contains("NEVER-LOG-ME"));
    }

    #[test]
    fn bundled_defaults_resolve_exact_rows_and_do_not_invent_smtp_profile() {
        let config = AuditConfig {
            enabled: true,
            ..Default::default()
        };
        assert!(uses_bundled_dictionary(&config));
        assert!(validate(&config).is_ok());
        let matched = CredentialMatch {
            protocol: "rdp".into(),
            username: "John".into(),
            password_index: 0,
            dictionary_profile: Some("rdp".into()),
            factory_profile: None,
            cookie_names: Vec::new(),
        };
        assert_eq!(
            matched_password(&config, &matched, &BTreeMap::new()).as_deref(),
            Some("12345")
        );
        let mut overrides = BTreeMap::new();
        overrides.insert("rdp".into(), "John:workspace-secret".into());
        assert_eq!(
            matched_password(&config, &matched, &overrides).as_deref(),
            Some("workspace-secret")
        );
        let service: Service = serde_json::from_value(serde_json::json!({"port":587,"protocol":"tcp","name":"smtp","evidence":"","basis":"test"})).unwrap();
        let report = audit_service(
            "127.0.0.1",
            &service,
            &config,
            &BTreeMap::new(),
            &|| true,
            &|_, _| {},
        );
        assert_eq!(report.attempts, 0);
        assert!(report.errors[0].contains("no bundled dictionary"));
        assert!(!serde_json::to_string(&report).unwrap().contains("12345"));
    }

    #[test]
    fn bounds_and_custom_credentials_required() {
        let mut config = AuditConfig {
            enabled: true,
            dictionary_source: "custom".into(),
            ..Default::default()
        };
        assert!(validate(&config).is_err());
        config.usernames.push("tester".into());
        config.passwords.push("provided".into());
        assert!(validate(&config).is_ok());
        config.max_attempts = 101;
        assert!(validate(&config).is_err());
        config.max_attempts = 1;
        config.delay_ms = 0;
        assert!(validate(&config).is_err());
    }

    #[test]
    fn safety_profiles_enforce_attempt_caps_and_delay_floors() {
        let mut config = AuditConfig {
            enabled: true,
            usernames: vec!["approved-test-account".into()],
            passwords: vec!["fixture-only".into()],
            ..Default::default()
        };
        assert_eq!(config.safety_profile, "conservative");
        assert_eq!(config.max_attempts, 3);
        assert_eq!(config.delay_ms, 2000);
        assert!(validate(&config).is_ok());
        config.max_attempts = 4;
        assert!(validate(&config).is_err());
        config.max_attempts = 3;
        config.delay_ms = 1999;
        assert!(validate(&config).is_err());
        config.safety_profile = "balanced".into();
        config.max_attempts = 10;
        config.delay_ms = 1000;
        assert!(validate(&config).is_ok());
        config.delay_ms = 999;
        assert!(validate(&config).is_err());
        config.safety_profile = "custom".into();
        config.max_attempts = 100;
        config.delay_ms = 250;
        assert!(validate(&config).is_ok());
        config.max_attempts = 101;
        assert!(validate(&config).is_err());
    }

    #[test]
    fn old_task_backups_keep_their_legacy_audit_limits() {
        let mut document = serde_json::json!({"tasks":[{"audit":{"enabled":true,"max_attempts":20,"delay_ms":1000}}]});
        migrate_legacy_audit_profiles(&mut document);
        let mut parsed: AuditConfig =
            serde_json::from_value(document["tasks"][0]["audit"].clone()).unwrap();
        assert_eq!(parsed.safety_profile, "custom");
        parsed.usernames.push("approved".into());
        parsed.passwords.push("test".into());
        assert!(validate(&parsed).is_ok());
    }

    #[test]
    fn service_protocols_select_bundled_profiles() {
        let cases = [
            (3306, "MySQL", "mysql"),
            (5432, "PostgreSQL", "postgres"),
            (1433, "MSSQL", "mssql"),
            (445, "SMB", "smb"),
            (161, "SNMP", "snmp"),
            (1883, "MQTT", "mqtt"),
            (5900, "VNC", "vnc"),
        ];
        for (port, name, protocol) in cases {
            let service: Service = serde_json::from_value(serde_json::json!({
                "port": port, "protocol": "tcp", "name": name, "evidence": "", "basis": "test"
            }))
            .unwrap();
            assert_eq!(detected_protocols(&service), vec![protocol]);
            assert_eq!(dictionary::profile(protocol, &service), Some(protocol));
        }
        let config = AuditConfig {
            enabled: true,
            protocols: vec!["mysql".into(), "snmp".into(), "vnc".into()],
            ..Default::default()
        };
        assert!(validate(&config).is_ok());
    }
}

#[cfg(test)]
mod mssql_trust_tests {
    use super::*;
    #[test]
    fn optional_sql_trust_configuration_is_backward_compatible_and_rejects_invalid_input_when_disabled()
     {
        let old: AuditConfig =
            serde_json::from_value(serde_json::json!({"enabled":false})).unwrap();
        assert!(old.mssql_ca_certificates.is_empty());
        for value in [
            "-----BEGIN PRIVATE KEY-----".into(),
            "x".repeat(65537),
            "-----BEGIN CERTIFICATE-----\nbad\n-----END CERTIFICATE-----".into(),
        ] {
            let config = AuditConfig {
                mssql_ca_certificates: value,
                ..Default::default()
            };
            assert!(validate(&config).unwrap_err().contains("public PEM CA"));
        }
        let config = AuditConfig {
            mssql_ca_certificates: String::new(),
            ..Default::default()
        };
        assert!(validate(&config).is_ok());
        assert!(!format!("{config:?}").contains("mssql_ca_certificates"));
        let saved = serde_json::to_value(&config).unwrap();
        assert_eq!(saved["mssql_ca_certificates"], "");
    }
}

#[cfg(test)]
mod http_factory_analysis_tests {
    use super::*;
    #[test]
    fn fresh_factory_provenance_has_a_separate_redacted_analysis_without_extra_attempts() {
        let report = AuditReport {
            attempts: 1,
            matches: vec![CredentialMatch {
                protocol: "https-basic".into(),
                username: "guest".into(),
                password_index: 0,
                dictionary_profile: None,
                factory_profile: Some("rabbitmq-factory-guest".into()),
                cookie_names: vec![],
            }],
            errors: vec![],
        };
        let row = http_factory_finding(&report).unwrap();
        assert_eq!(row.status, "risk_indicator");
        assert_eq!(row.severity, "medium");
        let encoded = serde_json::to_string(&row).unwrap();
        assert!(!encoded.contains("\"username\""));
        assert!(!encoded.contains("password_index"));
        assert!(!encoded.contains("cookie_names"));
        assert_eq!(report.attempts, 1);
        assert!(crate::protocol_checks::validate(&[row]));
        let mut generic = report.clone();
        generic.matches[0].factory_profile = None;
        assert!(http_factory_finding(&generic).is_none());
        let mut forged = report;
        forged.matches[0].factory_profile = Some("unknown-profile".into());
        assert!(http_factory_finding(&forged).is_none());
        assert!(http_factory_finding(&AuditReport::default()).is_none());
    }
}

#[cfg(test)]
mod password_inventory_tests {
    #[test]
    fn cleared_secrets_keep_the_original_credential_workflow() {
        let mut config = super::AuditConfig {
            enabled: true,
            usernames: vec!["operator".into()],
            passwords: vec!["isolated-fixture-password".into()],
            ..Default::default()
        };
        config.credential_mode = super::classify_credential_mode(&config).into();
        assert_eq!(config.credential_mode, "supplied");
        // A stop clears the in-memory secrets; the task still means "supplied".
        config.passwords.clear();
        assert!(!super::uses_bundled_dictionary(&config));
        assert!(!super::password_only_netbus(&config));
    }
    #[test]
    fn bundled_dictionary_metadata_survives_secret_clearing() {
        let config = super::AuditConfig {
            enabled: true,
            dictionary_source: "bundled".into(),
            credential_mode: "bundled".into(),
            ..Default::default()
        };
        assert!(super::uses_bundled_dictionary(&config));
        assert!(!super::password_only_netbus(&config));
    }
    #[test]
    fn password_only_mode_is_not_inferred_after_secrets_clear() {
        let mut config = super::AuditConfig {
            enabled: true,
            passwords: vec!["isolated-fixture-password".into()],
            ..Default::default()
        };
        config.credential_mode = super::classify_credential_mode(&config).into();
        assert_eq!(config.credential_mode, "password_only");
        config.passwords.clear();
        assert!(super::password_only_netbus(&config));
        assert!(!super::uses_bundled_dictionary(&config));
    }
    #[test]
    fn password_only_inventory_does_not_relax_ordinary_credential_auditing() {
        let mut config = super::AuditConfig {
            enabled: true,
            passwords: vec!["isolated-fixture-password".into()],
            ..Default::default()
        };
        assert!(super::validate(&config).is_err());
        assert!(super::validate_netbus_inventory(&config).is_ok());
        config
            .passwords
            .push("second-isolated-fixture-password".into());
        assert!(super::validate_netbus_inventory(&config).is_err());
        config.passwords.truncate(1);
        config.passwords[0] = "invalid\nvalue".into();
        assert!(super::validate_netbus_inventory(&config).is_err());
    }
}
