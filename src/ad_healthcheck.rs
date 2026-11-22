// SPDX-License-Identifier: AGPL-3.0-only
//! PingCastle-compatible read-only directory healthcheck.
//!
//! The rule catalog in [`catalog`] carries the rule identifiers, categories, computation
//! thresholds and maturity levels of the shipped PingCastle 3.5.1.33 assessment. This module
//! collects the directory evidence those rules consume, evaluates the rules that can be
//! decided from bounded read-only LDAP and SMB negotiation, and reports every rule that
//! needs evidence outside this scope as `not_assessed` with the required source.
use crate::ad::{Entry, Search};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[path = "ad_healthcheck_catalog.rs"]
mod catalog;
pub use catalog::RULES;

/// Maximum number of named values retained for one rule result.
pub const MAX_DETAILS: usize = 20;
/// Maximum accounts retained per object class for privileged-member resolution.
pub const MAX_PRINCIPALS: usize = 50_000;
const FILETIME_UNIX_EPOCH: i64 = 11_644_473_600;
const DAY: i64 = 86_400;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Category {
    StaleObjects,
    PrivilegedAccounts,
    Trusts,
    Anomalies,
}
impl Category {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StaleObjects => "stale_objects",
            Self::PrivilegedAccounts => "privileged_accounts",
            Self::Trusts => "trusts",
            Self::Anomalies => "anomalies",
        }
    }
}

/// Evidence source an original rule consumes. Rules whose source is not
/// [`Source::Directory`] or [`Source::Smb`] cannot be decided from this assessment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Directory,
    DirectoryAnalysis,
    Acl,
    Gpo,
    Pki,
    Registry,
    LiveProbe,
    Smb,
    ReplicationMetadata,
    ControlPath,
    UnicodeNormalization,
    BackupMetadata,
}
impl Source {
    pub fn reason(self) -> &'static str {
        match self {
            Self::Directory => "Directory evidence was not collected for this rule",
            Self::DirectoryAnalysis => {
                "Requires directory analysis that this assessment does not perform yet"
            }
            Self::Acl => "Requires object security descriptors and access-control entry evaluation",
            Self::Gpo => "Requires group policy file parsing from SYSVOL",
            Self::Pki => "Requires certification authority and certificate template analysis",
            Self::Registry => "Requires remote registry or server configuration access",
            Self::LiveProbe => {
                "Requires a live protocol probe outside the read-only directory scope"
            }
            Self::Smb => "Requires an SMB negotiation response",
            Self::ReplicationMetadata => "Requires per-account replication metadata",
            Self::ControlPath => "Requires compromise graph path analysis",
            Self::UnicodeNormalization => {
                "Requires Unicode normalization of service principal names"
            }
            Self::BackupMetadata => "Requires directory backup metadata files",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Computation {
    Threshold { score: u16, threshold: u16 },
    Presence { score: u16 },
    PerDiscover { score: u16 },
    PerDiscoverMin { score: u16, threshold: u16 },
    LessThan { score: u16, threshold: u16 },
}
impl Computation {
    fn points(self, value: u64) -> Option<u32> {
        match self {
            Self::Threshold { score, threshold } => {
                (value >= u64::from(threshold)).then_some(u32::from(score))
            }
            Self::Presence { score } => (value > 0).then_some(u32::from(score)),
            Self::PerDiscover { score } => {
                (value > 0).then(|| (value as u32).saturating_mul(u32::from(score)))
            }
            Self::PerDiscoverMin { score, threshold } => (value > 0).then(|| {
                (value as u32)
                    .saturating_mul(u32::from(score))
                    .max(u32::from(threshold))
            }),
            Self::LessThan { score, threshold } => {
                (value < u64::from(threshold)).then_some(u32::from(score))
            }
        }
    }
    pub fn threshold(self) -> Option<u16> {
        match self {
            Self::Threshold { threshold, .. }
            | Self::PerDiscoverMin { threshold, .. }
            | Self::LessThan { threshold, .. } => Some(threshold),
            _ => None,
        }
    }
}

pub struct RuleDef {
    pub id: &'static str,
    pub title: &'static str,
    pub category: Category,
    pub model: &'static str,
    pub maturity: u8,
    pub source: Source,
    pub computations: &'static [Computation],
}

/// One bounded LDAP search used by the healthcheck collectors.
#[derive(Clone, Copy)]
pub struct SearchSpec {
    pub key: &'static str,
    pub base: Base,
    pub scope: u8,
    pub filter: Filter,
    pub attrs: &'static [&'static str],
}

#[derive(Clone, Copy)]
pub enum Base {
    Domain,
    Configuration,
    Schema,
    DomainDnsZones,
    ForestDnsZones,
    /// Base scope on `<prefix><configuration naming context>`.
    ConfigPrefix(&'static str),
    /// Base scope on `<prefix><domain naming context>`.
    DomainPrefix(&'static str),
}

#[derive(Clone, Copy)]
pub enum Filter {
    And(&'static [Filter]),
    Or(&'static [Filter]),
    Present(&'static str),
    Eq(&'static str, &'static str),
    /// Equality with a trailing wildcard.
    Prefix(&'static str, &'static str),
}

pub struct NamingContexts {
    pub domain: String,
    pub configuration: String,
    pub schema: String,
    pub forest_domain: Option<String>,
}
impl Base {
    pub fn dn(self, nc: &NamingContexts) -> Option<String> {
        match self {
            Self::Domain => Some(nc.domain.clone()),
            Self::Configuration => Some(nc.configuration.clone()),
            Self::Schema => Some(nc.schema.clone()),
            Self::DomainDnsZones => Some(format!("DC=DomainDnsZones,{}", nc.domain)),
            Self::ForestDnsZones => nc
                .forest_domain
                .as_ref()
                .map(|root| format!("DC=ForestDnsZones,{root}")),
            Self::ConfigPrefix(prefix) => Some(format!("{prefix}{}", nc.configuration)),
            Self::DomainPrefix(prefix) => Some(format!("{prefix}{}", nc.domain)),
        }
    }
}

pub const SEARCHES: &[SearchSpec] = &[
    SearchSpec {
        key: "domain",
        base: Base::Domain,
        scope: 0,
        filter: Filter::Present("objectClass"),
        attrs: &[
            "objectSid",
            "whenCreated",
            "minPwdLength",
            "pwdHistoryLength",
            "maxPwdAge",
            "lockoutThreshold",
            "lockoutDuration",
            "pwdProperties",
            "minPwdAge",
            "lockOutObservationWindow",
            "ms-DS-MachineAccountQuota",
            "wellKnownObjects",
        ],
    },
    SearchSpec {
        key: "partitions",
        base: Base::ConfigPrefix("CN=Partitions,"),
        scope: 2,
        filter: Filter::Present("objectClass"),
        attrs: &["nETBIOSName", "msDS-EnabledFeature", "nCName"],
    },
    SearchSpec {
        key: "directory_service",
        base: Base::ConfigPrefix("CN=Directory Service,CN=Windows NT,CN=Services,"),
        scope: 0,
        filter: Filter::Present("objectClass"),
        attrs: &["dSHeuristics"],
    },
    SearchSpec {
        key: "kds",
        base: Base::Configuration,
        scope: 2,
        filter: Filter::Eq("objectClass", "msKds-ProvRootKey"),
        attrs: &["distinguishedName"],
    },
    SearchSpec {
        key: "schema",
        base: Base::Schema,
        scope: 0,
        filter: Filter::Present("objectClass"),
        attrs: &["objectVersion", "schemaInfo"],
    },
    SearchSpec {
        key: "java_schema",
        base: Base::Schema,
        scope: 1,
        filter: Filter::And(&[
            Filter::Eq("objectClass", "attributeSchema"),
            Filter::Prefix("lDAPDisplayName", "java"),
        ]),
        attrs: &["lDAPDisplayName"],
    },
    SearchSpec {
        key: "laps_schema",
        base: Base::Schema,
        scope: 1,
        filter: Filter::And(&[
            Filter::Eq("objectClass", "attributeSchema"),
            Filter::Or(&[
                Filter::Eq("lDAPDisplayName", "ms-Mcs-AdmPwd"),
                Filter::Eq("lDAPDisplayName", "msLAPS-Password"),
            ]),
        ]),
        attrs: &["lDAPDisplayName"],
    },
    SearchSpec {
        key: "krbtgt",
        base: Base::Domain,
        scope: 2,
        filter: Filter::And(&[
            Filter::Eq("objectClass", "user"),
            Filter::Eq("sAMAccountName", "krbtgt"),
        ]),
        attrs: &["pwdLastSet", "userAccountControl"],
    },
    SearchSpec {
        key: "computers",
        base: Base::Domain,
        scope: 2,
        filter: Filter::Eq("objectCategory", "computer"),
        attrs: &[
            "distinguishedName",
            "dNSHostName",
            "name",
            "sAMAccountName",
            "objectClass",
            "objectCategory",
            "operatingSystem",
            "operatingSystemVersion",
            "pwdLastSet",
            "lastLogonTimestamp",
            "whenCreated",
            "userAccountControl",
            "primaryGroupID",
            "objectSid",
            "servicePrincipalName",
            "sIDHistory",
            "msDS-IsRODC",
            "msDS-isGC",
            "msDS-RevealOnDemandGroup",
            "msDS-NeverRevealGroup",
            "msDS-RevealedUsers",
            "msDS-KrbTgtLink",
        ],
    },
    SearchSpec {
        key: "users",
        base: Base::Domain,
        scope: 2,
        filter: Filter::Or(&[
            Filter::And(&[
                Filter::Eq("objectClass", "user"),
                Filter::Eq("objectCategory", "person"),
            ]),
            Filter::Eq("objectClass", "inetOrgPerson"),
            Filter::Eq("objectCategory", "msDS-GroupManagedServiceAccount"),
            Filter::Eq("objectCategory", "msDS-ManagedServiceAccount"),
            Filter::Eq("objectCategory", "msDS-DelegatedManagedServiceAccount"),
        ]),
        attrs: &[
            "distinguishedName",
            "sAMAccountName",
            "userPrincipalName",
            "userAccountControl",
            "pwdLastSet",
            "lastLogonTimestamp",
            "whenCreated",
            "primaryGroupID",
            "objectSid",
            "sIDHistory",
            "msDS-SupportedEncryptionTypes",
            "servicePrincipalName",
            "adminCount",
            "objectClass",
            "objectCategory",
            "mail",
            "scriptPath",
            "unixUserPassword",
            "userPassword",
        ],
    },
    SearchSpec {
        key: "groups",
        base: Base::Domain,
        scope: 2,
        filter: Filter::Eq("objectClass", "group"),
        attrs: &[
            "objectSid",
            "sAMAccountName",
            "name",
            "groupType",
            "adminCount",
            "member",
            "whenCreated",
        ],
    },
    SearchSpec {
        key: "trusts",
        base: Base::DomainPrefix("CN=System,"),
        scope: 2,
        filter: Filter::Eq("objectClass", "trustedDomain"),
        attrs: &[
            "trustPartner",
            "trustDirection",
            "trustAttributes",
            "trustType",
            "flatName",
            "securityIdentifier",
            "whenCreated",
            "msDS-SupportedEncryptionTypes",
        ],
    },
    SearchSpec {
        key: "dns_zones_domain",
        base: Base::DomainDnsZones,
        scope: 2,
        filter: Filter::Eq("objectClass", "dnsZone"),
        attrs: &["name", "dnsProperty"],
    },
    SearchSpec {
        key: "dns_zones_forest",
        base: Base::ForestDnsZones,
        scope: 2,
        filter: Filter::Eq("objectClass", "dnsZone"),
        attrs: &["name", "dnsProperty"],
    },
];

/// Well-known group RIDs that PingCastle treats as privileged.
const PRIVILEGED_RIDS: [u32; 15] = [
    500, 512, 517, 518, 519, 526, 527, 544, 548, 549, 550, 551, 552, 569, 525,
];

fn filetime(entry: &Entry, key: &str) -> Option<i64> {
    let value = entry.number(key)?;
    (value > 0).then(|| value / 10_000_000 - FILETIME_UNIX_EPOCH)
}
fn boolean(entry: &Entry, key: &str) -> Option<bool> {
    match entry.text(key)?.trim().to_ascii_uppercase().as_str() {
        "TRUE" => Some(true),
        "FALSE" => Some(false),
        _ => None,
    }
}
fn strings(entry: &Entry, key: &str) -> Vec<String> {
    entry
        .attrs
        .get(key)
        .map(|values| {
            values
                .iter()
                .filter_map(|value| std::str::from_utf8(value).ok())
                .filter(|value| value.len() <= 512 && !value.chars().any(char::is_control))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}
fn binaries(entry: &Entry, key: &str) -> Vec<Vec<u8>> {
    entry
        .attrs
        .get(&key.to_ascii_lowercase())
        .map(|values| {
            values
                .iter()
                .filter(|value| !value.is_empty() && value.len() <= 4096)
                .cloned()
                .collect()
        })
        .unwrap_or_default()
}
/// Direct membership values, including a server-side ranged `member` response.
fn members(entry: &Entry) -> Vec<String> {
    if let Some(values) = entry.attrs.get("member") {
        return values
            .iter()
            .filter_map(|value| std::str::from_utf8(value).ok())
            .map(str::to_owned)
            .collect();
    }
    let mut out = Vec::new();
    for (key, values) in &entry.attrs {
        if !key.starts_with("member;range=") {
            continue;
        }
        for value in values {
            if let Ok(value) = std::str::from_utf8(value) {
                out.push(value.to_owned());
            }
        }
    }
    out
}
fn sid_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let count = usize::from(bytes[1]);
    if count == 0 || bytes.len() != 8 + count * 4 {
        return None;
    }
    let authority = bytes[2..8]
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    let mut out = format!("S-{}-{authority}", bytes[0]);
    for index in 0..count {
        let at = 8 + index * 4;
        out.push_str(&format!(
            "-{}",
            u32::from_le_bytes(bytes[at..at + 4].try_into().ok()?)
        ));
    }
    Some(out)
}
fn sid_of(entry: &Entry) -> Option<String> {
    sid_string(entry.attrs.get("objectsid")?.first()?)
}
fn sid_rid(sid: &str) -> Option<u32> {
    sid.rsplit('-').next()?.parse().ok()
}
fn sid_domain(sid: &str) -> Option<String> {
    // A domain SID is S-1-5-21-a-b-c; keep the domain part without the RID.
    let mut parts = sid.split('-');
    if parts.next() != Some("S") || parts.next() != Some("1") || parts.next() != Some("5") {
        return None;
    }
    if parts.next() != Some("21") {
        return None;
    }
    let mut out = String::from("S-1-5-21");
    for _ in 0..3 {
        out.push('-');
        out.push_str(parts.next()?);
    }
    Some(out)
}
fn canon_os(value: Option<&str>) -> String {
    let Some(os) = value.map(str::trim).filter(|os| !os.is_empty()) else {
        return "OperatingSystem not set".into();
    };
    let os = os.replace('\u{a0}', " ");
    let lower = os.to_ascii_lowercase();
    let has = |pattern: &str| lower.contains(pattern);
    let family = if has("windows") && has(" 2000") {
        "Windows 2000"
    } else if has("windows server") && has(" 2003") {
        "Windows 2003"
    } else if has("windows server") && has(" 2008") {
        "Windows 2008"
    } else if has("windows server") && has(" 2012") {
        "Windows 2012"
    } else if has("windows server") && has(" 2016") {
        "Windows 2016"
    } else if has("windows server") && has(" 2019") {
        "Windows 2019"
    } else if has("windows server") && has(" 2022") {
        "Windows 2022"
    } else if has("windows server") && has(" 2025") {
        "Windows 2025"
    } else if has("windows") && has(" embedded") {
        "Windows Embedded"
    } else if has("windows") && has(" 7") {
        "Windows 7"
    } else if has("windows") && has(" 8") {
        "Windows 8"
    } else if has("windows") && has(" xp") {
        "Windows XP"
    } else if has("windows") && has(" 10") {
        "Windows 10"
    } else if has("windows") && has(" 11") {
        "Windows 11"
    } else if has("windows") && has(" vista") {
        "Windows Vista"
    } else if has("windows") && has(" nt") {
        "Windows NT"
    } else {
        // Unknown labels are kept but bounded so a hostile value cannot grow the report.
        return os.chars().take(64).collect();
    };
    family.into()
}

#[derive(Clone, Debug, Default)]
pub struct Principal {
    pub dn: String,
    pub name: String,
    pub enabled: bool,
    pub created: Option<i64>,
    pub pwd_last_set: Option<i64>,
    pub last_logon: Option<i64>,
    pub uac: i64,
    pub class: String,
    pub has_spn: bool,
    pub sid: Option<String>,
    pub sids: Vec<String>,
    pub mail: bool,
    pub admin_count: Option<i64>,
    pub primary_group: Option<u32>,
    pub os: String,
    pub dns_hostname: Option<String>,
    pub script_path: Option<String>,
    pub encryption_types: Option<i64>,
    pub rodc_reveal: Vec<String>,
    pub rodc_never: Vec<String>,
    pub rodc_revealed: Vec<String>,
    pub rodc_krbtgt: Option<String>,
    pub is_rodc: Option<bool>,
    pub unix_password: bool,
    pub upn_local: Option<String>,
    pub duplicate: bool,
    pub cluster: bool,
}

impl Principal {
    fn from_entry(entry: &Entry) -> Self {
        let uac = entry.number("userAccountControl").unwrap_or(0);
        let class = entry
            .text("objectCategory")
            .and_then(|value| value.split(',').next())
            .unwrap_or_default()
            .trim()
            .trim_start_matches("CN=")
            .trim_start_matches("cn=")
            .to_ascii_lowercase();
        let upn_local = entry.text("userPrincipalName").and_then(|upn| {
            let local = upn.split('@').next().unwrap_or_default().trim();
            (!local.is_empty() && local.len() <= 256).then(|| local.to_owned())
        });
        Self {
            dn: entry.dn.clone(),
            name: entry
                .text("sAMAccountName")
                .or_else(|| entry.text("name"))
                .unwrap_or_default()
                .to_owned(),
            enabled: uac & 2 == 0 && uac != 0,
            created: filetime(entry, "whenCreated").or_else(|| date_text(entry, "whenCreated")),
            pwd_last_set: filetime(entry, "pwdLastSet"),
            last_logon: filetime(entry, "lastLogonTimestamp"),
            uac,
            class,
            has_spn: strings(entry, "servicePrincipalName")
                .iter()
                .any(|spn| !spn.trim().is_empty()),
            sid: sid_of(entry),
            sids: binaries(entry, "sIDHistory")
                .iter()
                .filter_map(|value| sid_string(value))
                .collect(),
            mail: !strings(entry, "mail").is_empty(),
            admin_count: entry.number("adminCount"),
            primary_group: entry
                .number("primaryGroupID")
                .and_then(|value| u32::try_from(value).ok()),
            os: canon_os(entry.text("operatingSystem")),
            dns_hostname: entry.text("dNSHostName").map(str::to_owned),
            script_path: entry.text("scriptPath").map(str::to_owned),
            encryption_types: entry.number("msDS-SupportedEncryptionTypes"),
            rodc_reveal: strings(entry, "msDS-RevealOnDemandGroup"),
            rodc_never: strings(entry, "msDS-NeverRevealGroup"),
            rodc_revealed: strings(entry, "msDS-RevealedUsers"),
            rodc_krbtgt: entry.text("msDS-KrbTgtLink").map(str::to_owned),
            is_rodc: boolean(entry, "msDS-IsRODC"),
            unix_password: !binaries(entry, "unixUserPassword").is_empty()
                || !binaries(entry, "userPassword").is_empty(),
            upn_local,
            cluster: strings(entry, "servicePrincipalName")
                .iter()
                .any(|spn| spn.starts_with("MSClusterVirtualServer/")),
            duplicate: entry.dn.to_ascii_lowercase().contains("cnf:")
                || entry
                    .text("sAMAccountName")
                    .is_some_and(|name| name.to_ascii_lowercase().starts_with("$duplicate-")),
        }
    }
    fn is_dc(&self) -> bool {
        self.dn
            .to_ascii_lowercase()
            .contains("ou=domain controllers,dc=")
            || matches!(self.primary_group, Some(516 | 521))
    }
    fn is_active(&self, now: i64) -> bool {
        let six_months = 182 * DAY;
        self.created.is_some_and(|value| value + six_months > now)
            || self
                .last_logon
                .is_some_and(|value| value + six_months > now)
            || self
                .pwd_last_set
                .is_some_and(|value| value + six_months > now)
    }
    fn can_be_delegated(&self) -> bool {
        self.uac & 0x10_0000 == 0
    }
    fn uses_des(&self) -> bool {
        self.uac & 0x20_0000 != 0 || self.encryption_types.is_some_and(|value| value & 3 != 0)
    }
}

/// `whenCreated` is a generalized time string; only the date part is used.
fn date_text(entry: &Entry, key: &str) -> Option<i64> {
    let text = entry.text(key)?.trim();
    if text.len() < 8 || !text.as_bytes()[..8].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let year: i64 = text[0..4].parse().ok()?;
    let month: i64 = text[4..6].parse().ok()?;
    let day: i64 = text[6..8].parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(year, month, day) * DAY)
}
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    // Howard Hinnant's civil-from-days inverse; enough for certificate and object dates.
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[derive(Clone, Debug, Default)]
pub struct Group {
    pub dn: String,
    pub name: String,
    pub sid: Option<String>,
    pub members: Option<Vec<String>>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Trust {
    pub partner: String,
    pub direction: i64,
    pub attributes: i64,
    pub trust_type: i64,
    pub sid: Option<String>,
    pub encryption_types: Option<i64>,
}

#[derive(Clone, Debug, Default)]
pub struct Zone {
    pub name: String,
    pub insecure_update: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SmbSigning {
    /// Signing is offered and required.
    Required,
    /// Signing is offered but not required.
    Enabled,
    /// Signing is neither offered nor required.
    Disabled,
    NotAssessed,
}

#[derive(Clone, Debug, Default)]
pub struct Evidence {
    pub domain_fqdn: String,
    pub forest_fqdn: String,
    pub domain_sid: Option<String>,
    pub domain_created: Option<i64>,
    pub netbios: Option<String>,
    pub domain_functionality: Option<u32>,
    pub forest_functionality: Option<u32>,
    pub schema_version: Option<u32>,
    pub kds_root_key: Option<bool>,
    pub recycle_bin: Option<bool>,
    pub ds_heuristics: Option<String>,
    pub machine_quota: Option<i64>,
    pub krbtgt_pwd_last_set: Option<i64>,
    pub dc_2008_install: Option<i64>,
    pub java_schema: Option<bool>,
    pub default_ou_changed: Option<Vec<(String, String)>>,
    pub sid_history_auditing: Option<bool>,
    pub azure_sso: Option<i64>,
    pub laps_installed: Option<bool>,
    pub users: Vec<Principal>,
    pub users_truncated: bool,
    pub computers: Vec<Principal>,
    pub computers_truncated: bool,
    pub groups: Vec<Group>,
    pub trusts: Option<Vec<Trust>>,
    pub zones: Option<Vec<Zone>>,
    pub smb_signing: BTreeMap<String, SmbSigning>,
    pub coverage: BTreeMap<&'static str, &'static str>,
}

impl Evidence {
    pub fn new(domain_fqdn: String, forest_fqdn: String) -> Self {
        Self {
            domain_fqdn,
            forest_fqdn,
            ..Default::default()
        }
    }
    fn complete(&self, key: &str) -> bool {
        self.coverage.get(key) == Some(&"completed")
    }
    pub fn ingest(&mut self, key: &str, search: &Search) {
        match key {
            "domain" => self.domain(search),
            "partitions" => self.partitions(search),
            "directory_service" => {
                self.ds_heuristics = search
                    .entries
                    .first()
                    .and_then(|entry| entry.text("dSHeuristics"))
                    .map(str::to_owned);
            }
            "kds" => self.kds_root_key = Some(!search.entries.is_empty()),
            "schema" => {
                if let Some(entry) = search.entries.first() {
                    self.schema_version = entry
                        .number("objectVersion")
                        .and_then(|value| u32::try_from(value).ok());
                }
            }
            "java_schema" => {
                self.java_schema = Some(search.entries.iter().any(|entry| {
                    entry.text("lDAPDisplayName").is_some_and(|name| {
                        matches!(
                            name.to_ascii_lowercase().as_str(),
                            "javacodebase"
                                | "javafactory"
                                | "javaclassname"
                                | "javadeserializedata"
                                | "javaserializeddata"
                                | "javaremotelocation"
                        )
                    })
                }))
            }
            "laps_schema" => {
                self.laps_installed = Some(!search.entries.is_empty());
            }
            "krbtgt" => {
                self.krbtgt_pwd_last_set = search
                    .entries
                    .iter()
                    .find(|entry| {
                        entry
                            .text("sAMAccountName")
                            .is_none_or(|name| name.eq_ignore_ascii_case("krbtgt"))
                    })
                    .and_then(|entry| filetime(entry, "pwdLastSet"));
            }
            "computers" => {
                let remaining = MAX_PRINCIPALS.saturating_sub(self.computers.len());
                let mut principals = search
                    .entries
                    .iter()
                    .take(remaining)
                    .map(Principal::from_entry)
                    .collect::<Vec<_>>();
                for principal in &mut principals {
                    if principal.name.eq_ignore_ascii_case("AZUREADSSOACC$") {
                        self.azure_sso = Some(
                            [principal.created, principal.pwd_last_set]
                                .into_iter()
                                .flatten()
                                .max()
                                .unwrap_or(0),
                        );
                    }
                }
                self.computers_truncated |= search.entries.len() > remaining;
                self.computers.extend(principals);
            }
            "users" => {
                let remaining = MAX_PRINCIPALS.saturating_sub(self.users.len());
                self.users_truncated |= search.entries.len() > remaining;
                self.users.extend(
                    search
                        .entries
                        .iter()
                        .take(remaining)
                        .map(Principal::from_entry),
                );
            }
            "groups" => {
                self.groups = search
                    .entries
                    .iter()
                    .map(|entry| Group {
                        dn: entry.dn.clone(),
                        name: entry
                            .text("sAMAccountName")
                            .or_else(|| entry.text("name"))
                            .unwrap_or_default()
                            .to_owned(),
                        sid: sid_of(entry),
                        members: (!members(entry).is_empty()).then(|| members(entry)),
                        truncated: entry
                            .attrs
                            .keys()
                            .any(|attr| attr.starts_with("member;range=")),
                    })
                    .collect();
                if let Some(netbios) = &self.netbios {
                    self.sid_history_auditing =
                        Some(self.groups.iter().any(|group| {
                            group.name.eq_ignore_ascii_case(&format!("{netbios}$$$"))
                        }));
                }
                // PingCastle dates the AES rollout from the Read-only Domain Controllers
                // group creation, which exists in every domain at the same level.
                if self.dc_2008_install.is_none() {
                    self.dc_2008_install = search
                        .entries
                        .iter()
                        .find(|entry| sid_of(entry).as_deref().and_then(sid_rid) == Some(521))
                        .and_then(|entry| {
                            filetime(entry, "whenCreated")
                                .or_else(|| date_text(entry, "whenCreated"))
                        });
                }
            }
            "trusts" => {
                self.trusts = Some(
                    search
                        .entries
                        .iter()
                        .map(|entry| Trust {
                            partner: entry
                                .text("trustPartner")
                                .unwrap_or_default()
                                .to_ascii_lowercase(),
                            direction: entry.number("trustDirection").unwrap_or(0),
                            attributes: entry.number("trustAttributes").unwrap_or(0),
                            trust_type: entry.number("trustType").unwrap_or(0),
                            sid: entry
                                .attrs
                                .get("securityidentifier")
                                .and_then(|values| values.first())
                                .and_then(|value| sid_string(value)),
                            encryption_types: entry.number("msDS-SupportedEncryptionTypes"),
                        })
                        .collect(),
                );
            }
            "dns_zones_domain" | "dns_zones_forest" => {
                let zones = self.zones.get_or_insert_with(Vec::new);
                for entry in &search.entries {
                    let name = entry.text("name").unwrap_or_default().to_ascii_lowercase();
                    if name.contains("cnf:") || name.contains("inprogress") {
                        continue;
                    }
                    zones.push(Zone {
                        insecure_update: insecure_zone_update(entry),
                        name,
                    });
                }
            }
            _ => {}
        }
    }
    fn domain(&mut self, search: &Search) {
        let Some(entry) = search.entries.first() else {
            return;
        };
        self.domain_sid = sid_of(entry);
        self.domain_created =
            filetime(entry, "whenCreated").or_else(|| date_text(entry, "whenCreated"));
        self.machine_quota = entry.number("ms-DS-MachineAccountQuota");
        if let Some(objects) = entry.attrs.get("wellknownobjects") {
            let mut changed = Vec::new();
            for value in objects {
                let Ok(value) = std::str::from_utf8(value) else {
                    continue;
                };
                let Some((guid, dn)) = value.split_once(':') else {
                    continue;
                };
                let guid = guid.trim_start_matches("B:").to_ascii_uppercase();
                let expected = match guid.as_str() {
                    "A361B2FFFFD211D1AA4B00C04FD7D83A" => "OU=Domain Controllers",
                    "22B70C67D56E4EFB91E9300FCA3DC1AA" => "CN=ForeignSecurityPrincipals",
                    "2FBAC1870ADE11D297C400C04FD8D5CD" => "CN=Infrastructure",
                    "AB8153B7768811D1ADED00C04FD8D5CD" => "CN=LostAndFound",
                    "F4BE92A4C777485E878E9421D53087DB" => "CN=Microsoft,CN=Program Data",
                    "6227F0AF1FC2410D8E3BB10615BB5B0F" => "CN=NTDS Quotas",
                    "09460C08AE1E4A4EA0F64AEE7DAA1E5A" => "CN=Program Data",
                    "AB1D30F3768811D1ADED00C04FD8D5CD" => "CN=System",
                    "A9D1CA15768811D1ADED00C04FD8D5CD" => "CN=Users",
                    "1EB93889E40C45DF9F0C64D23BBB6237" => "CN=Managed Service Accounts",
                    _ => continue,
                };
                changed.push((expected.to_owned(), dn.trim().to_owned()));
            }
            if !changed.is_empty() {
                self.default_ou_changed = Some(changed);
            }
        }
    }
    fn partitions(&mut self, search: &Search) {
        for entry in &search.entries {
            if let Some(name) = entry.text("nETBIOSName") {
                self.netbios = Some(name.to_owned());
            }
            if self.recycle_bin != Some(true)
                && strings(entry, "msDS-EnabledFeature").iter().any(|feature| {
                    feature
                        .to_ascii_lowercase()
                        .starts_with("cn=recycle bin feature,")
                })
            {
                self.recycle_bin = Some(true);
            }
        }
        self.recycle_bin.get_or_insert(false);
    }
}

/// `dnsProperty` is a list of DNS_RPC_PROPERTY structures; the zone update
/// property carries the update policy value at offset 20.
fn insecure_zone_update(entry: &Entry) -> bool {
    let Some(values) = entry.attrs.get("dnsproperty") else {
        return false;
    };
    for value in values {
        if value.len() < 21 {
            continue;
        }
        let id = u32::from_le_bytes(value[16..20].try_into().unwrap_or([0; 4]));
        if id != 0x2 {
            continue;
        }
        let length = u32::from_le_bytes(value[0..4].try_into().unwrap_or([0; 4])) as usize;
        if length == 0 || 20 + length > value.len() {
            continue;
        }
        if value[20] == 1 {
            return true;
        }
    }
    false
}

// --- evaluation -----------------------------------------------------------

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleResult {
    pub id: String,
    pub title: String,
    pub category: String,
    pub model: String,
    pub status: String,
    pub points: u32,
    pub value: Option<u64>,
    pub threshold: Option<u64>,
    pub maturity: u8,
    pub source: String,
    pub details: Vec<String>,
    pub note: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub score: u32,
    pub maturity: u8,
    pub categories: BTreeMap<String, u32>,
    pub assessed: usize,
    pub risky: usize,
    pub not_assessed: usize,
    pub rules: Vec<RuleResult>,
    pub omitted_rules: usize,
}

/// Rules whose deciding directory attributes are not replicated, so a read-only LDAP
/// assessment cannot decide them even when collection succeeds.
const EVIDENCE_GAPS: &[(&str, &str)] = &[
    (
        "T-Inactive",
        "Trust last-authentication timestamps are not stored as replicated directory attributes",
    ),
    (
        "S-OS-W10",
        "Deciding Windows 10/11 release end-of-support dates requires a maintained lifecycle table",
    ),
];

struct Outcome {
    value: u64,
    details: Vec<String>,
    note: String,
}
fn found(value: u64, details: Vec<String>, note: &str) -> Option<Outcome> {
    Some(Outcome {
        value,
        details,
        note: note.to_owned(),
    })
}

struct Context {
    now: i64,
    salt: String,
}

impl Context {
    fn mask(&self, dn: &str) -> String {
        format!(
            "object-{}",
            &crate::operations::hash(format!("{}:{dn}", self.salt).as_bytes())[..12]
        )
    }
}

#[derive(Default)]
struct Derived {
    privileged_members: BTreeSet<String>,
    privileged_member_list: Vec<Principal>,
    protected_users: BTreeSet<String>,
    krbtgt_accounts: Vec<String>,
    rodc_accounts: Vec<Principal>,
    sid_history: BTreeMap<String, (u64, bool)>,
    domain_sid_history_count: u64,
}

fn derive(ev: &Evidence) -> Derived {
    let mut derived = Derived::default();
    let domain_sid = ev.domain_sid.clone().unwrap_or_default();
    let privileged_sids = PRIVILEGED_RIDS
        .iter()
        .filter_map(|rid| sid_domain(&domain_sid).map(|prefix| format!("{prefix}-{rid}")))
        .collect::<BTreeSet<_>>();
    let mut by_dn: BTreeMap<String, &Group> = BTreeMap::new();
    for group in &ev.groups {
        by_dn.insert(group.dn.to_ascii_lowercase(), group);
    }
    let mut roots = Vec::new();
    for group in &ev.groups {
        let privileged = group
            .sid
            .as_ref()
            .is_some_and(|sid| privileged_sids.contains(sid))
            || group.name.eq_ignore_ascii_case("dnsadmins");
        if privileged {
            roots.push(group.dn.clone());
        }
        if group.name.eq_ignore_ascii_case("Protected Users")
            || group
                .sid
                .as_ref()
                .is_some_and(|sid| sid_rid(sid) == Some(525))
        {
            for member in group.members.clone().unwrap_or_default() {
                derived.protected_users.insert(member.to_ascii_lowercase());
            }
        }
    }
    // Nested membership expansion, bounded by the number of loaded groups.
    let mut seen = BTreeSet::new();
    let mut queue: VecDeque<String> = roots.into_iter().collect();
    let mut visited = BTreeSet::new();
    while let Some(root) = queue.pop_front() {
        if !visited.insert(root.to_ascii_lowercase()) {
            continue;
        }
        let Some(group) = by_dn.get(&root.to_ascii_lowercase()) else {
            continue;
        };
        for member in group.members.clone().unwrap_or_default() {
            let key = member.to_ascii_lowercase();
            if let Some(nested) = by_dn.get(&key) {
                queue.push_back(nested.dn.clone());
            } else if seen.insert(key.clone()) {
                derived.privileged_members.insert(key);
            }
        }
    }
    for principal in ev.users.iter().chain(ev.computers.iter()) {
        if derived
            .privileged_members
            .contains(&principal.dn.to_ascii_lowercase())
        {
            derived.privileged_member_list.push(principal.clone());
        }
        if principal.name.eq_ignore_ascii_case("krbtgt")
            || principal.name.to_ascii_lowercase().starts_with("krbtgt_")
        {
            derived.krbtgt_accounts.push(principal.dn.clone());
        }
        if principal.is_rodc == Some(true) {
            derived.rodc_accounts.push(principal.clone());
        }
        for sid in &principal.sids {
            let Some(domain) = sid_domain(sid) else {
                continue;
            };
            let entry = derived
                .sid_history
                .entry(domain.clone())
                .or_insert((0, false));
            entry.0 += 1;
            if matches!(sid_rid(sid), Some(500 | 502 | 512 | 518 | 519 | 544)) {
                entry.1 = true;
            }
            if domain == ev.domain_sid.clone().unwrap_or_default() {
                derived.domain_sid_history_count += 1;
            }
        }
    }
    derived
}

fn account_value(ev: &Evidence) -> u64 {
    ev.users.len() as u64
}

fn evaluate_rule(id: &str, ev: &Evidence, ctx: &Context, d: &Derived) -> Option<Outcome> {
    let now = ctx.now;
    let users = &ev.users;
    let computers = &ev.computers;
    let active_users = users
        .iter()
        .filter(|p| p.enabled && p.is_active(now))
        .count() as u64;
    let enabled_users = users.iter().filter(|p| p.enabled).count() as u64;
    let inactive_users = users
        .iter()
        .filter(|p| p.enabled && !p.is_active(now))
        .count() as u64;
    let active_computers = computers
        .iter()
        .filter(|p| p.enabled && p.is_active(now))
        .count() as u64;
    let enabled_computers = computers.iter().filter(|p| p.enabled).count() as u64;
    let inactive_computers = computers
        .iter()
        .filter(|p| p.enabled && !p.is_active(now))
        .count() as u64;
    let os_count = |family: &str| {
        computers
            .iter()
            .filter(|p| p.enabled && p.is_active(now) && p.os == family)
            .count() as u64
    };
    let dc_os_count = |family: &str| {
        computers
            .iter()
            .filter(|p| p.enabled && p.is_dc() && p.os == family)
            .count() as u64
    };
    let masked = |list: &[&Principal], limit: usize| {
        list.iter()
            .take(limit)
            .map(|p| ctx.mask(&p.dn))
            .collect::<Vec<_>>()
    };
    match id {
        "A-Krbtgt" => {
            let change = ev.krbtgt_pwd_last_set?;
            let days = ((now - change).max(0) / DAY) as u64;
            found(
                days,
                Vec::new(),
                &format!("The krbtgt password was last set {days} day(s) before the assessment"),
            )
        }
        "A-Guest" => {
            let guest = users
                .iter()
                .find(|p| p.sid.as_ref().is_some_and(|sid| sid_rid(sid) == Some(501)))?;
            found(
                u64::from(guest.enabled),
                Vec::new(),
                "The built-in Guest account state was read",
            )
        }
        "A-NotEnoughDC" => found(
            computers.iter().filter(|p| p.enabled && p.is_dc()).count() as u64,
            Vec::new(),
            "Enabled domain controller accounts in the domain",
        ),
        "A-ProtectedUsers" => found(
            u64::from(ev.schema_version.is_some_and(|version| version < 69)),
            Vec::new(),
            "Schema objectVersion compared with the Protected Users introduction level",
        ),
        "A-LAPS-Not-Installed" => found(
            u64::from(!ev.laps_installed?),
            Vec::new(),
            "Schema support for legacy LAPS or Windows LAPS password attributes",
        ),
        "A-DsHeuristicsAllowAnonNSPI"
        | "A-DsHeuristicsAnonymous"
        | "A-DsHeuristicsDoNotVerifyUniqueness"
        | "A-DsHeuristicsLDAPSecurity"
        | "P-DsHeuristicsAdminSDExMask"
        | "P-DsHeuristicsDoListObject" => ds_heuristics(id, ev.ds_heuristics.as_deref()),
        "A-DnsZoneUpdate1" | "A-DnsZoneUpdate2" => {
            let zones = ev.zones.as_ref()?;
            let domain = ev.domain_fqdn.to_ascii_lowercase();
            let mut details = Vec::new();
            for zone in zones.iter().filter(|zone| zone.insecure_update) {
                let primary = zone.name == domain
                    || zone.name == "rootdnsservers"
                    || zone.name.starts_with("_msdcs.");
                if primary == (id == "A-DnsZoneUpdate1") {
                    details.push(zone.name.clone());
                }
            }
            found(
                details.len() as u64,
                details,
                "AD-integrated DNS zones whose replicated allow-update property permits insecure updates",
            )
        }
        "A-UnixPwd" => {
            let list = users
                .iter()
                .filter(|p| p.enabled && p.unix_password)
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled accounts exposing a UNIX password attribute",
            )
        }
        "A-UpnSamCollision" => {
            let sams = users
                .iter()
                .chain(computers.iter())
                .filter(|p| !p.name.is_empty())
                .map(|p| p.name.to_ascii_lowercase())
                .collect::<BTreeSet<_>>();
            let list = users
                .iter()
                .filter(|p| {
                    p.upn_local.as_ref().is_some_and(|local| {
                        !local.eq_ignore_ascii_case(&p.name)
                            && sams.contains(&local.to_ascii_lowercase())
                    })
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "User principal name local parts that equal another account name",
            )
        }
        "A-DnsHostnameMismatch" => {
            let list = computers
                .iter()
                .filter(|p| p.enabled && dns_mismatch(p))
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled computers whose DNS host name does not match the account name",
            )
        }
        "A-AdminSDHolder" => {
            let list = d
                .privileged_member_list
                .iter()
                .filter(|p| p.admin_count.is_none_or(|value| value == 0))
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Privileged members whose adminCount attribute is null or zero",
            )
        }
        "A-SMB2SignatureNotEnabled" => {
            let signing = ev.smb_signing.get("smb")?;
            found(
                u64::from(matches!(
                    signing,
                    SmbSigning::Enabled | SmbSigning::Disabled
                )),
                Vec::new(),
                "SMB2/3 NEGOTIATE security mode",
            )
        }
        "A-SMB2SignatureNotRequired" => {
            let signing = ev.smb_signing.get("smb")?;
            found(
                u64::from(matches!(
                    signing,
                    SmbSigning::Enabled | SmbSigning::Disabled
                )),
                Vec::new(),
                "SMB2/3 NEGOTIATE security mode",
            )
        }
        "S-Inactive" => {
            if active_users <= 10 || account_value(ev) == 0 {
                return found(0, Vec::new(), "Too few enabled accounts to compute a ratio");
            }
            found(
                100 * inactive_users / account_value(ev),
                Vec::new(),
                "Percentage of enabled user accounts inactive for more than six months",
            )
        }
        "S-C-Inactive" => {
            if active_computers <= 20 || enabled_computers == 0 {
                return found(
                    0,
                    Vec::new(),
                    "Too few active computer accounts to compute a ratio",
                );
            }
            found(
                100 * inactive_computers
                    .checked_div(computers.len() as u64)
                    .unwrap_or(0),
                Vec::new(),
                "Percentage of enabled computer accounts inactive for more than six months",
            )
        }
        "S-OS-2000" => found(
            os_count("Windows 2000"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-OS-2003" => found(
            os_count("Windows 2003"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-OS-2008" => found(
            os_count("Windows 2008"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-OS-2012" => found(
            os_count("Windows 2012"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-OS-XP" => found(
            os_count("Windows XP"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-OS-Vista" => found(
            os_count("Windows Vista"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-OS-Win7" => found(
            os_count("Windows 7"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-OS-Win8" => found(
            os_count("Windows 8"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-OS-NT" => found(
            os_count("Windows NT"),
            Vec::new(),
            "Active computer accounts by operating system",
        ),
        "S-DC-2000" => found(
            dc_os_count("Windows 2000"),
            Vec::new(),
            "Enabled domain controllers by operating system",
        ),
        "S-DC-2003" => found(
            dc_os_count("Windows 2003"),
            Vec::new(),
            "Enabled domain controllers by operating system",
        ),
        "S-DC-2008" => found(
            dc_os_count("Windows 2008"),
            Vec::new(),
            "Enabled domain controllers by operating system",
        ),
        "S-DC-2012" => {
            if now < 1_697_788_800 {
                return found(
                    0,
                    Vec::new(),
                    "Windows Server 2012 end of support date not reached",
                );
            }
            found(
                dc_os_count("Windows 2012"),
                Vec::new(),
                "Enabled domain controllers by operating system",
            )
        }
        "S-DC-Inactive" => {
            let list = computers
                .iter()
                .filter(|p| {
                    p.enabled
                        && p.is_dc()
                        && p.last_logon.is_some_and(|value| value < now - 45 * DAY)
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Domain controller accounts whose last recorded logon is older than 45 days",
            )
        }
        "S-PwdNeverExpires" => {
            let list = users
                .iter()
                .filter(|p| {
                    p.enabled
                        && p.uac & 0x1_0000 != 0
                        && p.pwd_last_set.is_some_and(|value| value <= now - 30 * DAY)
                        && !p.name.to_ascii_lowercase().starts_with("healthmailbox")
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled accounts whose password never expires and was not changed for 30 days",
            )
        }
        "S-PwdNotRequired" => {
            let list = users
                .iter()
                .filter(|p| {
                    p.enabled
                        && p.uac & 0x20 != 0
                        && !p
                            .dn
                            .to_ascii_lowercase()
                            .contains(",cn=monitoring mailboxes,")
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled accounts that do not require a password",
            )
        }
        "S-Reversible" => {
            let list = users
                .iter()
                .filter(|p| p.enabled && p.uac & 0x80 != 0)
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled accounts allowing reversible password encryption",
            )
        }
        "S-C-Reversible" => {
            let list = computers
                .iter()
                .filter(|p| p.enabled && p.uac & 0x80 != 0)
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled computer accounts allowing reversible password encryption",
            )
        }
        "S-PrimaryGroup" => {
            let list = users
                .iter()
                .filter(|p| bad_primary_group(p, false))
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled user accounts with a non-default primary group",
            )
        }
        "S-C-PrimaryGroup" => {
            let list = computers
                .iter()
                .filter(|p| bad_primary_group(p, true))
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled computer accounts with a non-default primary group",
            )
        }
        "S-NoPreAuth" | "S-NoPreAuthAdmin" => {
            let admin = id == "S-NoPreAuthAdmin";
            let list = users
                .iter()
                .chain(computers.iter())
                .filter(|p| {
                    p.enabled
                        && p.uac & 0x40_0000 != 0
                        && d.privileged_members.contains(&p.dn.to_ascii_lowercase()) == admin
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                if admin {
                    "Privileged enabled accounts without Kerberos pre-authentication"
                } else {
                    "Non-privileged enabled accounts without Kerberos pre-authentication"
                },
            )
        }
        "S-Duplicate" => {
            let count = users
                .iter()
                .chain(computers.iter())
                .filter(|p| p.duplicate)
                .count() as u64;
            found(
                count,
                Vec::new(),
                "Accounts created by conflict resolution (cnf: or $duplicate-)",
            )
        }
        "S-AesNotEnabled" => {
            let Some(install) = ev.dc_2008_install else {
                return found(
                    0,
                    Vec::new(),
                    "The Read-only Domain Controllers group creation date was not readable; the AES rollout baseline is unavailable",
                );
            };
            let list = users
                .iter()
                .chain(computers.iter())
                .filter(|p| {
                    if !p.enabled {
                        return false;
                    }
                    let before = match p.pwd_last_set {
                        Some(value) if value > 0 => install > value,
                        _ => p.created.is_some_and(|value| value + 3600 < install),
                    };
                    if before {
                        return true;
                    }
                    p.has_spn && p.encryption_types.is_none_or(|value| value & 24 == 0)
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled accounts whose password predates AES enforcement or whose service account advertises no AES encryption type",
            )
        }
        "S-DesEnabled" => {
            let list = users
                .iter()
                .chain(computers.iter())
                .filter(|p| p.enabled && p.uses_des())
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled accounts advertising DES Kerberos encryption",
            )
        }
        "S-PwdLastSet-45" | "S-PwdLastSet-90" | "S-PwdLastSet-Cluster" | "S-PwdLastSet-DC" => {
            pwd_last_set(id, computers, now, ctx)
        }
        "S-DCRegistration" => {
            let list = computers
                .iter()
                .filter(|p| p.is_dc() && dc_registration_problem(p))
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Domain controller accounts missing their required account-control flags",
            )
        }
        "S-FunctionalLevel1" | "S-FunctionalLevel3" | "S-FunctionalLevel4" => {
            let domain = ev.domain_functionality?;
            let forest = ev.forest_functionality.unwrap_or(domain);
            let (low, high, label) = match id {
                "S-FunctionalLevel1" => (0, 4, "lower than Windows Server 2008 R2"),
                "S-FunctionalLevel3" => (4, 6, "Windows Server 2008 R2 or 2012"),
                _ => (6, 7, "Windows Server 2012 R2"),
            };
            let mut details = Vec::new();
            if (low..high).contains(&domain) {
                details.push(format!("Domain level {domain} ({label})"));
            }
            if (low..high).contains(&forest) {
                details.push(format!("Forest level {forest} ({label})"));
            }
            found(
                details.len() as u64,
                details,
                "Domain and forest functional level",
            )
        }
        "S-JavaSchema" => found(
            u64::from(ev.java_schema.unwrap_or(false)),
            Vec::new(),
            "Schema attributes for Java remote class loading",
        ),
        "S-DefaultOUChanged" => {
            let changed = ev.default_ou_changed.clone().unwrap_or_default();
            found(
                changed.len() as u64,
                changed
                    .iter()
                    .map(|(expected, _found)| expected.clone())
                    .collect(),
                "Well-known container locations that differ from the directory defaults",
            )
        }
        "S-Domain$$$" => found(
            u64::from(ev.sid_history_auditing.unwrap_or(false)),
            Vec::new(),
            "SID history auditing target account present",
        ),
        "P-AdminEmailOn" => {
            let list = d
                .privileged_member_list
                .iter()
                .filter(|p| p.enabled && p.mail)
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled privileged accounts with a directory mail address (addresses are not retained)",
            )
        }
        "P-AdminNum" => {
            if enabled_users <= 100 || d.privileged_member_list.is_empty() {
                return found(
                    0,
                    Vec::new(),
                    "Domain user population below the ratio threshold",
                );
            }
            let privileged = d.privileged_member_list.len() as u64;
            if privileged * 100 / enabled_users > 10 || privileged > 50 {
                found(
                    privileged,
                    Vec::new(),
                    "Privileged member count relative to enabled users",
                )
            } else {
                found(
                    0,
                    Vec::new(),
                    "Privileged member count below the ratio thresholds",
                )
            }
        }
        "P-Inactive" => {
            if d.privileged_member_list.len() <= 20 {
                return found(0, Vec::new(), "Fewer than 21 privileged members");
            }
            let inactive = d
                .privileged_member_list
                .iter()
                .filter(|p| p.enabled && !p.is_active(now))
                .count() as u64;
            found(
                100 * inactive / d.privileged_member_list.len() as u64,
                Vec::new(),
                "Percentage of privileged members that are enabled but inactive",
            )
        }
        "P-AdminPwdTooOld" => {
            let list = d
                .privileged_member_list
                .iter()
                .filter(|p| {
                    p.enabled
                        && p.created.is_some_and(|value| value < now - 3 * 365 * DAY)
                        && p.pwd_last_set
                            .is_none_or(|value| value < now - 3 * 365 * DAY)
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled privileged accounts older than three years with a password older than three years",
            )
        }
        "P-OperatorsEmpty" => {
            let mut details = Vec::new();
            for name in ["Account Operators", "Server Operators"] {
                if let Some(group) = ev
                    .groups
                    .iter()
                    .find(|group| group.name.eq_ignore_ascii_case(name))
                    && group
                        .members
                        .as_ref()
                        .is_some_and(|members| !members.is_empty())
                {
                    details.push(name.to_owned());
                }
            }
            found(
                details.len() as u64,
                details,
                "Operator groups with direct members",
            )
        }
        "P-ServiceDomainAdmin" => {
            let group = ev
                .groups
                .iter()
                .find(|group| group.sid.as_ref().and_then(|sid| sid_rid(sid)) == Some(512))?;
            let members = group.members.clone().unwrap_or_default();
            let list = members
                .iter()
                .filter_map(|dn| {
                    users
                        .iter()
                        .chain(computers.iter())
                        .find(|p| p.dn.eq_ignore_ascii_case(dn))
                })
                .filter(|p| {
                    p.uac & 0x1_0000 != 0
                        && p.pwd_last_set.is_none_or(|value| value <= now - 30 * DAY)
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Direct Domain Admins whose password never expires",
            )
        }
        "P-SchemaAdmin" => {
            let count = ev
                .groups
                .iter()
                .find(|group| group.sid.as_ref().and_then(|sid| sid_rid(sid)) == Some(518))
                .and_then(|group| group.members.as_ref().map(Vec::len))
                .unwrap_or(0) as u64;
            found(count, Vec::new(), "Direct members of Schema Admins")
        }
        "P-ProtectedUsers" => {
            if ev.schema_version? < 69 {
                return found(0, Vec::new(), "Schema does not support Protected Users");
            }
            let list = d
                .privileged_member_list
                .iter()
                .filter(|p| {
                    p.enabled
                        && !d.protected_users.contains(&p.dn.to_ascii_lowercase())
                        && !p.class.starts_with("msds-")
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled privileged accounts outside Protected Users",
            )
        }
        "P-Kerberoasting" => {
            let targets = ["512", "518", "519"];
            let mut list: Vec<&Principal> = Vec::new();
            for group in &ev.groups {
                let rid = group
                    .sid
                    .as_ref()
                    .and_then(|sid| sid_rid(sid))
                    .map(|rid| rid.to_string());
                let is_target = rid.as_deref().is_some_and(|rid| targets.contains(&rid))
                    || group.name.eq_ignore_ascii_case("administrators");
                if !is_target {
                    continue;
                }
                for dn in group.members.clone().unwrap_or_default() {
                    let Some(principal) = users
                        .iter()
                        .chain(computers.iter())
                        .find(|p| p.dn.eq_ignore_ascii_case(&dn))
                    else {
                        continue;
                    };
                    if principal.enabled
                        && principal.has_spn
                        && principal
                            .pwd_last_set
                            .is_some_and(|value| value + 40 * DAY < now)
                        && !list.iter().any(|existing| existing.dn == principal.dn)
                    {
                        list.push(principal);
                    }
                }
            }
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Service accounts with a service principal name in a sensitive administrative group and a password older than 40 days",
            )
        }
        "P-UnconstrainedDelegation" => {
            let list = users
                .iter()
                .chain(computers.iter())
                .filter(|p| p.uac & 0x8_0000 != 0 && !(p.is_dc() && p.class.contains("computer")))
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Accounts trusted for unconstrained Kerberos delegation, excluding domain controller accounts",
            )
        }
        "P-Delegated" => {
            let list = d
                .privileged_member_list
                .iter()
                .filter(|p| {
                    p.can_be_delegated()
                        && !p
                            .class
                            .eq_ignore_ascii_case("msds-groupmanagedserviceaccount")
                        && !d.protected_users.contains(&p.dn.to_ascii_lowercase())
                })
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Enabled privileged accounts that are not marked account-is-sensitive-and-cannot-be-delegated",
            )
        }
        "P-RecycleBin" => found(
            u64::from(ev.recycle_bin == Some(false)),
            Vec::new(),
            "Active Directory Recycle Bin feature state",
        ),
        "P-RODCAllowedGroup"
        | "P-RODCDeniedGroup"
        | "P-RODCNeverReveal"
        | "P-RODCRevealOnDemand"
        | "P-RODCAdminRevealed"
        | "P-RODCKrbtgtOrphan" => rodc_rule(id, ev, d, ctx),
        "S-SIDHistory" => {
            let known = ev
                .trusts
                .as_ref()
                .map(|trusts| {
                    trusts
                        .iter()
                        .filter_map(|trust| trust.sid.clone())
                        .collect::<BTreeSet<_>>()
                })
                .unwrap_or_default();
            let domain = ev.domain_sid.clone().unwrap_or_default();
            let list = d
                .sid_history
                .keys()
                .filter(|sid| **sid != domain && known.contains(*sid))
                .cloned()
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                list,
                "SID history entries from a domain with a configured trust",
            )
        }
        "T-Downlevel" => {
            let trusts = ev.trusts.as_ref()?;
            let list = trusts
                .iter()
                .filter(|trust| trust.trust_type == 1)
                .map(|trust| trust.partner.clone())
                .collect::<Vec<_>>();
            found(list.len() as u64, list, "Downlevel (Windows NT 4.0) trusts")
        }
        "T-AlgsAES" => {
            let trusts = ev.trusts.as_ref()?;
            let list = trusts
                .iter()
                .filter(|trust| trust.direction != 2)
                .filter(|trust| {
                    trust
                        .encryption_types
                        .is_none_or(|types| types == 0 || types & 24 == 0)
                })
                .map(|trust| trust.partner.clone())
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                list,
                "Trusts that do not advertise AES Kerberos encryption types",
            )
        }

        "T-SIDFiltering" => {
            let trusts = ev.trusts.as_ref()?;
            let list = trusts
                .iter()
                .filter(|trust| sid_filtering(trust) == "No")
                .map(|trust| trust.partner.clone())
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                list,
                "Outbound forest or external trusts without SID filtering quarantine",
            )
        }
        "T-TGTDelegation" => {
            let trusts = ev.trusts.as_ref()?;
            let list = trusts
                .iter()
                .filter(|trust| tgt_delegation(trust) == "Yes")
                .map(|trust| trust.partner.clone())
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                list,
                "Quarantined forest trusts with TGT delegation enabled",
            )
        }
        "T-SIDHistorySameDomain" => found(
            d.domain_sid_history_count,
            Vec::new(),
            "Accounts carrying a SID history entry from the assessed domain",
        ),
        "T-SIDHistoryDangerous" => {
            let list = d
                .sid_history
                .iter()
                .filter(|(_, (_, dangerous))| *dangerous)
                .map(|(domain, _)| domain.clone())
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                list,
                "SID history domains containing a well-known privileged SID",
            )
        }
        "T-SIDHistoryUnknownDomain" => {
            let known = ev
                .trusts
                .as_ref()
                .map(|trusts| {
                    trusts
                        .iter()
                        .filter_map(|trust| trust.sid.clone())
                        .collect::<BTreeSet<_>>()
                })
                .unwrap_or_default();
            let domain = ev.domain_sid.clone().unwrap_or_default();
            let list = d
                .sid_history
                .keys()
                .filter(|sid| **sid != domain && !known.contains(*sid))
                .cloned()
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                list,
                "SID history domains that are neither the current domain nor a configured trust",
            )
        }
        "T-AzureADSSO" => match ev.azure_sso {
            Some(created) => found(
                u64::from(created > 0 && created + 365 * DAY < now),
                Vec::new(),
                "Azure AD Seamless SSO computer account password rotation date",
            ),
            None => found(
                0,
                Vec::new(),
                "No Azure AD Seamless SSO computer account was observed",
            ),
        },
        "T-ScriptOutOfDomain" => {
            let list = users
                .iter()
                .filter(|p| p.enabled && foreign_script(p.script_path.as_deref(), ev))
                .collect::<Vec<_>>();
            found(
                list.len() as u64,
                masked(&list, MAX_DETAILS),
                "Logon scripts referenced from a domain outside the assessed forest",
            )
        }
        _ => None,
    }
}

fn ds_heuristics(id: &str, value: Option<&str>) -> Option<Outcome> {
    // An absent dSHeuristics attribute means the documented directory defaults apply;
    // the collection itself already completed successfully.
    let heuristic = value.unwrap_or_default();
    let digit = |index: usize| heuristic.as_bytes().get(index).copied();
    let hit = match id {
        "A-DsHeuristicsAllowAnonNSPI" => digit(7).is_some_and(|byte| byte != b'0'),
        "A-DsHeuristicsAnonymous" => digit(6) == Some(b'2'),
        "A-DsHeuristicsDoNotVerifyUniqueness" => digit(20).is_some_and(|byte| byte != b'0'),
        "A-DsHeuristicsLDAPSecurity" => digit(27) != Some(b'1') || digit(28) != Some(b'1'),
        "P-DsHeuristicsAdminSDExMask" => digit(15).is_some_and(|byte| byte != b'0'),
        "P-DsHeuristicsDoListObject" => digit(2).is_some_and(|byte| byte != b'0'),
        _ => false,
    };
    found(
        u64::from(hit),
        Vec::new(),
        if heuristic.is_empty() {
            "The dSHeuristics attribute is absent, so the documented directory defaults apply"
        } else {
            "The domain dSHeuristics security flags were read"
        },
    )
}

fn bad_primary_group(principal: &Principal, computer: bool) -> bool {
    if !principal.enabled {
        return false;
    }
    let rid = principal.primary_group.unwrap_or(0);
    if computer {
        let dc_group = matches!(rid, 516 | 521);
        let domain_computers = matches!(rid, 515 | 514);
        let guest = principal.sid.as_ref().and_then(|sid| sid_rid(sid)) == Some(501);
        !(dc_group || domain_computers || guest)
    } else {
        let guest = principal.sid.as_ref().and_then(|sid| sid_rid(sid)) == Some(501);
        let managed = matches!(rid, 515)
            && (principal
                .class
                .eq_ignore_ascii_case("msds-groupmanagedserviceaccount")
                || principal
                    .class
                    .eq_ignore_ascii_case("msds-managedserviceaccount"));
        !(rid == 513 || rid == 514 || guest || managed)
    }
}

fn dns_mismatch(principal: &Principal) -> bool {
    let Some(hostname) = &principal.dns_hostname else {
        return false;
    };
    let host = hostname.trim_end_matches('.').to_ascii_lowercase();
    let short = host.split('.').next().unwrap_or_default().to_owned();
    let account = principal.name.trim_end_matches('$').to_ascii_lowercase();
    !account.is_empty() && short != account
}

fn dc_registration_problem(principal: &Principal) -> bool {
    let uac = principal.uac;
    if principal.primary_group == Some(521) {
        uac & 0x0500_1000 != 0x0500_1000
    } else {
        uac & 0x0008_2000 != 0x0008_2000
    }
}

fn pwd_last_set(id: &str, computers: &[Principal], now: i64, ctx: &Context) -> Option<Outcome> {
    if id == "S-PwdLastSet-DC" {
        let list = computers
            .iter()
            .filter(|p| {
                p.enabled
                    && p.is_dc()
                    && p.created.is_some_and(|value| value < now - 45 * DAY)
                    && p.pwd_last_set.is_some_and(|value| value < now - 45 * DAY)
                    && p.last_logon.is_some_and(|value| value >= now - 45 * DAY)
            })
            .collect::<Vec<_>>();
        return found(
            list.len() as u64,
            list.iter()
                .take(MAX_DETAILS)
                .map(|p| ctx.mask(&p.dn))
                .collect(),
            "Active domain controllers whose computer account password is older than 45 days",
        );
    }
    if id == "S-PwdLastSet-Cluster" {
        // Cluster name object passwords are rotated by the cluster service; PingCastle
        // reports active clusters that never rotated them.
        let list = computers
            .iter()
            .filter(|p| {
                p.enabled
                    && p.cluster
                    && p.created.is_some_and(|value| value + 3 * 365 * DAY <= now)
                    && p.last_logon.is_some_and(|value| value + 45 * DAY > now)
                    && p.pwd_last_set
                        .is_some_and(|value| value + 3 * 365 * DAY < p.last_logon.unwrap_or(0))
            })
            .collect::<Vec<_>>();
        return found(
            list.len() as u64,
            list.iter()
                .take(MAX_DETAILS)
                .map(|p| ctx.mask(&p.dn))
                .collect(),
            "Active cluster name objects whose password was not rotated for three years",
        );
    }
    // Server computer accounts that stayed active without rotating their password.
    let candidate = |p: &Principal| {
        p.enabled
            && !p.is_dc()
            && !p.cluster
            && p.os.contains("Server")
            && p.created.is_some_and(|value| value + 45 * DAY <= now)
            && p.last_logon.is_some_and(|value| value + 45 * DAY > now)
            && p.pwd_last_set
                .is_some_and(|value| value + 45 * DAY < p.last_logon.unwrap_or(0))
    };
    let list = computers
        .iter()
        .filter(|p| candidate(p))
        .collect::<Vec<_>>();
    let within = |p: &Principal| {
        p.pwd_last_set
            .is_some_and(|value| value + 90 * DAY > p.last_logon.unwrap_or(0))
    };
    let selected: Vec<&Principal> = if id == "S-PwdLastSet-45" {
        list.iter().copied().filter(|p| within(p)).collect()
    } else {
        list
    };
    found(
        selected.len() as u64,
        selected
            .iter()
            .take(MAX_DETAILS)
            .map(|p| ctx.mask(&p.dn))
            .collect(),
        "Active server computer accounts that did not rotate their password",
    )
}

fn sid_filtering(trust: &Trust) -> &'static str {
    let attributes = trust.attributes;
    let flag = |mask: i64| attributes & mask != 0;
    if trust.direction == 0
        || trust.direction == 1
        || flag(32)
        || flag(0x400)
        || flag(0x40_0000)
        || flag(0x80_0000)
    {
        return "Not applicable";
    }
    if flag(8) {
        if flag(4) {
            "Yes"
        } else if flag(64) {
            "No"
        } else {
            "Yes"
        }
    } else if flag(4) {
        "Yes"
    } else {
        "No"
    }
}

fn tgt_delegation(trust: &Trust) -> &'static str {
    if trust.direction == 0 || trust.direction == 2 {
        return "Not applicable";
    }
    if trust.attributes & 8 != 0 {
        if trust.attributes & 0x200 == 0 && trust.attributes & 0x800 != 0 {
            return "Yes";
        }
        return "No";
    }
    "Not applicable"
}

fn foreign_script(script: Option<&str>, ev: &Evidence) -> bool {
    let Some(script) = script else {
        return false;
    };
    let path = script.trim();
    if !(path.starts_with("\\\\") || path.contains("://")) {
        return false;
    }
    let server = path
        .trim_start_matches("\\\\")
        .split(['\\', '/'])
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    if server.is_empty() {
        return false;
    }
    let domain = ev.domain_fqdn.to_ascii_lowercase();
    let forest = ev.forest_fqdn.to_ascii_lowercase();
    let in_domain = |name: &str| {
        !domain.is_empty() && (name == domain || name.ends_with(&format!(".{domain}")))
    };
    let in_forest = |name: &str| {
        !forest.is_empty() && (name == forest || name.ends_with(&format!(".{forest}")))
    };
    !in_domain(&server) && !in_forest(&server)
}

fn rodc_rule(id: &str, ev: &Evidence, d: &Derived, ctx: &Context) -> Option<Outcome> {
    if ev.domain_functionality? < 3 {
        return found(
            0,
            Vec::new(),
            "Domain functional level does not support RODC password replication policy",
        );
    }
    match id {
        "P-RODCAllowedGroup" => {
            let mut details = Vec::new();
            for dc in &d.rodc_accounts {
                for value in &dc.rodc_reveal {
                    details.push(format!("{}: {}", dc.name, ctx.mask(value)));
                }
            }
            found(
                details.len() as u64,
                details,
                "Allowed RODC password replication entries on read-only domain controllers",
            )
        }
        "P-RODCDeniedGroup" => {
            let domain = ev.domain_sid.clone().unwrap_or_default();
            let mut mandatory = BTreeMap::new();
            for (rid, name) in [
                (516, "Domain Controllers"),
                (521, "Read Only Domain Controllers"),
                (520, "Group Policy Creator Owners"),
                (512, "Domain Administrators"),
                (517, "Certificate Publishers"),
                (502, "Krbtgt account"),
            ] {
                mandatory.insert(format!("{domain}-{rid}"), name);
            }
            if ev.forest_fqdn.eq_ignore_ascii_case(&ev.domain_fqdn) {
                mandatory.insert(format!("{domain}-519"), "Enterprise Administrators");
                mandatory.insert(format!("{domain}-518"), "Schema Administrators");
            }
            let group_dn = format!("CN=Denied RODC Password Replication Group,CN=Users,{}", "");
            let denied = ev.groups.iter().find(|group| {
                group
                    .name
                    .eq_ignore_ascii_case("Denied RODC Password Replication Group")
            });
            if denied.is_none() {
                let _ = group_dn;
            }
            let denied_members = denied
                .and_then(|group| group.members.as_ref())
                .map(|members| {
                    members
                        .iter()
                        .filter_map(|dn| {
                            ev.groups
                                .iter()
                                .find(|group| group.dn.eq_ignore_ascii_case(dn))
                                .and_then(|group| group.sid.clone())
                        })
                        .collect::<BTreeSet<_>>()
                })
                .unwrap_or_default();
            let missing = mandatory
                .iter()
                .filter(|(sid, _)| !denied_members.contains(*sid))
                .map(|(_, name)| (*name).to_owned())
                .collect::<Vec<_>>();
            found(
                missing.len() as u64,
                missing,
                "Mandatory principals missing from the Denied RODC Password Replication Group",
            )
        }
        "P-RODCNeverReveal" => {
            let domain = ev.domain_sid.clone().unwrap_or_default();
            let mut details = Vec::new();
            for dc in &d.rodc_accounts {
                let configured = dc
                    .rodc_never
                    .iter()
                    .filter_map(|dn| {
                        ev.groups
                            .iter()
                            .find(|group| group.dn.eq_ignore_ascii_case(dn))
                            .and_then(|group| group.sid.clone())
                    })
                    .collect::<BTreeSet<_>>();
                for sid in [
                    "S-1-5-32-544".to_owned(),
                    "S-1-5-32-549".to_owned(),
                    "S-1-5-32-548".to_owned(),
                    "S-1-5-32-551".to_owned(),
                    format!("{domain}-572"),
                ] {
                    if !configured.contains(&sid) {
                        details.push(format!("{}: {sid}", dc.name));
                    }
                }
            }
            found(
                details.len() as u64,
                details,
                "Read-only domain controllers missing a mandatory Never-Reveal group",
            )
        }
        "P-RODCRevealOnDemand" => {
            let mut details = Vec::new();
            for dc in &d.rodc_accounts {
                for value in &dc.rodc_reveal {
                    let rid = value.rsplit('-').next().unwrap_or_default();
                    if let Ok(rid) = rid.parse::<u32>()
                        && rid < 1000
                        && rid != 571
                    {
                        details.push(format!("{}: {value}", dc.name));
                    }
                }
            }
            found(
                details.len() as u64,
                details,
                "Read-only domain controllers allowing on-demand replication for a well-known privileged group",
            )
        }
        "P-RODCAdminRevealed" => {
            let mut details = Vec::new();
            for dc in &d.rodc_accounts {
                for revealed in &dc.rodc_revealed {
                    if d.privileged_members
                        .iter()
                        .any(|member| member.eq_ignore_ascii_case(revealed))
                    {
                        details.push(format!("{}: {}", dc.name, ctx.mask(revealed)));
                    }
                }
            }
            found(
                details.len() as u64,
                details,
                "Privileged accounts cached on a read-only domain controller",
            )
        }
        "P-RODCKrbtgtOrphan" => {
            let mut linked = BTreeSet::new();
            for dc in &d.rodc_accounts {
                if let Some(krbtgt) = &dc.rodc_krbtgt {
                    linked.insert(krbtgt.to_ascii_lowercase());
                }
            }
            let orphans = d
                .krbtgt_accounts
                .iter()
                .filter(|dn| {
                    let name = dn
                        .split(',')
                        .next()
                        .unwrap_or_default()
                        .to_ascii_lowercase();
                    name.starts_with("cn=krbtgt_") && !linked.contains(&dn.to_ascii_lowercase())
                })
                .count() as u64;
            found(
                orphans,
                Vec::new(),
                "RODC krbtgt accounts without a linked read-only domain controller",
            )
        }
        _ => None,
    }
}

/// Evaluate every catalog rule against the collected evidence.
pub fn evaluate(ev: &Evidence, now: i64) -> Summary {
    let ctx = Context {
        now,
        salt: ev.domain_sid.clone().unwrap_or_else(|| "ad".into()),
    };
    let d = derive(ev);
    let mut categories: BTreeMap<String, u32> = BTreeMap::new();
    let mut rules = Vec::with_capacity(RULES.len());
    let mut risky = 0;
    let mut assessed = 0;
    let mut not_assessed = 0;
    let mut locked: BTreeSet<&'static str> = BTreeSet::new();
    for rule in RULES {
        let outcome = match rule.source {
            _ if rule.computations.is_empty() => None,
            Source::Directory | Source::Smb => {
                // A rule that depends on a collection that did not complete must not be
                // reported as compliant from partial evidence.
                if !collection_complete(rule.id, ev) {
                    locked.insert(rule.id);
                    None
                } else {
                    evaluate_rule(rule.id, ev, &ctx, &d)
                }
            }
            _ => None,
        };
        let mut result = RuleResult {
            id: rule.id.into(),
            title: rule.title.into(),
            category: rule.category.as_str().into(),
            model: rule.model.into(),
            maturity: rule.maturity,
            source: format!("{:?}", rule.source).to_ascii_lowercase(),
            ..Default::default()
        };
        match outcome {
            Some(outcome) => {
                assessed += 1;
                result.value = Some(outcome.value);
                let omitted = outcome.details.len().saturating_sub(MAX_DETAILS);
                result.details = outcome.details.into_iter().take(MAX_DETAILS).collect();
                if omitted > 0 {
                    result
                        .details
                        .push(format!("{omitted} more item(s) were not retained"));
                }
                result.note = outcome.note;
                let points = rule
                    .computations
                    .iter()
                    .find_map(|computation| computation.points(outcome.value));
                match points {
                    Some(points) => {
                        // PingCastle treats a matched rule as a finding even when its
                        // configured score is zero (informational rules).
                        risky += 1;
                        result.status = "risk".into();
                        result.points = points;
                        *categories.entry(rule.category.as_str().into()).or_default() += points;
                        if let Some(threshold) = rule
                            .computations
                            .iter()
                            .find(|computation| computation.points(outcome.value) == Some(points))
                            .and_then(|computation| computation.threshold())
                        {
                            result.threshold = Some(u64::from(threshold));
                        }
                    }
                    None => result.status = "compliant".into(),
                }
            }
            None => {
                not_assessed += 1;
                result.status = "not_assessed".into();
                result.note = if rule.computations.is_empty() {
                    "The shipped rule declares no computation model, so no score can be derived"
                        .into()
                } else if let Some((_, reason)) =
                    EVIDENCE_GAPS.iter().find(|(id, _)| *id == rule.id)
                {
                    (*reason).into()
                } else if locked.contains(rule.id) {
                    "The directory collection this rule depends on did not complete".into()
                } else {
                    rule.source.reason().into()
                };
            }
        }
        rules.push(result);
    }
    for score in categories.values_mut() {
        *score = (*score).min(100);
    }
    let score = categories.values().copied().max().unwrap_or(0);
    // PingCastle lowers the maturity level to the lowest level of the rules that matched.
    let maturity = rules
        .iter()
        .filter(|rule| rule.status == "risk" && (1..=5).contains(&rule.maturity))
        .map(|rule| rule.maturity)
        .min()
        .unwrap_or(5);
    Summary {
        score,
        maturity,
        categories,
        assessed,
        risky,
        not_assessed,
        omitted_rules: 0,
        rules,
    }
}

fn collection_complete(id: &str, ev: &Evidence) -> bool {
    let need: &[&str] = match id {
        "A-Krbtgt" => &["krbtgt"],
        "A-Guest"
        | "S-Inactive"
        | "S-PwdNeverExpires"
        | "S-PwdNotRequired"
        | "S-Reversible"
        | "S-PrimaryGroup"
        | "S-NoPreAuth"
        | "S-NoPreAuthAdmin"
        | "S-Duplicate"
        | "S-AesNotEnabled"
        | "S-DesEnabled"
        | "S-OS-2000"
        | "S-OS-2003"
        | "S-OS-2008"
        | "S-OS-2012"
        | "S-OS-XP"
        | "S-OS-Vista"
        | "S-OS-Win7"
        | "S-OS-Win8"
        | "S-OS-NT"
        | "S-C-Inactive"
        | "S-C-PrimaryGroup"
        | "S-C-Reversible"
        | "S-DC-2000"
        | "S-DC-2003"
        | "S-DC-2008"
        | "S-DC-2012"
        | "S-DC-Inactive"
        | "S-DCRegistration"
        | "S-PwdLastSet-45"
        | "S-PwdLastSet-90"
        | "S-PwdLastSet-Cluster"
        | "S-PwdLastSet-DC"
        | "A-DnsHostnameMismatch"
        | "A-UpnSamCollision"
        | "A-NotEnoughDC" => &["users", "computers"],
        "A-UnixPwd" => &["users"],
        "A-LAPS-Not-Installed" => &["laps_schema"],
        "S-SIDHistory" => &["users", "computers", "trusts"],
        "A-DsHeuristicsAllowAnonNSPI"
        | "A-DsHeuristicsAnonymous"
        | "A-DsHeuristicsDoNotVerifyUniqueness"
        | "A-DsHeuristicsLDAPSecurity"
        | "P-DsHeuristicsAdminSDExMask"
        | "P-DsHeuristicsDoListObject" => &["directory_service"],
        "S-FunctionalLevel1" | "S-FunctionalLevel3" | "S-FunctionalLevel4" => &["domain"],
        "S-JavaSchema" => &["java_schema"],
        "S-DefaultOUChanged" => &["domain"],
        "S-Domain$$$" => &["groups", "partitions"],
        "P-RecycleBin" => &["partitions"],
        "A-ProtectedUsers" | "P-ProtectedUsers" => &["schema", "groups"],
        "A-AdminSDHolder" | "P-AdminPwdTooOld" | "P-AdminEmailOn" | "P-Inactive" | "P-AdminNum"
        | "P-Delegated" => &["users", "computers", "groups"],
        "P-OperatorsEmpty" | "P-ServiceDomainAdmin" | "P-SchemaAdmin" | "P-Kerberoasting" => {
            &["groups"]
        }
        "P-UnconstrainedDelegation" => &["users", "computers"],
        "P-RODCAllowedGroup"
        | "P-RODCDeniedGroup"
        | "P-RODCNeverReveal"
        | "P-RODCRevealOnDemand"
        | "P-RODCAdminRevealed"
        | "P-RODCKrbtgtOrphan" => &["computers", "groups", "domain"],
        "A-DnsZoneUpdate1" | "A-DnsZoneUpdate2" => &["dns_zones"],
        "T-Downlevel" | "T-AlgsAES" | "T-Inactive" | "T-SIDFiltering" | "T-TGTDelegation" => {
            &["trusts"]
        }
        "T-SIDHistorySameDomain" | "T-SIDHistoryDangerous" | "T-SIDHistoryUnknownDomain" => {
            &["users", "computers", "trusts"]
        }
        "T-AzureADSSO" => &["computers"],
        "T-ScriptOutOfDomain" => &["users"],
        "A-SMB2SignatureNotEnabled" | "A-SMB2SignatureNotRequired" => &["smb"],
        _ => &[],
    };
    if need.is_empty() {
        return false;
    }
    need.iter().all(|key| match *key {
        "dns_zones" => ev.complete("dns_zones_domain") || ev.complete("dns_zones_forest"),
        "smb" => ev
            .smb_signing
            .get("smb")
            .is_some_and(|state| *state != SmbSigning::NotAssessed),
        // A range-limited or unreadable group membership cannot support a membership rule.
        "groups" => ev.complete("groups") && ev.groups.iter().all(|group| !group.truncated),
        other => ev.complete(other),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ad::{Coverage, Entry};

    fn binary(dn: &str, key: &str, value: &[u8]) -> Entry {
        Entry {
            dn: dn.into(),
            attrs: BTreeMap::from([(key.to_ascii_lowercase(), vec![value.to_vec()])]),
        }
    }
    fn search(entries: Vec<Entry>) -> Search {
        Search {
            coverage: Coverage {
                entries: entries.len(),
                complete: true,
                ..Default::default()
            },
            entries,
            code: 0,
            complete: true,
        }
    }
    const NOW: i64 = 1_800_000_000;
    fn sid(rid: u32) -> String {
        format!("S-1-5-21-100-200-300-{rid}")
    }
    fn sid_bytes(value: &str) -> Vec<u8> {
        let mut parts = value.split('-').skip(1);
        let _revision: u8 = parts.next().unwrap().parse().unwrap();
        let authority: u64 = parts.next().unwrap().parse().unwrap();
        let rest = parts
            .map(|part| part.parse::<u32>().unwrap())
            .collect::<Vec<_>>();
        let mut out = vec![1, rest.len() as u8];
        out.extend_from_slice(&authority.to_be_bytes()[2..]);
        for part in rest {
            out.extend_from_slice(&part.to_le_bytes());
        }
        out
    }
    fn base_evidence() -> Evidence {
        let mut ev = Evidence::new("lab.test".into(), "lab.test".into());
        ev.domain_sid = Some("S-1-5-21-100-200-300".into());
        ev.domain_functionality = Some(7);
        ev.forest_functionality = Some(7);
        ev.schema_version = Some(88);
        ev.netbios = Some("LAB".into());
        ev.recycle_bin = Some(true);
        ev.krbtgt_pwd_last_set = Some(NOW - 400 * DAY);
        ev.domain_created = Some(NOW - 4_000 * DAY);
        ev.computers = ["DC1", "DC2"]
            .into_iter()
            .map(|name| Principal {
                dn: format!("CN={name},OU=Domain Controllers,DC=lab,DC=test"),
                name: format!("{name}$"),
                enabled: true,
                uac: 0x0008_3000,
                primary_group: Some(516),
                os: "Windows Server 2022".into(),
                created: Some(NOW - 900 * DAY),
                pwd_last_set: Some(NOW - 20 * DAY),
                last_logon: Some(NOW - DAY),
                ..Default::default()
            })
            .collect();
        ev.coverage.insert("domain", "completed");
        ev.coverage.insert("partitions", "completed");
        ev.coverage.insert("krbtgt", "completed");
        ev.coverage.insert("users", "completed");
        ev.coverage.insert("computers", "completed");
        ev.coverage.insert("groups", "completed");
        ev.coverage.insert("trusts", "completed");
        ev.coverage.insert("schema", "completed");
        ev.smb_signing.insert("smb".into(), SmbSigning::Required);
        ev
    }
    fn rule<'a>(summary: &'a Summary, id: &str) -> &'a RuleResult {
        summary.rules.iter().find(|rule| rule.id == id).unwrap()
    }

    #[test]
    fn no_preauth_splits_privileged_and_unprivileged_enabled_accounts() {
        let mut ev = base_evidence();
        ev.groups = vec![Group {
            dn: "CN=Domain Admins,CN=Users,DC=lab,DC=test".into(),
            name: "Domain Admins".into(),
            sid: Some(sid(512)),
            members: Some(vec!["CN=admin,DC=lab,DC=test".into()]),
            truncated: false,
        }];
        ev.users = vec![
            Principal {
                dn: "CN=admin,DC=lab,DC=test".into(),
                name: "admin".into(),
                enabled: true,
                uac: 0x40_0000,
                ..Default::default()
            },
            Principal {
                dn: "CN=svc,DC=lab,DC=test".into(),
                name: "svc".into(),
                enabled: true,
                uac: 0x40_0000,
                ..Default::default()
            },
            Principal {
                dn: "CN=off,DC=lab,DC=test".into(),
                name: "off".into(),
                enabled: false,
                uac: 0x40_0002,
                ..Default::default()
            },
        ];
        let summary = evaluate(&ev, NOW);
        assert_eq!(rule(&summary, "S-NoPreAuthAdmin").value, Some(1));
        assert_eq!(rule(&summary, "S-NoPreAuth").value, Some(1));
        assert_eq!(rule(&summary, "S-NoPreAuth").points, 5);
    }

    #[test]
    fn threshold_and_presence_catalogue_matches_pingcastle_points() {
        let mut ev = base_evidence();
        ev.krbtgt_pwd_last_set = Some(NOW - 1500 * DAY);
        let summary = evaluate(&ev, NOW);
        assert_eq!(rule(&summary, "A-Krbtgt").value, Some(1500));
        assert_eq!(rule(&summary, "A-Krbtgt").points, 50);
        assert_eq!(summary.categories["anomalies"], 50);
        assert_eq!(summary.score, 50);
        assert_eq!(
            summary.maturity, 2,
            "the ANSI maturity level of A-Krbtgt is two"
        );
    }

    #[test]
    fn category_scores_are_capped_and_global_score_is_the_maximum() {
        let mut ev = base_evidence();
        ev.krbtgt_pwd_last_set = Some(0);
        ev.trusts = Some(vec![Trust {
            partner: "old.test".into(),
            direction: 2,
            attributes: 8 | 4,
            trust_type: 1,
            sid: Some("S-1-5-21-9-9-9".into()),
            encryption_types: Some(1),
        }]);
        let summary = evaluate(&ev, NOW);
        assert_eq!(summary.categories["anomalies"], 50);
        assert_eq!(summary.categories["trusts"], 20);
        assert_eq!(summary.score, 50);
        assert_eq!(rule(&summary, "T-Downlevel").status, "risk");
    }

    #[test]
    fn uncollected_sources_are_reported_not_assessed_with_their_reason() {
        let mut ev = base_evidence();
        ev.users.push(Principal {
            dn: "CN=user,DC=lab,DC=test".into(),
            name: "user".into(),
            enabled: true,
            uac: 0x200,
            ..Default::default()
        });
        let summary = evaluate(&ev, NOW);
        let gpo = rule(&summary, "A-LDAPSigningDisabled");
        assert_eq!(gpo.status, "not_assessed");
        assert!(gpo.note.contains("group policy"));
        assert_eq!(rule(&summary, "T-Inactive").status, "not_assessed");
        assert!(rule(&summary, "T-Inactive").note.contains("authentication"));
        assert_eq!(rule(&summary, "S-JavaSchema").status, "not_assessed");
    }

    #[test]
    fn a_failed_collection_never_reports_compliance() {
        let mut ev = base_evidence();
        ev.coverage.insert("users", "failed");
        let summary = evaluate(&ev, NOW);
        let rule = rule(&summary, "S-PwdNotRequired");
        assert_eq!(rule.status, "not_assessed");
        assert!(rule.note.contains("did not complete"));
    }

    #[test]
    fn stale_object_rules_use_activity_and_never_expire_flags() {
        let mut ev = base_evidence();
        for index in 0..30 {
            ev.users.push(Principal {
                dn: format!("CN=user{index},DC=lab,DC=test"),
                name: format!("user{index}"),
                enabled: true,
                uac: 0x200,
                created: Some(NOW - 3_000 * DAY),
                pwd_last_set: Some(NOW - 400 * DAY),
                last_logon: Some(if index % 2 == 0 {
                    NOW - DAY
                } else {
                    NOW - 400 * DAY
                }),
                ..Default::default()
            });
        }
        ev.users[0].uac = 0x1_0200;
        ev.users[1].uac = 0x220;
        ev.users[2].uac = 0x280;
        let summary = evaluate(&ev, NOW);
        assert_eq!(rule(&summary, "S-Inactive").value, Some(50));
        assert_eq!(rule(&summary, "S-PwdNeverExpires").value, Some(1));
        assert_eq!(rule(&summary, "S-PwdNotRequired").value, Some(1));
        assert_eq!(rule(&summary, "S-Reversible").value, Some(1));
        assert_eq!(rule(&summary, "S-PwdNeverExpires").points, 1);
    }

    #[test]
    fn group_membership_is_expanded_with_bounded_nesting() {
        let mut ev = base_evidence();
        ev.groups = vec![
            Group {
                dn: "CN=Domain Admins,CN=Users,DC=lab,DC=test".into(),
                name: "Domain Admins".into(),
                sid: Some(sid(512)),
                members: Some(vec!["CN=Tier0,OU=Groups,DC=lab,DC=test".into()]),
                truncated: false,
            },
            Group {
                dn: "CN=Tier0,OU=Groups,DC=lab,DC=test".into(),
                name: "Tier0".into(),
                sid: Some(sid(1_100)),
                members: Some(vec!["CN=alice,DC=lab,DC=test".into()]),
                truncated: false,
            },
        ];
        ev.users = vec![Principal {
            dn: "CN=alice,DC=lab,DC=test".into(),
            name: "alice".into(),
            enabled: true,
            uac: 0x200,
            mail: true,
            ..Default::default()
        }];
        let summary = evaluate(&ev, NOW);
        assert_eq!(rule(&summary, "P-AdminEmailOn").value, Some(1));
        assert_eq!(rule(&summary, "P-AdminNum").status, "compliant");
    }

    #[test]
    fn truncated_membership_blocks_membership_rules_and_sid_history_decodes() {
        let mut ev = base_evidence();
        ev.groups = vec![Group {
            dn: "CN=Domain Admins,CN=Users,DC=lab,DC=test".into(),
            name: "Domain Admins".into(),
            sid: Some(sid(512)),
            members: Some(vec!["CN=alice,DC=lab,DC=test".into()]),
            truncated: true,
        }];
        let summary = evaluate(&ev, NOW);
        assert_eq!(rule(&summary, "P-AdminEmailOn").status, "not_assessed");
        // The SID history decoder keeps binary well-known SIDs.
        let mut entry = binary(
            "CN=old,DC=lab,DC=test",
            "sIDHistory",
            &sid_bytes("S-1-5-21-9-8-7-512"),
        );
        entry
            .attrs
            .insert("objectSid".into(), vec![sid_bytes(&sid(1_200))]);
        entry
            .attrs
            .insert("userAccountControl".into(), vec![b"512".to_vec()]);
        let principal = Principal::from_entry(&entry);
        assert_eq!(principal.sids, vec!["S-1-5-21-9-8-7-512".to_string()]);
    }

    #[test]
    fn dns_zone_update_property_and_trust_sid_filtering() {
        let mut value = Vec::new();
        value.extend_from_slice(&1u32.to_le_bytes());
        value.extend_from_slice(&[0; 12]);
        value.extend_from_slice(&2u32.to_le_bytes());
        value.push(1);
        let zone = Entry {
            dn: "DC=lab.test,CN=MicrosoftDNS,DC=DomainDnsZones,DC=lab,DC=test".into(),
            attrs: BTreeMap::from([("dnsproperty".into(), vec![value])]),
        };
        let mut zone = zone;
        zone.attrs.insert("name".into(), vec![b"lab.test".to_vec()]);
        let mut ev = base_evidence();
        ev.coverage.insert("dns_zones_domain", "completed");
        ev.ingest("dns_zones_domain", &search(vec![zone]));
        let summary = evaluate(&ev, NOW);
        assert_eq!(rule(&summary, "A-DnsZoneUpdate1").value, Some(1));
        assert_eq!(rule(&summary, "A-DnsZoneUpdate2").value, Some(0));

        let outbound_forest = Trust {
            partner: "other.test".into(),
            direction: 2,
            attributes: 8 | 64,
            trust_type: 2,
            sid: None,
            encryption_types: Some(16),
        };
        assert_eq!(sid_filtering(&outbound_forest), "No");
        let inbound = Trust {
            direction: 1,
            ..outbound_forest
        };
        assert_eq!(sid_filtering(&inbound), "Not applicable");
    }

    #[test]
    fn smb_without_negotiation_is_not_assessed() {
        let mut ev = base_evidence();
        ev.smb_signing.insert("smb".into(), SmbSigning::NotAssessed);
        let summary = evaluate(&ev, NOW);
        assert_eq!(
            rule(&summary, "A-SMB2SignatureNotRequired").status,
            "not_assessed"
        );
        ev.smb_signing.insert("smb".into(), SmbSigning::Enabled);
        let summary = evaluate(&ev, NOW);
        assert_eq!(rule(&summary, "A-SMB2SignatureNotRequired").status, "risk");
    }

    #[test]
    fn catalog_is_unique_and_bounded() {
        let ids = RULES.iter().map(|rule| rule.id).collect::<BTreeSet<_>>();
        assert_eq!(ids.len(), RULES.len(), "catalog ids are unique");
        assert!(RULES.len() >= 190);
        for rule in RULES {
            assert!((1..=6).contains(&rule.maturity));
            for computation in rule.computations {
                // Thresholds and scores are bounded by the shipped rule model.
                assert!(matches!(
                    computation,
                    Computation::Threshold { .. }
                        | Computation::Presence { .. }
                        | Computation::PerDiscover { .. }
                        | Computation::PerDiscoverMin { .. }
                        | Computation::LessThan { .. }
                ));
            }
        }
    }
}
