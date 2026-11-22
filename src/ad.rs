// SPDX-License-Identifier: AGPL-3.0-only
//! Scoped, read-only Active Directory assessment independent of the interface.
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    net::IpAddr,
    time::{Duration, Instant},
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub authorized: bool,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub controllers: Vec<Controller>,
    /// Literal resolver IP, explicitly authorized for DNS queries only.
    #[serde(default)]
    pub dns_server: Option<IpAddr>,
    pub allowed_networks: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default)]
    pub ca_certificate: String,
    #[serde(default)]
    pub directory_inventory: bool,
    #[serde(default)]
    pub allow_ntlm_fallback: bool,
    #[serde(default)]
    pub named_inventory: bool,
    /// Collect and evaluate the PingCastle-compatible directory healthcheck.
    #[serde(default)]
    pub healthcheck: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Controller {
    pub address: IpAddr,
    #[serde(default)]
    pub hostname: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub task_id: String,
    pub created_at: u64,
    pub domains: Vec<String>,
    pub scope: String,
    pub controllers: Vec<DcReport>,
    pub findings: Vec<Finding>,
    pub truncated: bool,
    pub omitted_findings: usize,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DcReport {
    pub address: String,
    pub hostname: String,
    pub domain: String,
    pub forest: String,
    pub directory_type: String,
    pub root_dse: BTreeMap<String, Vec<String>>,
    pub services: BTreeMap<String, String>,
    pub checks: BTreeMap<String, String>,
    pub coverage: BTreeMap<String, Coverage>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password_policy: Option<PasswordPolicy>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub inventory_metrics: BTreeMap<String, InventoryMetric>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub named_inventory: Option<NamedInventory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub healthcheck: Option<crate::ad_healthcheck::Summary>,
}

const MAX_NAMED_USERS: usize = 1000;
const MAX_ADMIN_MEMBERS: usize = 500;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct NamedInventory {
    pub users: Vec<DirectoryUser>,
    pub omitted_users: usize,
    pub objects: BTreeMap<String, DirectoryObjectList>,
    pub domain_admins: Option<DomainAdminMembership>,
    pub enterprise_admins: Option<DomainAdminMembership>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DirectoryObjectList {
    pub entries: Vec<DirectoryObject>,
    pub omitted: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DirectoryObject {
    pub name: String,
    pub detail: Option<String>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DirectoryUser {
    pub account: String,
    pub display_name: Option<String>,
    pub principal_name: Option<String>,
    pub enabled: Option<bool>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DomainAdminMembership {
    pub group_dn: String,
    pub direct_members: Vec<String>,
    pub omitted_members: usize,
    pub complete: bool,
}

/// Aggregate metadata from the objects returned by one directory search.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct InventoryMetric {
    pub matched: usize,
    pub readable: usize,
}

const FILETIME_UNIX_EPOCH: u64 = 116_444_736_000_000_000;
const FILETIME_TICKS_PER_SECOND: u64 = 10_000_000;
/// Readable domain defaults from the authenticated LDAP policy query.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PasswordPolicy {
    pub minimum_length: Option<u32>,
    pub history_length: Option<u32>,
    pub lockout_threshold: Option<u32>,
    pub maximum_age_seconds: Option<u64>,
    pub lockout_duration_seconds: Option<u64>,
    pub machine_account_quota: Option<u32>,
    pub minimum_age_seconds: Option<u64>,
    pub lockout_window_seconds: Option<u64>,
    pub complexity_enabled: Option<bool>,
    pub reversible_encryption_enabled: Option<bool>,
}

fn interval_seconds(entry: &Entry, attr: &str) -> Option<u64> {
    let ticks: i64 = entry.text(attr)?.parse().ok()?;
    (i64::MIN < ticks && ticks <= 0).then(|| ticks.unsigned_abs() / FILETIME_TICKS_PER_SECOND)
}

impl PasswordPolicy {
    fn from_search(search: &Search) -> Option<Self> {
        // A base-scope search must return exactly the domain object. A failed
        // or ambiguous result cannot be used as the recorded baseline.
        if search.code != 0 || !search.complete || search.entries.len() != 1 {
            return None;
        }
        let entry = &search.entries[0];
        let unsigned = |attr| entry.number(attr).and_then(|n| u32::try_from(n).ok());
        let properties = unsigned("pwdProperties");
        let policy = Self {
            minimum_length: unsigned("minPwdLength"),
            history_length: unsigned("pwdHistoryLength"),
            lockout_threshold: unsigned("lockoutThreshold"),
            maximum_age_seconds: interval_seconds(entry, "maxPwdAge"),
            lockout_duration_seconds: interval_seconds(entry, "lockoutDuration"),
            machine_account_quota: unsigned("ms-DS-MachineAccountQuota"),
            minimum_age_seconds: interval_seconds(entry, "minPwdAge"),
            lockout_window_seconds: interval_seconds(entry, "lockOutObservationWindow"),
            complexity_enabled: properties.map(|flags| flags & 1 != 0),
            reversible_encryption_enabled: properties.map(|flags| flags & 16 != 0),
        };
        (policy != Self::default()).then_some(policy)
    }
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Finding {
    pub check_id: String,
    pub title: String,
    pub description: String,
    pub severity: String,
    pub severity_reason: String,
    pub domain: String,
    pub controller: String,
    pub affected_object: String,
    pub evidence: String,
    pub readonly_check: String,
    pub impact: String,
    pub remediation: String,
    pub status: String,
}
#[derive(Clone, Debug, Default)]
pub struct Entry {
    pub dn: String,
    pub attrs: BTreeMap<String, Vec<Vec<u8>>>,
}
impl Entry {
    pub fn text(&self, key: &str) -> Option<&str> {
        self.attrs
            .get(&key.to_ascii_lowercase())?
            .first()
            .and_then(|b| std::str::from_utf8(b).ok())
    }
    pub fn number(&self, key: &str) -> Option<i64> {
        self.text(key)?.parse::<i64>().ok().filter(|v| *v >= 0)
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Coverage {
    pub entries: usize,
    pub pages: usize,
    pub response_bytes: usize,
    pub range_requests: usize,
    pub complete: bool,
    pub limit_reason: String,
}
#[derive(Clone, Debug, Default)]
pub struct Search {
    pub entries: Vec<Entry>,
    pub code: u16,
    pub complete: bool,
    pub coverage: Coverage,
}
#[derive(Clone, Debug)]
pub struct Srv {
    pub target: String,
    pub port: u16,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Query {
    RootDse,
    Policy,
    NoPreauth,
    Delegation,
    Spn,
    Encryption,
    PrivilegedGroups,
    FineGrainedPolicy,
    VisibleUsers,
    VisibleComputers,
    VisibleGroups,
    VisibleGroupPolicies,
    VisibleOrganizationalUnits,
    NamedUsers,
    NamedComputers,
    NamedGroups,
    NamedGroupPolicies,
    NamedOrganizationalUnits,
    DomainAdmins([u8; 28]),
    EnterpriseAdmins([u8; 28]),
    /// A bounded healthcheck collection from [`crate::ad_healthcheck::SEARCHES`].
    Healthcheck(u16),
}
pub const QUERIES: [Query; 7] = [
    Query::Policy,
    Query::NoPreauth,
    Query::Delegation,
    Query::Spn,
    Query::Encryption,
    Query::PrivilegedGroups,
    Query::FineGrainedPolicy,
];
const INVENTORY_QUERIES: [Query; 5] = [
    Query::VisibleUsers,
    Query::VisibleComputers,
    Query::VisibleGroups,
    Query::VisibleGroupPolicies,
    Query::VisibleOrganizationalUnits,
];
impl Query {
    fn is_inventory(self) -> bool {
        INVENTORY_QUERIES.contains(&self)
            || matches!(
                self,
                Self::NamedUsers
                    | Self::NamedComputers
                    | Self::NamedGroups
                    | Self::NamedGroupPolicies
                    | Self::NamedOrganizationalUnits
                    | Self::DomainAdmins(_)
                    | Self::EnterpriseAdmins(_)
            )
    }
    fn named_variant(self) -> Self {
        match self {
            Self::VisibleUsers => Self::NamedUsers,
            Self::VisibleComputers => Self::NamedComputers,
            Self::VisibleGroups => Self::NamedGroups,
            Self::VisibleGroupPolicies => Self::NamedGroupPolicies,
            Self::VisibleOrganizationalUnits => Self::NamedOrganizationalUnits,
            other => other,
        }
    }

    fn coverage_key(self) -> String {
        match self {
            Self::NamedUsers => "VisibleUsers".into(),
            Self::NamedComputers => "VisibleComputers".into(),
            Self::NamedGroups => "VisibleGroups".into(),
            Self::NamedGroupPolicies => "VisibleGroupPolicies".into(),
            Self::NamedOrganizationalUnits => "VisibleOrganizationalUnits".into(),
            Self::DomainAdmins(_) => "DomainAdmins".into(),
            Self::EnterpriseAdmins(_) => "EnterpriseAdmins".into(),
            _ => format!("{self:?}"),
        }
    }
}

fn admin_group_sid(search: &Search, rid: u32) -> Option<[u8; 28]> {
    if search.code != 0 || !search.complete || search.entries.len() != 1 {
        return None;
    }
    let sid = search.entries[0].attrs.get("objectsid")?.first()?;
    // S-1-5-21 plus three domain subauthorities. Accounts and foreign groups
    // cannot match a RID by itself.
    if sid.len() != 24 || !sid.starts_with(&[1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0]) {
        return None;
    }
    let mut group = [0u8; 28];
    group[..24].copy_from_slice(sid);
    group[1] = 5;
    group[24..].copy_from_slice(&rid.to_le_bytes());
    Some(group)
}

fn roster_text(value: &str, limit: usize) -> Option<String> {
    let value = value.trim();
    if value.is_empty() || value.len() > limit || value.chars().any(char::is_control) {
        return None;
    }
    Some(value.into())
}

fn record_named_inventory(inventory: &mut NamedInventory, query: Query, search: &Search) {
    match query {
        Query::NamedUsers => {
            inventory.users = search
                .entries
                .iter()
                .filter_map(|entry| {
                    Some(DirectoryUser {
                        account: roster_text(entry.text("sAMAccountName")?, 256)?,
                        display_name: entry
                            .text("displayName")
                            .and_then(|value| roster_text(value, 256)),
                        principal_name: entry
                            .text("userPrincipalName")
                            .and_then(|value| roster_text(value, 256)),
                        enabled: entry
                            .number("userAccountControl")
                            .map(|flags| flags & 2 == 0),
                    })
                })
                .take(MAX_NAMED_USERS)
                .collect();
            inventory.omitted_users = search.entries.len().saturating_sub(inventory.users.len());
        }
        Query::DomainAdmins(expected) | Query::EnterpriseAdmins(expected) => {
            let [entry] = search.entries.as_slice() else {
                return;
            };
            if entry
                .attrs
                .get("objectsid")
                .and_then(|values| values.first())
                .map(Vec::as_slice)
                != Some(expected.as_slice())
            {
                return;
            }
            let Some(group_dn) = roster_text(&entry.dn, 2048) else {
                return;
            };
            let values = entry.attrs.get("member").or_else(|| {
                entry.attrs.iter().find_map(|(name, values)| {
                    name.starts_with("member;range=0-").then_some(values)
                })
            });
            let direct_members: Vec<_> = values
                .into_iter()
                .flatten()
                .filter_map(|value| roster_text(std::str::from_utf8(value).ok()?, 2048))
                .take(MAX_ADMIN_MEMBERS)
                .collect();
            let omitted_members = values
                .map_or(0, Vec::len)
                .saturating_sub(direct_members.len());
            let group = if matches!(query, Query::DomainAdmins(_)) {
                &mut inventory.domain_admins
            } else {
                &mut inventory.enterprise_admins
            };
            *group = Some(DomainAdminMembership {
                group_dn,
                direct_members,
                omitted_members,
                complete: search.complete
                    && search.code == 0
                    && entry.attrs.contains_key("member")
                    && omitted_members == 0,
            });
        }
        Query::NamedComputers
        | Query::NamedGroups
        | Query::NamedGroupPolicies
        | Query::NamedOrganizationalUnits => {
            let entries: Vec<_> = search
                .entries
                .iter()
                .filter_map(|entry| {
                    let name = if query == Query::NamedOrganizationalUnits {
                        roster_text(&entry.dn, 2048)
                    } else {
                        entry
                            .text("displayName")
                            .and_then(|value| roster_text(value, 256))
                            .or_else(|| {
                                entry.text("name").and_then(|value| roster_text(value, 256))
                            })
                    }?;
                    let detail = if query == Query::NamedComputers {
                        entry
                            .text("operatingSystem")
                            .and_then(|value| roster_text(value, 256))
                    } else {
                        None
                    };
                    Some(DirectoryObject { name, detail })
                })
                .take(MAX_NAMED_USERS)
                .collect();
            let omitted = search.entries.len().saturating_sub(entries.len());
            inventory.objects.insert(
                query.coverage_key(),
                DirectoryObjectList { entries, omitted },
            );
        }
        _ => {}
    }
}

fn collect_inventory_metrics(dc: &mut DcReport, query: Query, search: &Search, now: u64) {
    fn count(search: &Search, read: impl Fn(&Entry) -> Option<bool>) -> InventoryMetric {
        let mut metric = InventoryMetric::default();
        for value in search.entries.iter().filter_map(read) {
            metric.readable += 1;
            metric.matched += usize::from(value);
        }
        metric
    }
    let disabled = |entry: &Entry| {
        entry
            .number("userAccountControl")
            .map(|flags| flags & 2 != 0)
    };
    let older_than = |entry: &Entry, attribute: &str, days: u64| {
        let ticks: u64 = entry.text(attribute)?.parse().ok()?;
        let seconds = ticks.checked_sub(FILETIME_UNIX_EPOCH)? / FILETIME_TICKS_PER_SECOND;
        now.checked_sub(seconds).map(|age| age >= days * 86_400)
    };
    let mut add = |key: &str, metric| {
        dc.inventory_metrics.insert(key.into(), metric);
    };
    match query {
        Query::VisibleUsers | Query::NamedUsers => {
            add("disabled_users", count(search, disabled));
            add(
                "inactive_enabled_users_180d",
                count(search, |entry| {
                    if disabled(entry)? {
                        return None;
                    }
                    older_than(entry, "lastLogonTimestamp", 180)
                }),
            );
            add(
                "enabled_users_password_age_365d",
                count(search, |entry| {
                    if disabled(entry)? {
                        return None;
                    }
                    older_than(entry, "pwdLastSet", 365)
                }),
            );
        }
        Query::VisibleComputers | Query::NamedComputers => {
            add("disabled_computers", count(search, disabled));
            for (key, days) in [
                ("inactive_computers_90d", 90),
                ("inactive_computers_180d", 180),
            ] {
                add(
                    key,
                    count(search, |entry| {
                        older_than(entry, "lastLogonTimestamp", days)
                    }),
                );
            }
        }
        Query::VisibleGroups | Query::NamedGroups => add(
            "security_groups",
            count(search, |entry| {
                let flags: i32 = entry.text("groupType")?.parse().ok()?;
                Some(flags < 0)
            }),
        ),
        Query::VisibleGroupPolicies | Query::NamedGroupPolicies => add(
            "disabled_group_policies",
            count(search, |entry| {
                entry.number("flags").map(|flags| flags & 3 == 3)
            }),
        ),
        _ => {}
    }
}
pub trait Transport {
    fn configure_ca(&mut self, pem: &str) -> Result<(), String> {
        if pem.is_empty() {
            Ok(())
        } else {
            Err("Custom CA is unsupported by this transport".into())
        }
    }
    fn start_tls_root(&mut self, _: &Controller) -> Result<Search, String> {
        Err("StartTLS is unavailable".into())
    }
    fn secure_ldap(
        &mut self,
        dc: &Controller,
        query: Query,
        base: &str,
        username: &str,
        password: &str,
    ) -> Result<Search, String> {
        self.ldap(dc, true, query, base, username, password)
    }
    fn ntlm_ldap(
        &mut self,
        _: &Controller,
        _: Query,
        _: &str,
        _: &str,
        _: &str,
    ) -> Result<Search, String> {
        Err("LDAP/NTLM fallback is unavailable in this transport".into())
    }

    fn srv(&mut self, resolver: IpAddr, name: &str) -> Result<Vec<Srv>, String>;
    fn addresses(&mut self, resolver: IpAddr, name: &str) -> Result<Vec<IpAddr>, String>;
    fn tcp(&mut self, dc: &Controller, port: u16) -> Result<(), String>;
    fn ldap(
        &mut self,
        dc: &Controller,
        secure: bool,
        query: Query,
        base: &str,
        username: &str,
        password: &str,
    ) -> Result<Search, String>;
    fn smb_signing(&mut self, dc: &Controller) -> Result<bool, String>;
    /// Run one bounded healthcheck collection with the established directory session.
    fn healthcheck(
        &mut self,
        dc: &Controller,
        spec: u16,
        base: &str,
        username: &str,
        password: &str,
        legacy: bool,
    ) -> Result<Search, String> {
        let query = Query::Healthcheck(spec);
        if legacy {
            self.ntlm_ldap(dc, query, base, username, password)
        } else {
            self.secure_ldap(dc, query, base, username, password)
        }
    }
    fn root_dse_at(&mut self, dc: &Controller, port: u16) -> Result<Search, String> {
        match port {
            389 | 636 => self.ldap(dc, port == 636, Query::RootDse, "", "", ""),
            _ => Err("Global Catalog transport is unavailable".into()),
        }
    }
}
struct Scope {
    domains: Vec<String>,
    networks: crate::targets::NetworkScope,
}
fn domain(value: &str) -> Result<String, String> {
    let host = crate::targets::valid_host(value.trim_end_matches('.'))?;
    if host.parse::<IpAddr>().is_ok() || !host.contains('.') {
        return Err("Use a fully qualified AD DNS domain such as example.test".into());
    }
    Ok(host)
}
fn in_domain(name: &str, domains: &[String]) -> bool {
    domains
        .iter()
        .any(|d| name == d || name.ends_with(&format!(".{d}")))
}
fn validate(r: &Request) -> Result<Scope, String> {
    if !r.authorized {
        return Err("Explicit authorization is required for read-only AD assessment".into());
    }
    if r.domains.len() > 8
        || r.controllers.len() > 8
        || (r.domains.is_empty() && r.controllers.is_empty())
        || r.allowed_networks.trim().is_empty()
        || r.allowed_networks.len() > 4096
    {
        return Err("Use 1–8 domains/controllers and an explicit DC IP/network allowlist".into());
    }
    let domains = r
        .domains
        .iter()
        .map(|d| domain(d))
        .collect::<Result<Vec<_>, _>>()?;
    if r.controllers.is_empty() && r.dns_server.is_none() {
        return Err("Domain discovery requires an explicitly authorized DNS resolver IP".into());
    }
    if r.ca_certificate.len() > 65536 {
        return Err("CA certificate bundle exceeds 64 KiB".into());
    }
    if r.username.len() > 512
        || r.password.len() > 1024
        || r.username
            .chars()
            .chain(r.password.chars())
            .any(char::is_control)
        || r.username.is_empty() != r.password.is_empty()
    {
        return Err("Supply both LDAP username and password, or leave both empty".into());
    }
    let networks = crate::targets::NetworkScope::new(&r.allowed_networks)?;
    for dc in &r.controllers {
        if !networks.contains(&dc.address.to_string()) {
            return Err("A DC address is outside the explicit allowlist".into());
        }
        if !dc.hostname.is_empty() {
            let host = crate::targets::valid_host(dc.hostname.trim_end_matches('.'))?;
            if host.parse::<IpAddr>().is_ok()
                || (!domains.is_empty() && !in_domain(&host, &domains))
            {
                return Err("DC certificate hostname is outside the authorized domains".into());
            }
        }
    }
    Ok(Scope { domains, networks })
}
pub(crate) fn validate_request(r: &Request) -> Result<(), String> {
    validate(r).map(|_| ())
}
fn masked(id: &str, dn: &str) -> String {
    format!(
        "object-{}",
        &crate::operations::hash(format!("{id}:{dn}").as_bytes())[..12]
    )
}
fn finding(
    report: &mut Report,
    dc: &DcReport,
    id: &str,
    title: &str,
    classification: (&str, &str),
    evidence: String,
    object: String,
) {
    let (status, severity) = classification;
    let (description, impact, remediation) = match id {
        "no_preauth" => (
            "An enabled user account explicitly does not require Kerberos pre-authentication.",
            "The account lacks a standard Kerberos protection; password strength affects the practical risk.",
            "Require Kerberos pre-authentication, investigate compatibility requirements and use a strong managed service identity.",
        ),
        "delegation" => (
            "A non-DC object has unconstrained delegation enabled.",
            "Compromise of the service can expose delegated authentication context.",
            "Remove unconstrained delegation and use narrowly scoped constrained delegation where required.",
        ),
        "constrained_delegation" => (
            "An explicit delegation target or resource-based delegation descriptor was observed.",
            "Overbroad delegation may cross privilege boundaries; the attribute alone does not establish abuse.",
            "Review approved delegation relationships and restrict targets and principals to the necessary services.",
        ),
        "spn" => (
            "A service identity has an old password timestamp or privileged-account indicator.",
            "Long-lived or privileged service identities can increase the impact of credential compromise.",
            "Review the service owner and privileges; prefer gMSA and rotate credentials without disrupting service.",
        ),
        "encryption" => (
            "An account explicitly advertises legacy Kerberos encryption flags.",
            "Legacy cryptography can weaken authentication; configured flags do not prove negotiated encryption.",
            "Validate application compatibility, enable AES, rotate the service password as required and phase out DES/RC4.",
        ),
        "group" => (
            "Direct members were observed in a privileged administrative group.",
            "Membership grants sensitive administration rights and requires ownership review.",
            "Review every privileged membership, remove unnecessary access and separate administrative identities.",
        ),
        "password_policy" => (
            "The domain password policy contains weak or disabled baseline settings.",
            "Weak passwords or missing lockout controls can increase account compromise risk.",
            "Review domain and fine-grained policies; set organization-approved length, history and lockout controls.",
        ),
        "password_complexity"
        | "reversible_password_encryption"
        | "fine_grained_policy_weak_settings" => (
            "A readable password policy setting requires review.",
            "Password policy exceptions can weaken account protection for the identities in scope.",
            "Review the domain defaults and password settings objects with the directory administrator. Disable reversible encryption and apply the approved password policy.",
        ),
        "machine_quota" => (
            "The domain permits nonzero default machine-account creation quota.",
            "Default users may create computer accounts unless additional access controls prevent it.",
            "Review machine-account provisioning and set ms-DS-MachineAccountQuota to zero when compatible with operations.",
        ),
        "smb_signing" => (
            "SMB2 negotiation does not require signing.",
            "Clients may establish unsigned sessions; effective protection depends on client policy and other controls.",
            "Require SMB signing on domain controllers after compatibility testing.",
        ),
        "ldaps" => (
            "A verified LDAPS connection could not be established.",
            "Secure directory access was not established; reachability alone does not identify a certificate defect.",
            "Check LDAPS availability, certificate expiry, chain trust, certificate name and network policy.",
        ),
        _ => (
            "The requested read-only control could not be completely evaluated.",
            "No vulnerability conclusion is possible from missing evidence.",
            "Review the control with an authorized directory administrator and provide the minimum necessary read access.",
        ),
    };
    report.findings.push(Finding{check_id:id.into(),title:title.into(),description:description.into(),severity:severity.into(),severity_reason:if status=="not_assessed"{"Missing or incomplete evidence; no weakness is asserted".into()}else if status=="confirmed_misconfiguration"{"The relevant configuration bit or protocol requirement was directly observed".into()}else{"Observed configuration needs environment-specific applicability review".into()},domain:dc.domain.clone(),controller:dc.address.clone(),affected_object:object,evidence,readonly_check:format!("Read-only AD control: {id}; fixed bounded queries, no changes or authentication attacks"),impact:impact.into(),remediation:remediation.into(),status:status.into()});
}
fn incomplete(report: &mut Report, dc: &DcReport, id: &str, reason: &str) {
    finding(
        report,
        dc,
        id,
        "Control not assessed",
        ("not_assessed", "info"),
        reason.into(),
        "directory".into(),
    );
}
pub(crate) fn safe_root(search: &Search) -> BTreeMap<String, Vec<String>> {
    let mut out = BTreeMap::new();
    let Some(entry) = search.entries.first() else {
        return out;
    };
    for key in [
        "defaultnamingcontext",
        "rootdomainnamingcontext",
        "configurationnamingcontext",
        "schemanamingcontext",
        "namingcontexts",
        "dnshostname",
        "supportedcapabilities",
        "supportedsaslmechanisms",
        "supportedldapversion",
        "domainfunctionality",
        "forestfunctionality",
        "domaincontrollerfunctionality",
        "isglobalcatalogready",
        "issynchronized",
    ] {
        if let Some(values) = entry.attrs.get(key) {
            let clean = values
                .iter()
                .filter_map(|v| std::str::from_utf8(v).ok())
                .filter(|s| s.len() <= 512 && !s.chars().any(char::is_control))
                .take(16)
                .map(str::to_owned)
                .collect::<Vec<_>>();
            if !clean.is_empty() {
                out.insert(key.into(), clean);
            }
        }
    }
    out
}
fn apply_root(dc: &mut DcReport, root: &Search, source: &str) {
    dc.root_dse = safe_root(root);
    dc.domain = dc
        .root_dse
        .get("defaultnamingcontext")
        .and_then(|v| v.first())
        .map(|s| dn_domain(s))
        .unwrap_or_default();
    dc.forest = dc
        .root_dse
        .get("rootdomainnamingcontext")
        .and_then(|v| v.first())
        .map(|s| dn_domain(s))
        .unwrap_or_default();
    dc.services.insert("root_dse_source".into(), source.into());
    for (attribute, service) in [
        ("issynchronized", "directory_synchronized"),
        ("isglobalcatalogready", "global_catalog_ready"),
    ] {
        if let Some(value) = dc.root_dse.get(attribute).and_then(|v| v.first()) {
            let value = value.to_ascii_lowercase();
            if ["true", "false"].contains(&value.as_str()) {
                dc.services.insert(service.into(), value);
            }
        }
    }
}
fn dn_domain(dn: &str) -> String {
    let parts = dn
        .split(',')
        .map(|s| s.trim())
        .map(|s| {
            s.split_once('=')
                .filter(|(key, _)| key.eq_ignore_ascii_case("dc"))
                .map(|(_, value)| value)
        })
        .collect::<Option<Vec<_>>>();
    parts
        .map(|p| p.join("."))
        .and_then(|s| domain(&s).ok())
        .unwrap_or_default()
}
fn evaluate(report: &mut Report, dc: &DcReport, q: Query, s: &Search) {
    let check = q.coverage_key();
    if s.code != 0 || !s.complete {
        incomplete(
            report,
            dc,
            &check,
            if s.code == 50 {
                "LDAP read access was denied"
            } else {
                "LDAP search failed or exceeded a limit; results are incomplete"
            },
        );
        report.truncated |= !s.complete;
    }
    if q.is_inventory() {
        return;
    }
    if s.entries.is_empty() {
        if s.code == 0 && s.complete {
            incomplete(
                report,
                dc,
                &check,
                "No readable matching objects; absence may reflect directory visibility restrictions",
            );
        }
        return;
    }
    for e in &s.entries {
        let object = masked(&report.id, &e.dn);
        match q {
            Query::Policy => {
                let length = e.number("minPwdLength");
                let history = e.number("pwdHistoryLength");
                let lockout = e.number("lockoutThreshold");
                if length.is_none() || history.is_none() || lockout.is_none() {
                    incomplete(
                        report,
                        dc,
                        "password_policy",
                        "Required password policy attributes were not readable",
                    );
                }
                if length.is_some_and(|v| v < 14) || history == Some(0) || lockout == Some(0) {
                    finding(
                        report,
                        dc,
                        "password_policy",
                        "Domain password policy needs review",
                        ("risk_indicator", "medium"),
                        format!(
                            "minPwdLength={length:?}; pwdHistoryLength={history:?}; lockoutThreshold={lockout:?}. Baseline: length >=14, history and lockout enabled. Fine-grained policies may override this domain baseline."
                        ),
                        object.clone(),
                    );
                }
                if let Some(properties) = e.number("pwdProperties") {
                    if properties & 1 == 0 {
                        finding(report, dc, "password_complexity", "Domain password complexity disabled", ("risk_indicator", "medium"), "Domain pwdProperties complexity flag is unset. Fine-grained policies may override the default.".into(), object.clone());
                    }
                    if properties & 16 != 0 {
                        finding(
                            report,
                            dc,
                            "reversible_password_encryption",
                            "Domain reversible password encryption enabled",
                            ("confirmed_misconfiguration", "high"),
                            "Domain pwdProperties reversible-encryption flag is set.".into(),
                            object.clone(),
                        );
                    }
                }
                if let Some(quota) = e.number("ms-DS-MachineAccountQuota") {
                    if quota > 0 {
                        finding(
                            report,
                            dc,
                            "machine_quota",
                            "Default machine-account creation quota",
                            ("risk_indicator", "medium"),
                            format!(
                                "ms-DS-MachineAccountQuota={quota}; effective ACLs were not evaluated"
                            ),
                            object,
                        );
                    }
                } else {
                    incomplete(
                        report,
                        dc,
                        "machine_quota",
                        "Machine-account quota attribute was not readable",
                    );
                }
            }
            Query::NoPreauth => match e.number("userAccountControl") {
                Some(uac) if uac & 0x400000 != 0 && uac & 2 == 0 => finding(
                    report,
                    dc,
                    "no_preauth",
                    "Kerberos pre-authentication disabled",
                    ("confirmed_misconfiguration", "high"),
                    format!(
                        "userAccountControl DONT_REQ_PREAUTH set; account enabled; {}",
                        object
                    ),
                    object,
                ),
                None => incomplete(
                    report,
                    dc,
                    "no_preauth",
                    "Account control flags were not readable",
                ),
                _ => {}
            },
            Query::Delegation => {
                if let Some(uac) = e.number("userAccountControl") {
                    if uac & 0x80000 != 0 && uac & 0x2000 == 0 && uac & 2 == 0 {
                        finding(report,dc,"delegation","Unconstrained delegation on a non-DC object",("confirmed_misconfiguration","high"),"TRUSTED_FOR_DELEGATION set; SERVER_TRUST_ACCOUNT and ACCOUNTDISABLE not set".into(),object.clone());
                    }
                } else {
                    incomplete(
                        report,
                        dc,
                        "delegation",
                        "Account control flags were not readable",
                    );
                }
                if e.attrs.contains_key("msds-allowedtodelegateto")
                    || e.attrs
                        .contains_key("msds-allowedtoactonbehalfofotheridentity")
                {
                    finding(report,dc,"constrained_delegation","Delegation relationship needs review",("risk_indicator","medium"),"Delegation attribute present; targets/security descriptors are not retained; effective permissions were not evaluated".into(),object);
                }
            }
            Query::Spn => {
                let stamp = e.number("pwdLastSet");
                let stale = stamp.is_some_and(|v| {
                    v > 0
                        && report
                            .created_at
                            .saturating_sub((v / 10_000_000).saturating_sub(11_644_473_600) as u64)
                            > 180 * 86400
                });
                if stale || e.number("adminCount") == Some(1) {
                    finding(
                        report,
                        dc,
                        "spn",
                        "Service identity age or privilege indicator",
                        ("risk_indicator", "medium"),
                        format!(
                            "SPN attribute observed; password age over 180 days={stale}; adminCount=1={}. SPN values are not retained; adminCount can be stale.",
                            e.number("adminCount") == Some(1)
                        ),
                        object,
                    );
                }
                if stamp.is_none() {
                    incomplete(
                        report,
                        dc,
                        "spn",
                        "Password timestamp was not readable; SPN age could not be assessed",
                    );
                }
            }
            Query::Encryption => match e.number("msDS-SupportedEncryptionTypes") {
                Some(flags) if flags & 7 != 0 => finding(
                    report,
                    dc,
                    "encryption",
                    "Legacy Kerberos encryption configuration",
                    (
                        "risk_indicator",
                        if flags & 3 != 0 { "high" } else { "medium" },
                    ),
                    format!(
                        "msDS-SupportedEncryptionTypes=0x{flags:x}; DES flags={} RC4 flag={}; effective KDC policy and negotiated types were not measured",
                        flags & 3 != 0,
                        flags & 4 != 0
                    ),
                    object,
                ),
                None => incomplete(
                    report,
                    dc,
                    "encryption",
                    "Encryption flags absent; KDC default encryption policy is unknown",
                ),
                _ => {}
            },
            Query::PrivilegedGroups => {
                let sid = e.attrs.get("objectsid").and_then(|v| v.first());
                let privileged = sid
                    .and_then(|sid| {
                        let count = *sid.get(1)? as usize;
                        if count == 0 || sid.len() != 8 + count * 4 {
                            return None;
                        }
                        Some(u32::from_le_bytes(sid[sid.len() - 4..].try_into().ok()?))
                    })
                    .is_some_and(|rid| [512, 518, 519, 544, 548, 549, 550, 551].contains(&rid));
                if privileged {
                    if let Some(members) = e.attrs.get("member") {
                        finding(
                            report,
                            dc,
                            "group",
                            "Privileged group membership requires review",
                            ("risk_indicator", "medium"),
                            format!(
                                "Privileged group SID RID observed; {} direct member value(s) returned. Nested membership and effective access were not evaluated; names and DNs are masked.",
                                members.len()
                            ),
                            object,
                        );
                    } else {
                        incomplete(
                            report,
                            dc,
                            "group",
                            "Group membership values were absent or not readable",
                        );
                    }
                }
                if e.attrs.keys().any(|k| k.starts_with("member;range=")) {
                    incomplete(
                        report,
                        dc,
                        "group",
                        "Group membership is range-limited; full membership was not evaluated",
                    );
                }
            }
            Query::FineGrainedPolicy => {
                let length = e.number("msDS-MinimumPasswordLength");
                let history = e.number("msDS-PasswordHistoryLength");
                let lockout = e.number("msDS-LockoutThreshold");
                let boolean = |attr| match e.text(attr) {
                    Some(value) if value.eq_ignore_ascii_case("true") => Some(true),
                    Some(value) if value.eq_ignore_ascii_case("false") => Some(false),
                    _ => None,
                };
                let complexity = boolean("msDS-PasswordComplexityEnabled");
                let reversible = boolean("msDS-PasswordReversibleEncryptionEnabled");
                if length.is_some_and(|length| length < 14)
                    || history == Some(0)
                    || lockout == Some(0)
                    || complexity == Some(false)
                    || reversible == Some(true)
                {
                    finding(
                        report,
                        dc,
                        "fine_grained_policy_weak_settings",
                        "Fine-grained password settings need review",
                        ("risk_indicator", "medium"),
                        format!(
                            "Minimum length={length:?}; history={history:?}; lockout threshold={lockout:?}; complexity={complexity:?}; reversible encryption={reversible:?}. Resultant account policy was not evaluated."
                        ),
                        object,
                    );
                }
            }
            Query::RootDse
            | Query::VisibleUsers
            | Query::VisibleComputers
            | Query::VisibleGroups
            | Query::VisibleGroupPolicies
            | Query::VisibleOrganizationalUnits
            | Query::NamedUsers
            | Query::NamedComputers
            | Query::NamedGroups
            | Query::NamedGroupPolicies
            | Query::NamedOrganizationalUnits
            | Query::DomainAdmins(_)
            | Query::EnterpriseAdmins(_)
            | Query::Healthcheck(_) => {}
        }
    }
    if q == Query::FineGrainedPolicy {
        incomplete(
            report,
            dc,
            "fine_grained_policy",
            "Password settings objects were read; resultant per-account policy requires administrator review",
        );
    }
}
pub fn assess(r: Request, t: &mut impl Transport) -> Result<Report, String> {
    let budget = if r.healthcheck { 300 } else { 90 };
    assess_with_budget(r, t, Duration::from_secs(budget))
}
pub(crate) fn test_connection(r: Request, t: &mut impl Transport) -> Result<Report, String> {
    assess_inner(r, t, Duration::from_secs(30), true, |_, _| Ok(()))
}
pub(crate) fn assess_tracked(
    r: Request,
    t: &mut impl Transport,
    checkpoint: impl FnMut(&str, usize) -> Result<(), String>,
) -> Result<Report, String> {
    let budget = if r.healthcheck { 300 } else { 90 };
    assess_inner(r, t, Duration::from_secs(budget), false, checkpoint)
}
fn assess_with_budget(
    r: Request,
    t: &mut impl Transport,
    deadline: Duration,
) -> Result<Report, String> {
    assess_inner(r, t, deadline, false, |_, _| Ok(()))
}
fn assess_inner(
    r: Request,
    t: &mut impl Transport,
    deadline: Duration,
    connection_only: bool,
    mut checkpoint: impl FnMut(&str, usize) -> Result<(), String>,
) -> Result<Report, String> {
    let scope = validate(&r)?;
    t.configure_ca(&r.ca_certificate)?;
    checkpoint("AD controller discovery", 0)?;
    let started = Instant::now();
    let mut report = Report {
        id: crate::operations::id("ad"),
        created_at: crate::store::now(),
        domains: scope.domains.clone(),
        scope: r.allowed_networks.clone(),
        ..Default::default()
    };
    let mut addresses = BTreeSet::new();
    let mut controllers = Vec::new();
    for dc in &r.controllers {
        if addresses.insert(dc.address) {
            let mut dc = dc.clone();
            dc.hostname = dc.hostname.trim_end_matches('.').to_ascii_lowercase();
            controllers.push(dc);
        }
    }
    for (d, resolver) in scope
        .domains
        .iter()
        .filter_map(|d| r.dns_server.map(|resolver| (d, resolver)))
    {
        if started.elapsed() >= deadline {
            report.truncated = true;
            break;
        }
        let placeholder = DcReport {
            domain: d.clone(),
            ..Default::default()
        };
        for service in [
            format!("_ldap._tcp.dc._msdcs.{d}"),
            format!("_kerberos._tcp.{d}"),
        ] {
            let records = match t.srv(resolver, &service) {
                Ok(v) => v,
                Err(_) => {
                    incomplete(
                        &mut report,
                        &placeholder,
                        "dns_srv",
                        "DNS SRV response unavailable or invalid",
                    );
                    continue;
                }
            };
            for srv in records.into_iter().take(16) {
                let name = srv.target.trim_end_matches('.').to_ascii_lowercase();
                if !in_domain(&name, &scope.domains)
                    || crate::targets::valid_host(&name).is_err()
                    || ![389, 88].contains(&srv.port)
                {
                    incomplete(
                        &mut report,
                        &placeholder,
                        "dns_scope",
                        "Out-of-scope SRV target was rejected before resolution",
                    );
                    continue;
                }
                if controllers.len() >= 8 {
                    report.truncated = true;
                    break;
                }
                match t.addresses(resolver, &name) {
                    Ok(ips) => {
                        for ip in ips.into_iter().take(8) {
                            if scope.networks.contains(&ip.to_string()) {
                                if addresses.insert(ip) {
                                    controllers.push(Controller {
                                        address: ip,
                                        hostname: name.clone(),
                                    });
                                }
                            } else {
                                incomplete(
                                    &mut report,
                                    &placeholder,
                                    "dns_scope",
                                    "Resolved address was rejected by the DC IP allowlist",
                                );
                            }
                            if controllers.len() >= 8 {
                                report.truncated = true;
                                break;
                            }
                        }
                    }
                    Err(_) => incomplete(
                        &mut report,
                        &placeholder,
                        "dns_resolution",
                        "DC A/AAAA resolution failed",
                    ),
                }
            }
        }
    }
    for mut dc in controllers.into_iter().take(8) {
        checkpoint("AD connection and TLS", report.controllers.len())?;
        if started.elapsed() >= deadline {
            report.truncated = true;
            let missed = DcReport {
                address: dc.address.to_string(),
                hostname: dc.hostname.clone(),
                directory_type: "not_assessed".into(),
                ..Default::default()
            };
            incomplete(
                &mut report,
                &missed,
                "controller_checks",
                "Overall time budget exhausted before this controller could be assessed",
            );
            report.controllers.push(missed);
            continue;
        }
        if !scope.networks.contains(&dc.address.to_string()) {
            return Err("DC scope changed before connection".into());
        }
        let mut result = DcReport {
            address: dc.address.to_string(),
            hostname: dc.hostname.clone(),
            ..Default::default()
        };
        for (name, port) in [
            ("ldap", 389),
            ("ldaps", 636),
            ("kerberos_tcp", 88),
            ("global_catalog", 3268),
            ("global_catalog_tls", 3269),
        ] {
            if connection_only && port == 88 {
                continue;
            }
            if started.elapsed() >= deadline {
                report.truncated = true;
                break;
            }
            let status = if t.tcp(&dc, port).is_ok() {
                "reachable"
            } else {
                "not_assessed"
            };
            result.services.insert(name.into(), status.into());
        }
        for (service, port) in [("ldap", 389), ("global_catalog", 3268)] {
            if result
                .services
                .get(service)
                .is_some_and(|s| s == "reachable")
                && let Ok(root) = t.root_dse_at(&dc, port)
                && root.code == 0
                && root.complete
                && root.entries.len() == 1
            {
                apply_root(&mut result, &root, &format!("TCP/{port}"));
                break;
            }
        }
        if dc.hostname.is_empty()
            && let Some(name) = result
                .root_dse
                .get("dnshostname")
                .and_then(|v| v.first())
                .and_then(|name| crate::targets::valid_host(name.trim_end_matches('.')).ok())
                .filter(|name| {
                    name.parse::<IpAddr>().is_err()
                        && (scope.domains.is_empty() || in_domain(name, &scope.domains))
                })
        {
            dc.hostname = name.clone();
            result.hostname = name.clone();
            result.services.insert(
                "tls_name_source".into(),
                "RootDSE hint; connection stays pinned to approved IP".into(),
            );
        }
        let verified = if started.elapsed() < deadline {
            t.ldap(&dc, true, Query::RootDse, "", "", "").and_then(|s| {
                if s.code == 0 && s.complete && s.entries.len() == 1 {
                    Ok(s)
                } else {
                    Err("LDAPS RootDSE search was denied or incomplete".into())
                }
            })
        } else {
            Err("AD assessment time budget exhausted".into())
        };
        result.services.insert(
            "ldaps_verified".into(),
            if verified.is_ok() {
                "verified_tls"
            } else {
                "not_assessed"
            }
            .into(),
        );
        let mut secure_ready = verified.is_ok();
        if let Ok(root) = &verified {
            apply_root(&mut result, root, "verified TLS TCP/636");
            result
                .services
                .insert("authentication_transport".into(), "ldaps".into());
        } else {
            result
                .services
                .insert("ldaps_error".into(), verified.as_ref().unwrap_err().clone());
            finding(
                &mut report,
                &result,
                "ldaps",
                "Verified LDAPS was not established",
                ("not_assessed", "info"),
                format!(
                    "{}. Check service availability and the configured CA trust; no credentials were sent on this failed connection.",
                    verified.as_ref().unwrap_err()
                ),
                "controller".into(),
            );
        }
        if !secure_ready && started.elapsed() < deadline {
            match t.start_tls_root(&dc) {
                Ok(root) if root.code == 0 && root.complete && root.entries.len() == 1 => {
                    apply_root(&mut result, &root, "verified StartTLS TCP/389");
                    result
                        .services
                        .insert("starttls_verified".into(), "verified_tls".into());
                    result
                        .services
                        .insert("authentication_transport".into(), "starttls".into());
                    secure_ready = true;
                }
                response => {
                    let reason = response
                        .err()
                        .unwrap_or_else(|| "StartTLS RootDSE was denied or incomplete".into());
                    result
                        .services
                        .insert("starttls_verified".into(), "not_assessed".into());
                    result.services.insert("starttls_error".into(), reason);
                }
            }
        }
        if result.root_dse.is_empty()
            && result
                .services
                .get("global_catalog_tls")
                .is_some_and(|s| s == "reachable")
        {
            if let Ok(root) = t.root_dse_at(&dc, 3269)
                && root.code == 0
                && root.complete
                && root.entries.len() == 1
            {
                apply_root(&mut result, &root, "verified TLS TCP/3269");
                result
                    .services
                    .insert("gc_ldaps_verified".into(), "verified_tls".into());
            } else {
                result
                    .services
                    .insert("gc_ldaps_verified".into(), "not_assessed".into());
            }
        }
        if result.root_dse.is_empty() {
            incomplete(
                &mut report,
                &result,
                "root_dse",
                "RootDSE was not readable on LDAP, verified LDAPS or Global Catalog endpoints",
            );
        }
        if result.hostname.is_empty()
            && let Some(name) = result
                .root_dse
                .get("dnshostname")
                .and_then(|values| values.first())
                .and_then(|name| crate::targets::valid_host(name.trim_end_matches('.')).ok())
                .filter(|name| {
                    name.parse::<IpAddr>().is_err()
                        && (scope.domains.is_empty() || in_domain(name, &scope.domains))
                })
        {
            result.hostname = name;
        }
        incomplete(
            &mut report,
            &result,
            "ldap_signing",
            "RootDSE/port reachability does not prove LDAP signing enforcement. Effective DC policy or authorized server audit evidence is required; unsigned credential binds were not attempted.",
        );
        incomplete(
            &mut report,
            &result,
            "ldap_channel_binding",
            "Channel binding enforcement requires effective DC policy or authorized server audit evidence; a successful TLS handshake is insufficient.",
        );
        if !connection_only && started.elapsed() < deadline {
            match t.smb_signing(&dc) {
                Ok(true) => {
                    result
                        .services
                        .insert("smb_signing".into(), "required".into());
                }
                Ok(false) => {
                    result
                        .services
                        .insert("smb_signing".into(), "not_required".into());
                    finding(&mut report, &result, "smb_signing", "SMB signing is not required",
                        ("confirmed_misconfiguration", "medium"),
                        "SMB2 NEGOTIATE securityMode signing-required bit is unset; no SMB login was sent".into(), "controller".into());
                }
                Err(_) => {
                    result
                        .services
                        .insert("smb_signing".into(), "not_assessed".into());
                    incomplete(
                        &mut report,
                        &result,
                        "smb_signing",
                        "SMB2 negotiation was not available or was invalid",
                    );
                }
            }
        }
        let capabilities = result.root_dse.get("supportedcapabilities");
        result.directory_type = if capabilities
            .is_some_and(|v| v.iter().any(|c| c == "1.2.840.113556.1.4.800"))
        {
            "active_directory"
        } else if capabilities.is_some_and(|v| v.iter().any(|c| c == "1.2.840.113556.1.4.1851")) {
            "active_directory_lds"
        } else {
            "ldap_unconfirmed"
        }
        .into();
        if result.directory_type == "active_directory"
            && !result.domain.is_empty()
            && !report.domains.contains(&result.domain)
        {
            report.domains.push(result.domain.clone());
        }
        let base = result
            .root_dse
            .get("defaultnamingcontext")
            .and_then(|v| v.first())
            .cloned();
        let legacy = r.allow_ntlm_fallback
            && !r.controllers.is_empty()
            && r.controllers
                .iter()
                .any(|controller| controller.address == dc.address)
            && r.ca_certificate.is_empty()
            && !secure_ready
            && result.services.get("ldaps_error").is_some_and(|error| {
                matches!(
                    error.as_str(),
                    "AD service connection refused"
                        | "TLS handshake failed or timed out before directory authentication"
                )
            })
            && result
                .services
                .get("starttls_error")
                .is_some_and(|error| error.contains("(LDAP result 52)"));
        let unavailable = if r.username.is_empty() {
            Some((
                "discovery_only",
                "Discovery completed without credentials; supply an authorized directory read account for this control",
            ))
        } else if result.directory_type != "active_directory" {
            Some((
                "directory_unconfirmed",
                "AD DS capability was not confirmed by RootDSE",
            ))
        } else if !scope.domains.is_empty() && !in_domain(&result.domain, &scope.domains) {
            Some((
                "outside_domain_scope",
                "RootDSE naming context is outside authorized domains",
            ))
        } else if !secure_ready && !legacy {
            Some((
                "tls_required",
                "Verified LDAPS and StartTLS are unavailable; configure a trusted DC certificate before credentialed assessment",
            ))
        } else if base.is_none() || result.domain.is_empty() {
            Some((
                "context_unavailable",
                "The default directory naming context was not readable",
            ))
        } else {
            None
        };
        let username = if legacy && unavailable.is_none() && !r.username.contains(['\\', '=']) {
            let (user, domain) = r
                .username
                .split_once('@')
                .unwrap_or((&r.username, &result.domain));
            format!(
                "{}\\{user}",
                domain
                    .split('.')
                    .next()
                    .unwrap_or(domain)
                    .to_ascii_uppercase()
            )
        } else if unavailable.is_none() && !r.username.contains(['@', '\\', '=']) {
            format!("{}@{}", r.username, result.domain)
        } else {
            r.username.clone()
        };
        if legacy && unavailable.is_none() && !username.contains('\\') {
            return Err("LDAP/NTLM needs DOMAIN\\username or a short user name".into());
        }
        if legacy && unavailable.is_none() {
            result.services.insert(
                "authentication_transport".into(),
                "ldap_ntlm_without_tls".into(),
            );
        }
        if connection_only {
            let status = if let Some((status, _)) = unavailable {
                status
            } else {
                let test = if legacy {
                    t.ntlm_ldap(&dc, Query::RootDse, "", &username, &r.password)
                } else {
                    t.secure_ldap(&dc, Query::RootDse, "", &username, &r.password)
                };
                match test {
                    Ok(search)
                        if search.code == 0 && search.complete && search.entries.len() == 1 =>
                    {
                        "bind_verified"
                    }
                    Ok(_) => "bind_query_incomplete",
                    Err(error) => {
                        result.services.insert("bind_error".into(), error);
                        "bind_failed"
                    }
                }
            };
            result
                .services
                .insert("directory_access".into(), status.into());
            report.controllers.push(result);
            continue;
        }
        let inventory = if r.directory_inventory || r.named_inventory {
            &INVENTORY_QUERIES[..]
        } else {
            &[]
        };
        let mut queries: VecDeque<_> = QUERIES
            .into_iter()
            .chain(inventory.iter().copied())
            .map(|query| {
                if r.named_inventory {
                    query.named_variant()
                } else {
                    query
                }
            })
            .collect();
        if r.named_inventory {
            result.named_inventory = Some(NamedInventory::default());
            result
                .checks
                .insert("DomainAdmins".into(), "not_assessed".into());
            result
                .checks
                .insert("EnterpriseAdmins".into(), "not_assessed".into());
        }
        while let Some(query) = queries.pop_front() {
            checkpoint("AD directory queries", report.controllers.len())?;
            let check = query.coverage_key();
            result.checks.insert(check.clone(), "not_assessed".into());
            if started.elapsed() >= deadline {
                report.truncated = true;
                incomplete(
                    &mut report,
                    &result,
                    &check,
                    "Overall assessment time budget exhausted",
                );
                continue;
            }
            if let Some((_, reason)) = unavailable {
                incomplete(&mut report, &result, &check, reason);
                continue;
            }
            let search = if legacy {
                t.ntlm_ldap(&dc, query, base.as_deref().unwrap(), &username, &r.password)
            } else {
                t.secure_ldap(&dc, query, base.as_deref().unwrap(), &username, &r.password)
            };
            match search {
                Ok(search) => {
                    if matches!(query, Query::Policy) {
                        result.password_policy = PasswordPolicy::from_search(&search);
                        if r.named_inventory {
                            if let Some(sid) = admin_group_sid(&search, 512) {
                                queries.push_back(Query::DomainAdmins(sid));
                                if !result.forest.is_empty()
                                    && result.forest.eq_ignore_ascii_case(&result.domain)
                                {
                                    if let Some(enterprise_sid) = admin_group_sid(&search, 519) {
                                        queries.push_back(Query::EnterpriseAdmins(enterprise_sid));
                                    }
                                } else {
                                    incomplete(
                                        &mut report,
                                        &result,
                                        "EnterpriseAdmins",
                                        "Assess a controller for the forest root domain to read Enterprise Admins membership",
                                    );
                                }
                            } else {
                                incomplete(
                                    &mut report,
                                    &result,
                                    "DomainAdmins",
                                    "The domain object SID was unavailable; the Domain Admins group could not be identified",
                                );
                            }
                        }
                    }
                    if query.is_inventory() && (search.code == 0 || !search.entries.is_empty()) {
                        collect_inventory_metrics(&mut result, query, &search, report.created_at);
                    }
                    if let Some(inventory) = &mut result.named_inventory {
                        record_named_inventory(inventory, query, &search);
                    }
                    let group_complete = match query {
                        Query::DomainAdmins(_) => result
                            .named_inventory
                            .as_ref()
                            .and_then(|inventory| inventory.domain_admins.as_ref())
                            .is_some_and(|group| group.complete),
                        Query::EnterpriseAdmins(_) => result
                            .named_inventory
                            .as_ref()
                            .and_then(|inventory| inventory.enterprise_admins.as_ref())
                            .is_some_and(|group| group.complete),
                        _ => true,
                    };
                    result
                        .coverage
                        .insert(check.clone(), search.coverage.clone());
                    result.checks.insert(
                        check,
                        if search.complete && search.code == 0 && group_complete {
                            "search_completed"
                        } else {
                            "search_incomplete"
                        }
                        .into(),
                    );
                    evaluate(&mut report, &result, query, &search);
                }
                Err(error) => {
                    result
                        .services
                        .entry("directory_query_error".into())
                        .or_insert(error);
                    incomplete(
                        &mut report,
                        &result,
                        &check,
                        "Read-only LDAP query failed or access was denied; no object values are retained",
                    );
                }
            }
        }
        let directory_access = if let Some((status, _)) = unavailable {
            status
        } else if result
            .checks
            .values()
            .all(|status| status == "search_completed")
        {
            "queries_completed"
        } else if result.coverage.is_empty() {
            "queries_unavailable"
        } else {
            "queries_partial"
        };
        result
            .services
            .insert("directory_access".into(), directory_access.into());
        if result
            .services
            .get("kerberos_tcp")
            .is_none_or(|v| v != "reachable")
        {
            incomplete(
                &mut report,
                &result,
                "kerberos",
                "TCP port 88 was not reachable; UDP/KDC functionality was not tested",
            );
        }
        if r.healthcheck {
            let directory_ready = unavailable.is_none()
                && result.directory_type == "active_directory"
                && base.is_some();
            if !directory_ready {
                let reason = unavailable
                    .map(|(_, reason)| reason)
                    .unwrap_or("An authenticated AD DS directory context is required");
                for spec in crate::ad_healthcheck::SEARCHES {
                    result.coverage.entry(spec.key.into()).or_default();
                    result
                        .services
                        .entry(format!("healthcheck_{}", spec.key))
                        .or_insert_with(|| "not_assessed".into());
                }
                result
                    .services
                    .insert("healthcheck".into(), "not_assessed".into());
                incomplete(&mut report, &result, "healthcheck", reason);
            } else {
                let evidence = collect_healthcheck(
                    t,
                    &dc,
                    &mut result,
                    &r,
                    legacy,
                    &username,
                    started,
                    deadline,
                    &mut checkpoint,
                );
                let summary = crate::ad_healthcheck::evaluate(&evidence, report.created_at as i64);
                result
                    .services
                    .insert("healthcheck".into(), "evaluated".into());
                result.healthcheck = Some(summary);
            }
        }
        report.controllers.push(result);
    }
    if report.controllers.is_empty() {
        let placeholder = DcReport::default();
        incomplete(
            &mut report,
            &placeholder,
            "controllers",
            "No authorized DC was discovered or the time budget was exhausted",
        );
    }
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
fn collect_healthcheck(
    t: &mut impl Transport,
    dc: &Controller,
    result: &mut DcReport,
    r: &Request,
    legacy: bool,
    username: &str,
    started: Instant,
    deadline: Duration,
    checkpoint: &mut impl FnMut(&str, usize) -> Result<(), String>,
) -> crate::ad_healthcheck::Evidence {
    use crate::ad_healthcheck::{Evidence, NamingContexts, SEARCHES, SmbSigning};
    let value = |key: &str| {
        result
            .root_dse
            .get(key)
            .and_then(|values| values.first())
            .cloned()
    };
    let number = |key: &str| value(key).and_then(|value| value.parse::<u32>().ok());
    let domain = value("defaultnamingcontext").unwrap_or_default();
    let forest = value("rootdomainnamingcontext").filter(|value| !value.is_empty());
    let mut evidence = Evidence::new(
        dn_domain(&domain),
        forest
            .as_deref()
            .map(dn_domain)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| dn_domain(&domain)),
    );
    evidence.domain_functionality = number("domainfunctionality");
    evidence.forest_functionality = number("forestfunctionality");
    let naming = NamingContexts {
        domain,
        configuration: value("configurationnamingcontext").unwrap_or_default(),
        schema: value("schemanamingcontext").unwrap_or_default(),
        forest_domain: forest,
    };
    for (index, spec) in SEARCHES.iter().enumerate() {
        let Some(base) = spec.base.dn(&naming).filter(|base| !base.is_empty()) else {
            evidence.coverage.insert(spec.key, "not_applicable");
            result
                .services
                .insert(format!("healthcheck_{}", spec.key), "not_applicable".into());
            continue;
        };
        if started.elapsed() >= deadline {
            evidence.coverage.insert(spec.key, "budget_exhausted");
            result
                .services
                .insert(format!("healthcheck_{}", spec.key), "not_assessed".into());
            continue;
        }
        if checkpoint("AD healthcheck collection", index).is_err() {
            evidence.coverage.insert(spec.key, "cancelled");
            continue;
        }
        let Ok(index) = u16::try_from(index) else {
            break;
        };
        match t.healthcheck(dc, index, &base, username, &r.password, legacy) {
            Ok(search) => {
                let status = if search.complete && search.code == 0 {
                    "completed"
                } else {
                    "incomplete"
                };
                evidence.coverage.insert(spec.key, status);
                evidence.ingest(spec.key, &search);
                result
                    .coverage
                    .insert(spec.key.to_owned(), search.coverage.clone());
                result
                    .services
                    .insert(format!("healthcheck_{}", spec.key), status.into());
            }
            Err(error) => {
                evidence.coverage.insert(spec.key, "failed");
                result
                    .services
                    .insert(format!("healthcheck_{}", spec.key), "failed".into());
                result
                    .services
                    .entry(format!("healthcheck_{}_error", spec.key))
                    .or_insert(error);
            }
        }
    }
    let signing = match result.services.get("smb_signing").map(String::as_str) {
        Some("required") => SmbSigning::Required,
        Some("not_required") => SmbSigning::Enabled,
        _ => SmbSigning::NotAssessed,
    };
    evidence.smb_signing.insert("smb".into(), signing);
    if !evidence.users_truncated && !evidence.computers_truncated {
        evidence
            .coverage
            .entry("principal_limit")
            .or_insert("within_limit");
    }
    evidence
}

pub const MAX_FINDINGS: usize = 65536;
pub fn validate_reports(reports: &[Report]) -> Result<(), String> {
    if reports.len() > 10
        || reports.iter().any(|r| {
            r.controllers.len() > 4096
                || r.findings.len() > MAX_FINDINGS
                || r.controllers.iter().any(|dc| {
                    dc.healthcheck.as_ref().is_some_and(|summary| {
                        summary.rules.len() > 256
                            || summary.rules.iter().any(|rule| rule.details.len() > 32)
                    })
                })
                || r.controllers
                    .iter()
                    .filter_map(|dc| dc.named_inventory.as_ref())
                    .any(|inventory| {
                        inventory.users.len() > MAX_NAMED_USERS
                            || inventory.objects.len() > 4
                            || inventory
                                .objects
                                .values()
                                .any(|list| list.entries.len() > MAX_NAMED_USERS)
                            || inventory
                                .enterprise_admins
                                .as_ref()
                                .is_some_and(|group| group.direct_members.len() > MAX_ADMIN_MEMBERS)
                            || inventory
                                .domain_admins
                                .as_ref()
                                .is_some_and(|group| group.direct_members.len() > MAX_ADMIN_MEMBERS)
                    })
                || r.findings.iter().any(|f| {
                    ![
                        "not_assessed",
                        "risk_indicator",
                        "confirmed_misconfiguration",
                    ]
                    .contains(&f.status.as_str())
                        || !["info", "low", "medium", "high", "critical"]
                            .contains(&f.severity.as_str())
                })
        })
    {
        return Err("Invalid AD report bounds or classification".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Mock {
        outside: bool,
        denied: bool,
        gc_port: Option<u16>,
        starttls: bool,
        no_tls: bool,
        bind_names: Vec<String>,
        calls: Vec<String>,
    }
    fn entry(dn: &str, attrs: &[(&str, &str)]) -> Entry {
        Entry {
            dn: dn.into(),
            attrs: attrs
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), vec![v.as_bytes().to_vec()]))
                .collect(),
        }
    }
    impl Transport for Mock {
        fn srv(&mut self, _: IpAddr, name: &str) -> Result<Vec<Srv>, String> {
            self.calls.push(format!("srv:{name}"));
            Ok(vec![Srv {
                target: if self.outside {
                    "dc.other.test"
                } else {
                    "dc.example.test"
                }
                .into(),
                port: 389,
            }])
        }
        fn addresses(&mut self, _: IpAddr, name: &str) -> Result<Vec<IpAddr>, String> {
            self.calls.push(format!("resolve:{name}"));
            Ok(vec![
                "192.0.2.10".parse().unwrap(),
                "203.0.113.1".parse().unwrap(),
            ])
        }
        fn tcp(&mut self, dc: &Controller, port: u16) -> Result<(), String> {
            self.calls.push(format!("tcp:{}:{port}", dc.address));
            Ok(())
        }
        fn ldap(
            &mut self,
            dc: &Controller,
            secure: bool,
            q: Query,
            _: &str,
            username: &str,
            _: &str,
        ) -> Result<Search, String> {
            self.calls
                .push(format!("ldap:{}:{secure}:{q:?}", dc.address));
            if self.gc_port.is_some()
                || ((self.starttls || self.no_tls) && secure && matches!(q, Query::RootDse))
            {
                return Err("Standard LDAP/LDAPS unavailable in fixture".into());
            }
            if !username.is_empty() {
                self.bind_names.push(username.into());
            }
            let entries = match q {
                Query::RootDse => vec![entry(
                    "",
                    &[
                        ("defaultNamingContext", "DC=example,DC=test"),
                        ("rootDomainNamingContext", "DC=example,DC=test"),
                        ("supportedCapabilities", "1.2.840.113556.1.4.800"),
                    ],
                )],
                Query::NoPreauth => vec![entry(
                    "CN=secret-name,DC=example,DC=test",
                    &[("userAccountControl", "4194304")],
                )],
                Query::Policy => vec![entry(
                    "DC=example,DC=test",
                    &[
                        ("minPwdLength", "7"),
                        ("pwdHistoryLength", "0"),
                        ("lockoutThreshold", "0"),
                        ("maxPwdAge", "-864000000000"),
                        ("lockoutDuration", "0"),
                        ("minPwdAge", "-864000000000"),
                        ("lockOutObservationWindow", "-9000000000"),
                        ("pwdProperties", "16"),
                    ],
                )],
                Query::FineGrainedPolicy => vec![entry(
                    "CN=private-policy,DC=example,DC=test",
                    &[("msDS-PasswordComplexityEnabled", "FALSE")],
                )],
                Query::VisibleComputers => {
                    vec![
                        entry(
                            "CN=private-computer,DC=example,DC=test",
                            &[
                                ("userAccountControl", "2"),
                                ("lastLogonTimestamp", "125000000000000000"),
                            ],
                        ),
                        entry(
                            "CN=unreadable-computer,DC=example,DC=test",
                            &[("lastLogonTimestamp", "0")],
                        ),
                    ]
                }
                Query::VisibleGroups => vec![entry(
                    "CN=private-group,DC=example,DC=test",
                    &[("groupType", "-2147483646")],
                )],
                Query::VisibleGroupPolicies => vec![entry(
                    "CN=private-gpo,DC=example,DC=test",
                    &[("flags", "3")],
                )],
                Query::VisibleOrganizationalUnits => {
                    vec![entry("OU=private-unit,DC=example,DC=test", &[])]
                }
                _ => vec![],
            };
            Ok(Search {
                coverage: Coverage {
                    entries: entries.len(),
                    complete: !self.denied || matches!(q, Query::RootDse),
                    ..Default::default()
                },
                entries: if self.denied && !matches!(q, Query::RootDse) {
                    vec![]
                } else {
                    entries
                },
                code: if self.denied && !matches!(q, Query::RootDse) {
                    50
                } else {
                    0
                },
                complete: !self.denied || matches!(q, Query::RootDse),
            })
        }
        fn start_tls_root(&mut self, dc: &Controller) -> Result<Search, String> {
            if !self.starttls {
                return Err("StartTLS unavailable".into());
            }
            self.calls.push("starttls:verified".into());
            self.ldap(dc, false, Query::RootDse, "", "", "")
        }
        fn smb_signing(&mut self, _: &Controller) -> Result<bool, String> {
            Ok(false)
        }
        fn root_dse_at(&mut self, dc: &Controller, port: u16) -> Result<Search, String> {
            self.calls.push(format!("root:{port}"));
            if self.gc_port == Some(port) {
                return Ok(Search {
                    coverage: Coverage::default(),
                    code: 0,
                    complete: true,
                    entries: vec![entry(
                        "",
                        &[
                            ("defaultNamingContext", "DC=EXAMPLE,DC=TEST"),
                            ("rootDomainNamingContext", "DC=EXAMPLE,DC=TEST"),
                            ("supportedCapabilities", "1.2.840.113556.1.4.800"),
                            ("isGlobalCatalogReady", "TRUE"),
                            ("isSynchronized", "FALSE"),
                        ],
                    )],
                });
            }
            match port {
                389 | 636 => self.ldap(dc, port == 636, Query::RootDse, "", "", ""),
                _ => Err("GC unavailable in fixture".into()),
            }
        }
    }
    fn request() -> Request {
        Request {
            authorized: true,
            domains: vec!["example.test".into()],
            controllers: vec![],
            dns_server: Some("192.0.2.53".parse().unwrap()),
            allowed_networks: "192.0.2.0/24".into(),
            username: "audit@example.test".into(),
            password: "ephemeral-test-value".into(),
            ca_certificate: String::new(),
            directory_inventory: false,
            allow_ntlm_fallback: false,
            named_inventory: false,
            healthcheck: false,
        }
    }

    #[test]
    fn named_roster_is_bounded_and_rejects_a_foreign_admin_group_sid() {
        let user = entry(
            "CN=fixture,DC=example,DC=test",
            &[("sAMAccountName", "fixture"), ("userAccountControl", "2")],
        );
        let mut inventory = NamedInventory::default();
        record_named_inventory(
            &mut inventory,
            Query::NamedUsers,
            &Search {
                entries: vec![user; MAX_NAMED_USERS + 1],
                ..Default::default()
            },
        );
        assert_eq!(inventory.users.len(), MAX_NAMED_USERS);
        assert_eq!(inventory.omitted_users, 1);
        assert_eq!(inventory.users[0].enabled, Some(false));
        let computer = entry(
            "CN=Fixture PC,DC=example,DC=test",
            &[("name", "Fixture PC"), ("operatingSystem", "Fixture OS")],
        );
        record_named_inventory(
            &mut inventory,
            Query::NamedComputers,
            &Search {
                entries: vec![computer, Entry::default()],
                ..Default::default()
            },
        );
        let computers = &inventory.objects["VisibleComputers"];
        assert_eq!(computers.omitted, 1);
        assert_eq!(computers.entries[0].detail.as_deref(), Some("Fixture OS"));

        let domain_sid = [
            1, 4, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0,
        ];
        let mut domain = Entry::default();
        domain
            .attrs
            .insert("objectsid".into(), vec![domain_sid.to_vec()]);
        let group_sid = admin_group_sid(
            &Search {
                entries: vec![domain],
                complete: true,
                ..Default::default()
            },
            512,
        )
        .unwrap();
        assert_eq!(&group_sid[24..], &512u32.to_le_bytes());
        let mut group = entry(
            "CN=Reviewed group,DC=example,DC=test",
            &[("member", "CN=Fixture member,DC=example,DC=test")],
        );
        let mut foreign_sid = group_sid;
        foreign_sid[12] = 4;
        group
            .attrs
            .insert("objectsid".into(), vec![foreign_sid.to_vec()]);
        record_named_inventory(
            &mut inventory,
            Query::DomainAdmins(group_sid),
            &Search {
                entries: vec![group.clone()],
                complete: true,
                ..Default::default()
            },
        );
        assert!(inventory.domain_admins.is_none());
        group
            .attrs
            .insert("objectsid".into(), vec![group_sid.to_vec()]);
        record_named_inventory(
            &mut inventory,
            Query::DomainAdmins(group_sid),
            &Search {
                entries: vec![group],
                complete: true,
                ..Default::default()
            },
        );
        let membership = inventory.domain_admins.unwrap();
        assert!(membership.complete);
        assert_eq!(
            membership.direct_members,
            ["CN=Fixture member,DC=example,DC=test"]
        );
    }
    #[test]
    fn direct_domain_scope_and_short_username_do_not_require_dns_discovery() {
        let mut req = request();
        req.controllers.push(Controller {
            address: "192.0.2.10".parse().unwrap(),
            hostname: String::new(),
        });
        req.dns_server = None;
        req.username = "fixture-reader".into();
        req.directory_inventory = true;
        let mut transport = Mock::default();
        let report = assess(req, &mut transport).unwrap();
        let dc = &report.controllers[0];
        assert_eq!(dc.services["directory_access"], "queries_completed");
        assert!(!transport.bind_names.is_empty());
        assert!(
            transport
                .bind_names
                .iter()
                .all(|name| name == "fixture-reader@example.test")
        );
        assert!(!transport.calls.iter().any(|call| call.starts_with("srv:")));
    }

    #[test]
    fn connection_test_binds_without_inventory_queries() {
        let mut req = request();
        req.directory_inventory = true;
        let mut transport = Mock::default();
        let report = test_connection(req, &mut transport).unwrap();
        assert_eq!(
            report.controllers[0].services["directory_access"],
            "bind_verified"
        );
        assert!(report.controllers[0].checks.is_empty());
        assert!(report.controllers[0].inventory_metrics.is_empty());
        assert_eq!(transport.bind_names, ["audit@example.test"]);
        assert!(!transport.calls.iter().any(|call| call.ends_with(":Policy")));
    }

    #[test]
    fn tcp_and_root_dse_without_tls_never_enable_inventory() {
        let mut req = request();
        req.directory_inventory = true;
        let mut transport = Mock {
            no_tls: true,
            ..Default::default()
        };
        let report = assess(req, &mut transport).unwrap();
        let dc = &report.controllers[0];
        assert_eq!(dc.domain, "example.test");
        assert_eq!(dc.services["ldaps"], "reachable");
        assert_eq!(dc.services["directory_access"], "tls_required");
        assert_eq!(dc.checks["VisibleUsers"], "not_assessed");
        assert!(dc.coverage.is_empty());
        assert!(transport.bind_names.is_empty());
    }
    #[test]
    fn scope_blocks_names_before_resolution_and_addresses_before_connection() {
        let mut mock = Mock {
            outside: true,
            ..Default::default()
        };
        let report = assess(request(), &mut mock).unwrap();
        assert!(report.controllers.is_empty());
        assert!(
            !mock
                .calls
                .iter()
                .any(|c| c.starts_with("resolve:") || c.starts_with("tcp:"))
        );
        let mut mock = Mock::default();
        let report = assess(request(), &mut mock).unwrap();
        assert_eq!(report.controllers.len(), 1);
        assert!(!mock.calls.iter().any(|c| c.contains("203.0.113.1")));
    }
    #[test]
    fn malformed_or_unauthorized_scope_never_calls_transport() {
        for mode in 0..3 {
            let mut r = request();
            match mode {
                0 => r.authorized = false,
                1 => r.allowed_networks.clear(),
                _ => r.controllers.push(Controller {
                    address: "203.0.113.1".parse().unwrap(),
                    hostname: "dc.example.test".into(),
                }),
            }
            let mut m = Mock::default();
            assert!(assess(r, &mut m).is_err());
            assert!(m.calls.is_empty());
        }
    }
    #[test]
    fn reports_redact_directory_objects_and_never_persist_credentials() {
        let report = assess(request(), &mut Mock::default()).unwrap();
        let policy = report.controllers[0].password_policy.as_ref().unwrap();
        assert_eq!(policy.minimum_length, Some(7));
        assert_eq!(policy.lockout_threshold, Some(0));
        assert_eq!(policy.maximum_age_seconds, Some(86400));
        assert_eq!(policy.lockout_duration_seconds, Some(0));
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("secret-name"));
        assert!(!text.contains("ephemeral-test-value"));
        assert!(!text.contains("audit@example.test"));
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.check_id == "no_preauth" && f.status == "confirmed_misconfiguration")
        );
        assert!(
            report
                .findings
                .iter()
                .filter(|f| f.check_id == "ldap_signing" || f.check_id == "ldap_channel_binding")
                .all(|f| f.status == "not_assessed")
        );
    }
    #[test]
    fn denied_and_missing_attributes_do_not_create_account_findings() {
        let report = assess(
            request(),
            &mut Mock {
                denied: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(!report.findings.iter().any(|f| f.check_id == "no_preauth"));
        assert!(report.controllers[0].password_policy.is_none());
        let dc = DcReport::default();
        let mut report = Report::default();
        evaluate(
            &mut report,
            &dc,
            Query::NoPreauth,
            &Search {
                coverage: Coverage::default(),
                entries: vec![Entry::default()],
                code: 0,
                complete: true,
            },
        );
        assert!(report.findings.iter().all(|f| f.status == "not_assessed"));
    }
    #[test]
    fn optional_inventory_records_aggregate_counts_and_attribute_visibility() {
        let default = assess(request(), &mut Mock::default()).unwrap();
        assert!(
            !default.controllers[0]
                .coverage
                .contains_key("VisibleComputers")
        );
        let mut request = request();
        request.directory_inventory = true;
        let report = assess(request, &mut Mock::default()).unwrap();
        let dc = &report.controllers[0];
        assert_eq!(dc.coverage["VisibleComputers"].entries, 2);
        assert_eq!(dc.coverage["VisibleOrganizationalUnits"].entries, 1);
        assert_eq!(dc.coverage["VisibleUsers"].entries, 0);
        assert_eq!(dc.checks["VisibleUsers"], "search_completed");
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.check_id.starts_with("Visible"))
        );
        for key in [
            "disabled_computers",
            "inactive_computers_90d",
            "inactive_computers_180d",
            "security_groups",
            "disabled_group_policies",
        ] {
            let metric = &dc.inventory_metrics[key];
            assert_eq!((metric.matched, metric.readable), (1, 1), "{key}");
        }
        assert_eq!(dc.inventory_metrics["disabled_users"].readable, 0);
        let output = serde_json::to_string(&report).unwrap();
        for marker in [
            "private-computer",
            "private-group",
            "private-gpo",
            "private-unit",
            "private-policy",
        ] {
            assert!(!output.contains(marker));
        }
    }

    #[test]
    fn lifecycle_metrics_use_thresholds_and_readable_enabled_accounts() {
        let now = 1_700_000_000_u64;
        let filetime = |days: u64| {
            (FILETIME_UNIX_EPOCH + (now - days * 86_400) * FILETIME_TICKS_PER_SECOND).to_string()
        };
        let old_logon = filetime(180);
        let recent_logon = filetime(179);
        let old_password = filetime(365);
        let sample = [
            entry(
                "",
                &[
                    ("userAccountControl", "0"),
                    ("lastLogonTimestamp", &old_logon),
                    ("pwdLastSet", &old_password),
                ],
            ),
            entry(
                "",
                &[
                    ("userAccountControl", "0"),
                    ("lastLogonTimestamp", &recent_logon),
                    ("pwdLastSet", "0"),
                ],
            ),
            entry(
                "",
                &[
                    ("userAccountControl", "2"),
                    ("lastLogonTimestamp", &old_logon),
                    ("pwdLastSet", &old_password),
                ],
            ),
            entry(
                "",
                &[
                    ("lastLogonTimestamp", &old_logon),
                    ("pwdLastSet", &old_password),
                ],
            ),
        ];
        let mut dc = DcReport::default();
        collect_inventory_metrics(
            &mut dc,
            Query::VisibleUsers,
            &Search {
                entries: sample.into(),
                ..Default::default()
            },
            now,
        );
        let inactive = &dc.inventory_metrics["inactive_enabled_users_180d"];
        assert_eq!((inactive.matched, inactive.readable), (1, 2));
        let password = &dc.inventory_metrics["enabled_users_password_age_365d"];
        assert_eq!((password.matched, password.readable), (1, 1));
    }

    #[test]
    fn recorded_password_settings_and_findings_use_explicit_values() {
        let report = assess(request(), &mut Mock::default()).unwrap();
        let policy = report.controllers[0].password_policy.as_ref().unwrap();
        assert_eq!(policy.minimum_age_seconds, Some(86_400));
        assert_eq!(policy.lockout_window_seconds, Some(900));
        assert_eq!(policy.complexity_enabled, Some(false));
        assert_eq!(policy.reversible_encryption_enabled, Some(true));
        for check in [
            "password_complexity",
            "reversible_password_encryption",
            "fine_grained_policy_weak_settings",
        ] {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|finding| finding.check_id == check && finding.status != "not_assessed")
            );
        }
        assert_eq!(
            interval_seconds(
                &entry("", &[("duration", "-9223372036854775808")]),
                "duration"
            ),
            None
        );
    }
    #[test]
    fn verified_starttls_enables_directory_checks_after_ldaps_failure() {
        let mut m = Mock {
            starttls: true,
            ..Default::default()
        };
        let report = assess(request(), &mut m).unwrap();
        assert_eq!(
            report.controllers[0].services["authentication_transport"],
            "starttls"
        );
        assert_eq!(report.controllers[0].checks["Policy"], "search_completed");
        assert!(m.calls.iter().any(|c| c == "starttls:verified"));
    }
    #[test]
    fn exhausted_budget_never_calls_transport() {
        let mut m = Mock::default();
        let report = assess_with_budget(request(), &mut m, Duration::ZERO).unwrap();
        assert!(m.calls.is_empty());
        assert!(report.truncated);
        assert!(report.findings.iter().all(|f| f.status == "not_assessed"));
    }
    #[test]
    fn no_credentials_sends_only_rootdse_queries() {
        let mut r = request();
        r.username.clear();
        r.password.clear();
        let mut m = Mock::default();
        assess(r, &mut m).unwrap();
        assert!(
            m.calls
                .iter()
                .filter(|c| c.starts_with("ldap:"))
                .all(|c| c.ends_with("RootDse"))
        );
    }
    #[test]
    fn discovered_mixed_case_names_can_be_reused_and_duplicate_ips_are_assessed_once() {
        let mut r = request();
        r.domains = vec!["EXAMPLE.TEST.".into()];
        r.controllers = vec![
            Controller {
                address: "192.0.2.10".parse().unwrap(),
                hostname: "WIN-DC.Example.Test.".into(),
            };
            2
        ];
        let report = assess(r, &mut Mock::default()).unwrap();
        assert_eq!(report.controllers.len(), 1);
        assert_eq!(report.controllers[0].hostname, "win-dc.example.test");
        assert_eq!(dn_domain("Dc=EXAMPLE,dC=TEST"), "example.test");
        assert_eq!(report.domains, vec!["example.test"]);
        assert_eq!(report.controllers[0].checks["Policy"], "search_completed");
    }
    #[test]
    fn ip_discovery_records_domain_and_explicit_credential_coverage() {
        let mut r = request();
        r.domains.clear();
        r.controllers.push(Controller {
            address: "192.0.2.10".parse().unwrap(),
            hostname: String::new(),
        });
        r.username.clear();
        r.password.clear();
        let report = assess(r, &mut Mock::default()).unwrap();
        assert_eq!(report.domains, vec!["example.test"]);
        assert_eq!(report.controllers[0].checks["Policy"], "not_assessed");
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.check_id == "Policy" && f.evidence.contains("without credentials"))
        );
    }
    #[test]
    fn global_catalog_confirms_identity_without_enabling_credential_queries() {
        for port in [3268, 3269] {
            let mut mock = Mock {
                gc_port: Some(port),
                ..Default::default()
            };
            let report = assess(request(), &mut mock).unwrap();
            let dc = &report.controllers[0];
            assert_eq!(dc.directory_type, "active_directory");
            assert_eq!(dc.domain, "example.test");
            assert_eq!(dc.services["global_catalog_ready"], "true");
            assert_eq!(dc.services["directory_synchronized"], "false");
            assert!(dc.services["root_dse_source"].contains(&port.to_string()));
            assert_eq!(dc.services["ldaps_verified"], "not_assessed");
            assert_eq!(dc.services["smb_signing"], "not_required");
            assert!(dc.checks.values().all(|s| s == "not_assessed"));
            assert!(!report.findings.iter().any(|f| f.check_id == "root_dse"));
            assert!(
                mock.calls
                    .iter()
                    .filter(|c| c.starts_with("ldap:"))
                    .all(|c| c.ends_with("RootDse"))
            );
        }
    }

    #[test]
    fn healthcheck_evaluates_directory_rules_and_reports_out_of_scope_sources() {
        let mut req = request();
        req.controllers.push(Controller {
            address: "192.0.2.10".parse().unwrap(),
            hostname: String::new(),
        });
        req.dns_server = None;
        req.username = "fixture-reader".into();
        req.healthcheck = true;
        let mut transport = Mock::default();
        let report = assess(req, &mut transport).unwrap();
        let dc = &report.controllers[0];
        assert_eq!(dc.services["healthcheck"], "evaluated");
        let summary = dc.healthcheck.as_ref().unwrap();
        assert!(!summary.rules.is_empty());
        assert_eq!(summary.rules.len(), crate::ad_healthcheck::RULES.len());
        assert!(summary.assessed > 0);
        // Collection sources outside the read-only directory scope are never compliant.
        assert!(
            summary
                .rules
                .iter()
                .filter(|rule| rule.source == "gpo")
                .all(|rule| rule.status == "not_assessed")
        );
        assert!(
            summary
                .rules
                .iter()
                .filter(|rule| rule.source == "acl")
                .all(|rule| rule.status == "not_assessed")
        );
        assert!(
            summary
                .rules
                .iter()
                .any(|rule| rule.id == "S-JavaSchema" && rule.status == "not_assessed")
        );
    }

    #[test]
    fn healthcheck_without_credentials_is_not_assessed() {
        let mut req = request();
        req.controllers.push(Controller {
            address: "192.0.2.10".parse().unwrap(),
            hostname: String::new(),
        });
        req.dns_server = None;
        req.username = String::new();
        req.password = String::new();
        req.healthcheck = true;
        let mut transport = Mock::default();
        let report = assess(req, &mut transport).unwrap();
        let dc = &report.controllers[0];
        assert_eq!(dc.services["healthcheck"], "not_assessed");
        assert!(dc.healthcheck.is_none());
        assert!(
            report.findings.iter().any(
                |finding| finding.check_id == "healthcheck" && finding.status == "not_assessed"
            )
        );
    }
}
