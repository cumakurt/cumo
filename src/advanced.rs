// SPDX-License-Identifier: AGPL-3.0-only
//! Scoped datagram discovery. Silence is unknown, never evidence of an open port.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket},
    os::fd::FromRawFd,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Options {
    pub tcp: bool,
    pub web_scanner: crate::web_scanner::Config,
    pub udp: bool,
    pub udp_ports: String,
    pub icmp_ping: bool,
    /// Confirm host liveness with multiple methods before full TCP port scanning.
    #[serde(default = "default_host_liveness")]
    pub host_liveness: bool,
    pub mdns: bool,
    pub upnp: bool,
    /// Directed unicast NetBIOS name/status query (UDP/137). Silence stays unknown.
    #[serde(default)]
    pub netbios: bool,
    /// Directed unicast LLMNR A query (UDP/5355). Silence stays unknown.
    #[serde(default)]
    pub llmnr: bool,
    pub os_fingerprinting: bool,
    pub trace_route: bool,
    #[serde(default = "default_trace_port")]
    pub trace_port: u16,
    #[serde(default = "default_trace_hops")]
    pub trace_hops: u8,
    pub local_neighbor: bool,
    pub arp_discovery: bool,
    pub extended_checks: bool,
    /// Optional selected protocol profile on nonstandard ports. Empty uses port applicability.
    pub discovery_profile: String,
    /// Explicit fixed read-only SAPControl calls.
    pub sap_control: bool,
    pub coap_resource: String,
    /// Explicit domain for pinned selected-peer DNS diagnostics; empty disables them.
    pub dns_zone: String,
    pub dns_record_types: Vec<String>,
    /// Explicit single directory object for anonymous base-scope metadata.
    pub ldap_search_base: String,
    /// Explicit read-only HTTP paths; 401/403 HEAD may gate one GET comparison.
    pub http_metadata_paths: Vec<String>,
    /// Explicit DNS names for root response comparisons on the selected web peer.
    pub http_virtual_hosts: Vec<String>,
    /// Explicit operator-controlled TCP echo destination for opt-in SOCKS CONNECT.
    pub socks_echo_target: String,
    /// One explicit user for credential-free SSH method/unsigned-key checks.
    pub ssh_userauth_username: String,
    pub ssh_userauth_public_key: String,
    pub ssh_userauth_hostkey: String,
    /// Explicit read-only MMS association/Identify on otherwise unclassified TCP102.
    pub mms_identify: bool,
    /// Opt in to advertised No User Authent AFP guest volume-name metadata only.
    pub afp_guest_inventory: bool,
    /// Explicit NRPE monitoring checks, without arguments or shell syntax.
    pub nrpe_checks: Vec<String>,
    /// Same-peer FTP passive data ports explicitly allowed for anonymous LIST.
    pub ftp_data_ports: Vec<u16>,
    /// Opt in to fixed read-only CICS CEMT inventory.
    pub cics_inventory: bool,
    /// Opt in to single-credential read-only NetBus inventory.
    pub netbus_inventory: bool,
    /// Two fixed empty/single-space authentication diagnostics, independently opted in.
    pub netbus_anonymous_check: bool,
    /// Exact operator-provided certificate/SPKI digests; no remote database fetch.
    pub known_tls_fingerprints: Vec<String>,
    pub dns_candidates: Vec<String>,
    pub dns_ipv6_scope: String,
    pub irc_guest_inventory: bool,
    pub irc_channels: Vec<String>,
    pub tftp_filenames: Vec<String>,
    pub tftp_transfer_ports: Vec<u16>,
    pub smb_inventory: bool,
    pub smb_server_inventory: bool,
    pub smb_account_inventory: bool,
    pub smb_service_inventory: bool,
    pub smb_registry_inventory: bool,
    pub profinet_cm_lookup: bool,
    pub ntp_monitor_inventory: bool,
    pub sip_user_candidates: Vec<String>,
    pub kerberos_realm: String,
    pub kerberos_user_candidates: Vec<String>,
    /// Explicit Oracle SID/service for TNS PreAuth user-existence advertisements.
    #[serde(default)]
    pub oracle_sid: String,
    /// Optional Oracle user candidates (at most eight); empty uses fixed synthetic probes only.
    #[serde(default)]
    pub oracle_user_candidates: Vec<String>,
    /// Explicit Domino username candidates (at most eight) for NRPC existence probes.
    #[serde(default)]
    pub domino_user_candidates: Vec<String>,
    pub http_readonly_vulnerability_checks: bool,
    /// Fixed-body PUT then best-effort DELETE on one explicit absolute path.
    #[serde(default)]
    pub http_put_probe: bool,
    /// Absolute path for the HTTP PUT probe (for example `/cumo_put_probe.txt`).
    #[serde(default)]
    pub http_put_path: String,
    /// WordPress REST and similar bounded HTTP mutation indicators.
    #[serde(default)]
    pub http_mutation_checks: bool,
    /// Explicit secret-extraction workflows (hash dumps, getpass, SNMP login/config pulls).
    #[serde(default)]
    pub secret_extraction: bool,
    /// Explicit remote-execution workflows; requires `execution_command` and one audit account.
    #[serde(default)]
    pub execution_checks: bool,
    /// Single operator-supplied command/atom for execution_checks (max 128 ASCII bytes).
    #[serde(default)]
    pub execution_command: String,
    /// Explicit disruption diagnostics (bounded Slowloris/overflow/MS12-020-class probes).
    #[serde(default)]
    pub disruption_checks: bool,
    /// Explicit intrusive mutation (DNS update, RFI/SQLi, DICOM, print, Puppet CSR, SIP spoof).
    #[serde(default)]
    pub intrusive_mutation: bool,
    /// Bounded fuzz-class diagnostics (form length, DNS malformed packet, DICOM store fuzz, PHP_SELF).
    #[serde(default)]
    pub fuzz_checks: bool,
    /// Bounded exploit-class indicators (single probes; pairs with execution_checks where RCE is required).
    #[serde(default)]
    pub exploit_checks: bool,
    /// One operator FQDN for DNS UPDATE + DELETE cleanup when intrusive_mutation is enabled.
    #[serde(default)]
    pub dns_update_name: String,
    /// Absolute path+query for the HTTP SQLi indicator; empty uses the fixed probe path.
    #[serde(default)]
    pub http_sql_injection_path: String,
    /// Explicit username/password brute workflows; requires audit credential policy.
    #[serde(default)]
    pub brute_force: bool,
    /// Optional Informix instance name for SQLI sessions (default nmap_probe).
    #[serde(default)]
    pub informix_instance: String,
    /// Optional Informix database name (default sysmaster).
    #[serde(default)]
    pub informix_database: String,
    /// Optional single SELECT for informix-query; empty uses fixed DBINFO metadata.
    #[serde(default)]
    pub informix_query: String,
    pub omp_target_inventory: bool,
    /// Explicit single-account Metasploit RPC version inventory on selected msgrpc endpoints.
    #[serde(default)]
    pub metasploit_info_inventory: bool,
    pub smb_share: String,
    pub smb_directory: String,
    /// Read-only TeamSpeak2 guest version session on selected UDP endpoints.
    pub teamspeak2_guest_inventory: bool,
    /// Opt-in local-link broadcast/multicast discovery; requires an explicit interface.
    #[serde(default)]
    pub local_broadcast_discovery: bool,
    /// Opt-in operator-supplied external provider queries (no implicit public APIs).
    #[serde(default)]
    pub external_service_queries: bool,
    /// Absolute http(s) URL template with `{ip}`, `{host}`, `{aux}` placeholders.
    #[serde(default)]
    pub external_service_endpoint: String,
    /// Provider API key; never retained in evidence or exports.
    #[serde(default)]
    pub external_service_api_key: String,
    /// Auxiliary parameters (map coordinates, SMTP users, DNS hints).
    #[serde(default)]
    pub external_service_aux: String,
    /// Wake-on-LAN target MAC; requires `local_broadcast_discovery`.
    #[serde(default)]
    pub wake_on_lan_mac: String,
    /// Optional IPv4 broadcast address for WoL (default global broadcast).
    #[serde(default)]
    pub wake_on_lan_broadcast: String,
    pub fid: bool,
    pub cdn_waf: bool,
    /// Skip common printer ports and deep assessment of printer-class devices.
    #[serde(default)]
    pub exclude_printers: bool,
    /// Optional PJL ready-display text for observe-set-restore on selected JetDirect peers; empty is read-only.
    #[serde(default)]
    pub pjl_ready_message: String,
}
fn default_trace_port() -> u16 {
    33434
}
fn default_trace_hops() -> u8 {
    16
}
fn default_host_liveness() -> bool {
    true
}
impl Default for Options {
    fn default() -> Self {
        Self {
            tcp: true,
            web_scanner: Default::default(),
            udp: false,
            udp_ports: "53,123,161".into(),
            icmp_ping: false,
            host_liveness: true,
            mdns: false,
            upnp: false,
            netbios: false,
            llmnr: false,
            os_fingerprinting: true,
            trace_route: false,
            trace_port: default_trace_port(),
            trace_hops: default_trace_hops(),
            local_neighbor: false,
            arp_discovery: false,
            // Read-only protocol depth is on by default so a normal scan actually
            // exercises the compiled native checks; the bounded mutation, secret,
            // execution, disruption, fuzz, exploit and brute-force classes stay
            // explicit opt-ins.
            extended_checks: true,
            discovery_profile: String::new(),
            sap_control: false,
            coap_resource: crate::native_coap::DEFAULT_RESOURCE.into(),
            dns_zone: String::new(),
            dns_record_types: Vec::new(),
            ldap_search_base: String::new(),
            http_metadata_paths: Vec::new(),
            http_virtual_hosts: Vec::new(),
            socks_echo_target: String::new(),
            ssh_userauth_username: String::new(),
            ssh_userauth_public_key: String::new(),
            ssh_userauth_hostkey: String::new(),
            mms_identify: false,
            afp_guest_inventory: false,
            nrpe_checks: Vec::new(),
            ftp_data_ports: Vec::new(),
            cics_inventory: false,
            netbus_inventory: false,
            netbus_anonymous_check: false,
            known_tls_fingerprints: Vec::new(),
            dns_candidates: Vec::new(),
            dns_ipv6_scope: String::new(),
            irc_guest_inventory: false,
            irc_channels: Vec::new(),
            tftp_filenames: Vec::new(),
            tftp_transfer_ports: Vec::new(),
            smb_inventory: false,
            smb_server_inventory: false,
            smb_account_inventory: false,
            smb_service_inventory: false,
            smb_registry_inventory: false,
            profinet_cm_lookup: false,
            ntp_monitor_inventory: false,
            sip_user_candidates: Vec::new(),
            kerberos_realm: String::new(),
            kerberos_user_candidates: Vec::new(),
            oracle_sid: String::new(),
            oracle_user_candidates: Vec::new(),
            domino_user_candidates: Vec::new(),
            http_readonly_vulnerability_checks: false,
            http_put_probe: false,
            http_put_path: String::new(),
            http_mutation_checks: false,
            secret_extraction: false,
            execution_checks: false,
            execution_command: String::new(),
            disruption_checks: false,
            intrusive_mutation: false,
            fuzz_checks: false,
            exploit_checks: false,
            dns_update_name: String::new(),
            http_sql_injection_path: String::new(),
            brute_force: false,
            informix_instance: String::new(),
            informix_database: String::new(),
            informix_query: String::new(),
            omp_target_inventory: false,
            metasploit_info_inventory: false,
            smb_share: String::new(),
            smb_directory: String::new(),
            teamspeak2_guest_inventory: false,
            local_broadcast_discovery: false,
            external_service_queries: false,
            external_service_endpoint: String::new(),
            external_service_api_key: String::new(),
            external_service_aux: String::new(),
            wake_on_lan_mac: String::new(),
            wake_on_lan_broadcast: String::new(),
            fid: true,
            cdn_waf: true,
            exclude_printers: false,
            pjl_ready_message: String::new(),
        }
    }
}
pub fn ports(options: &Options) -> Result<Vec<u16>, String> {
    let mut ports: BTreeSet<u16> = if options.udp {
        crate::model::parse_ports(&options.udp_ports)
            .map_err(|error| error.replace("TCP", "UDP"))?
            .into_iter()
            .collect()
    } else {
        BTreeSet::new()
    };
    if options.mdns {
        ports.insert(5353);
    }
    if options.upnp {
        ports.insert(1900);
    }
    if ports.len() > 128 {
        return Err("Select at most 128 UDP ports including mDNS/UPnP".into());
    }
    if options.exclude_printers {
        ports.retain(|port| !crate::net_policy::is_printer_port(*port));
    }
    Ok(ports.into_iter().collect())
}
/// Remove provider credentials from an operator-facing serialized options object.
/// Keep the live Options and persistence representation intact for running jobs.
pub(crate) fn redact_export_secrets(value: &mut serde_json::Value) {
    if let Some(secret) = value.get_mut("external_service_api_key") {
        *secret = serde_json::Value::String(String::new());
    }
}

fn validate_identity_candidates(candidates: &[String]) -> Result<(), String> {
    let mut unique = std::collections::BTreeSet::new();
    if candidates.len() > 8
        || candidates.iter().any(|name| {
            name.is_empty()
                || name.len() > 64
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                || !unique.insert(name)
        })
    {
        return Err("Account candidates require at most8 unique ASCII names of1..64 letters, digits, dot, underscore or hyphen".into());
    }
    Ok(())
}

pub fn validate(options: &Options) -> Result<(), String> {
    options.web_scanner.validate()?;
    if !options.web_scanner.sessions.is_empty() && options.udp {
        return Err("Scoped session discovery requires TCP only; disable UDP explicitly".into());
    }
    if options.web_scanner.enabled && !options.tcp {
        return Err("Native web scanning requires TCP discovery".into());
    }
    if ![
        "",
        "etcd",
        "prometheus",
        "exporter",
        "zookeeper",
        "opcua",
        "ignition",
        "rocketmq",
        "sapcontrol",
    ]
    .contains(&options.discovery_profile.as_str())
        || ((!options.discovery_profile.is_empty() || options.sap_control)
            && !options.extended_checks)
    {
        return Err(
            "Selected discovery profile requires extended checks and a supported protocol".into(),
        );
    }
    if options.dns_record_types.len() > 3
        || options
            .dns_record_types
            .iter()
            .any(|t| !["MX", "TXT", "CNAME"].contains(&t.as_str()))
        || options
            .dns_record_types
            .iter()
            .collect::<BTreeSet<_>>()
            .len()
            != options.dns_record_types.len()
        || (!options.dns_record_types.is_empty()
            && (!options.extended_checks || options.dns_zone.is_empty()))
    {
        return Err("DNS record inventory requires extended checks, an explicit zone and unique MX/TXT/CNAME types".into());
    }
    if (!options.discovery_profile.is_empty() || options.sap_control) && !options.tcp {
        return Err("Selected protocol profiles and SAPControl require TCP discovery".into());
    }
    if options.discovery_profile == "sapcontrol" && !options.sap_control {
        return Err("SAPControl profile requires the explicit read-only SAPControl option".into());
    }
    crate::native_known_keys::validate(&options.known_tls_fingerprints)?;
    crate::native_dns_candidates::validate_candidates(&options.dns_zone, &options.dns_candidates)?;
    crate::native_dns_candidates::validate_ipv6_scope(&options.dns_ipv6_scope)?;
    crate::native_irc_channels::validate(&options.irc_channels)?;
    crate::native_tftp_enum::validate(&options.tftp_filenames, &options.tftp_transfer_ports)?;
    if (!options.dns_candidates.is_empty()
        || !options.dns_ipv6_scope.is_empty()
        || options.irc_guest_inventory
        || !options.irc_channels.is_empty()
        || options.smb_inventory
        || options.smb_server_inventory
        || options.smb_account_inventory
        || options.smb_service_inventory
        || options.smb_registry_inventory
        || options.http_readonly_vulnerability_checks
        || options.http_put_probe
        || options.http_mutation_checks
        || options.secret_extraction
        || options.execution_checks
        || options.disruption_checks
        || options.fuzz_checks
        || options.exploit_checks
        || options.brute_force
        || options.omp_target_inventory
        || options.metasploit_info_inventory
        || options.external_service_queries)
        && (!options.tcp || !options.extended_checks)
    {
        return Err(
            "Configured DNS, IRC and SMB inventories require TCP and extended checks".into(),
        );
    }
    if options.intrusive_mutation && !options.extended_checks {
        return Err("Intrusive mutation requires extended checks".into());
    }
    if options.intrusive_mutation && !options.tcp && !options.udp {
        return Err("Intrusive mutation requires TCP and/or UDP discovery".into());
    }
    if options.fuzz_checks && !options.extended_checks {
        return Err("Fuzz checks require extended checks".into());
    }
    if options.fuzz_checks && !options.tcp && !options.udp {
        return Err("Fuzz checks require TCP and/or UDP discovery".into());
    }
    if options.exploit_checks && (!options.tcp || !options.extended_checks) {
        return Err("Exploit checks require TCP and extended checks".into());
    }
    if options.intrusive_mutation {
        crate::native_dns_update::validate_name(&options.dns_update_name)?;
        crate::native_http_sql_injection::validate_path(&options.http_sql_injection_path)?;
    } else if !options.dns_update_name.is_empty() {
        return Err("DNS update name requires intrusive mutation opt-in".into());
    } else if !options.http_sql_injection_path.is_empty() {
        return Err("HTTP SQL injection path requires intrusive mutation opt-in".into());
    }
    if options.http_put_probe {
        crate::native_http_put::validate_path(&options.http_put_path)?;
    } else if !options.http_put_path.is_empty() {
        return Err("HTTP PUT probe path requires explicit PUT probe opt-in".into());
    }
    if options.execution_checks {
        if options.execution_command.is_empty()
            || options.execution_command.len() > 128
            || !options
                .execution_command
                .bytes()
                .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            || options.execution_command.contains(['\r', '\n', '\0'])
        {
            return Err(
                "Execution checks require one explicit printable ASCII command of 1..128 bytes"
                    .into(),
            );
        }
    } else if !options.execution_command.is_empty() {
        return Err("Execution command requires explicit execution_checks opt-in".into());
    }
    if !options.informix_query.is_empty() {
        crate::native_informix_query::validate_query(&options.informix_query)?;
    }
    if (!options.informix_instance.is_empty()
        || !options.informix_database.is_empty()
        || !options.informix_query.is_empty())
        && (!options.tcp || !(options.extended_checks || options.secret_extraction))
    {
        return Err(
            "Informix query options require TCP and either extended checks or secret_extraction"
                .into(),
        );
    }
    for (label, value) in [
        ("Informix instance", options.informix_instance.as_str()),
        ("Informix database", options.informix_database.as_str()),
    ] {
        if !value.is_empty()
            && (value.len() > 64
                || value.chars().any(char::is_control)
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        {
            return Err(format!(
                "{label} must be at most 64 ASCII letters, digits, '.', '_' or '-'"
            ));
        }
    }
    if options.profinet_cm_lookup && (!options.udp || !options.extended_checks) {
        return Err("PROFINET CM lookup requires UDP and extended checks".into());
    }
    validate_identity_candidates(&options.sip_user_candidates)?;
    validate_identity_candidates(&options.kerberos_user_candidates)?;
    crate::native_oracle_enum_users::validate_candidates(&options.oracle_user_candidates)?;
    crate::native_domino_enum_users::validate_candidates(&options.domino_user_candidates)?;
    if !options.oracle_sid.is_empty() {
        crate::native_oracle_enum_users::validate_sid(&options.oracle_sid)?;
    }
    if (options.ntp_monitor_inventory || !options.sip_user_candidates.is_empty())
        && (!options.udp || !options.extended_checks)
    {
        return Err(
            "NTP monitor and SIP candidate inventories require UDP and extended checks".into(),
        );
    }
    if !options.kerberos_realm.is_empty() || !options.kerberos_user_candidates.is_empty() {
        if !options.tcp || !options.extended_checks || options.kerberos_user_candidates.is_empty() {
            return Err("Kerberos candidate inventory requires TCP, extended checks, a realm and candidate users".into());
        }
        let realm = &options.kerberos_realm;
        if realm.is_empty()
            || realm.len() > 253
            || realm.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
            })
        {
            return Err("Kerberos realm must contain explicit ASCII domain labels".into());
        }
    }
    if (!options.oracle_sid.is_empty() || !options.oracle_user_candidates.is_empty())
        && (!options.tcp || !options.extended_checks || options.oracle_sid.is_empty())
    {
        return Err(
            "Oracle user-existence inventory requires TCP, extended checks and an explicit SID/service"
                .into(),
        );
    }
    if !options.domino_user_candidates.is_empty() && (!options.tcp || !options.extended_checks) {
        return Err("Domino user-existence inventory requires TCP and extended checks".into());
    }
    if !options.irc_channels.is_empty() && !options.irc_guest_inventory {
        return Err("IRC channel inventory requires explicit guest-session opt-in".into());
    }
    if !options.tftp_filenames.is_empty() && (!options.udp || !options.extended_checks) {
        return Err("TFTP filename inventory requires UDP and extended checks".into());
    }
    if !options.tftp_transfer_ports.is_empty() && options.tftp_filenames.is_empty() {
        return Err("TFTP transfer ports require explicit filename inventory".into());
    }
    if options.exclude_printers
        && options
            .tftp_transfer_ports
            .iter()
            .any(|port| crate::net_policy::is_printer_port(*port))
    {
        return Err("TFTP transfer ports include an excluded printer port".into());
    }
    if (!options.smb_share.is_empty() || !options.smb_directory.is_empty())
        && (!options.smb_inventory
            || !crate::native_smb_inventory::valid_scope(
                &options.smb_share,
                &options.smb_directory,
            ))
    {
        return Err("SMB directory inventory requires opt-in and one explicit share with a relative directory path".into());
    }
    if options.nrpe_checks.len() > 16
        || options.nrpe_checks.iter().any(|name| {
            name.is_empty()
                || name.len() > 64
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        })
    {
        return Err("NRPE checks require at most 16 explicit alphanumeric/underscore names without arguments".into());
    }
    if options.ftp_data_ports.len() > 64
        || options.ftp_data_ports.contains(&0)
        || options
            .ftp_data_ports
            .iter()
            .copied()
            .collect::<BTreeSet<_>>()
            .len()
            != options.ftp_data_ports.len()
    {
        return Err("FTP data ports require at most 64 distinct nonzero ports".into());
    }
    if options.exclude_printers
        && options
            .ftp_data_ports
            .iter()
            .any(|port| crate::net_policy::is_printer_port(*port))
    {
        return Err("FTP data ports include an excluded printer port".into());
    }
    if (!options.nrpe_checks.is_empty()
        || !options.ftp_data_ports.is_empty()
        || options.cics_inventory
        || options.netbus_inventory
        || options.netbus_anonymous_check)
        && (!options.extended_checks || !options.tcp)
    {
        return Err("Configured protocol inventory requires TCP and extended checks".into());
    }
    if options.teamspeak2_guest_inventory && (!options.extended_checks || !options.udp) {
        return Err("TeamSpeak2 guest inventory requires UDP and extended checks".into());
    }
    crate::native_coap::validate_resource(&options.coap_resource)?;
    if options.afp_guest_inventory && (!options.extended_checks || !options.tcp) {
        return Err("AFP guest inventory requires extended checks and TCP discovery".into());
    }
    crate::native_dns_zone::validate_zone(&options.dns_zone)?;
    crate::native_ldap_search::validate_base(&options.ldap_search_base)?;
    crate::native_http_resources::validate_paths(&options.http_metadata_paths)?;
    crate::native_http_vhosts::validate(&options.http_virtual_hosts)?;
    crate::native_socks_echo::validate(&options.socks_echo_target)?;
    crate::native_pjl_ready_message::validate_message(&options.pjl_ready_message)?;
    crate::native_ssh_userauth::validate(
        &options.ssh_userauth_username,
        &options.ssh_userauth_public_key,
        &options.ssh_userauth_hostkey,
    )?;
    if (!options.ssh_userauth_username.is_empty() || options.mms_identify)
        && (!options.tcp || !options.extended_checks)
    {
        return Err(
            "Explicit SSH user-method and MMS identity checks require TCP and extended checks"
                .into(),
        );
    }
    if !options.socks_echo_target.is_empty() && (!options.tcp || !options.extended_checks) {
        return Err("Controlled SOCKS echo assessment requires TCP and extended checks".into());
    }
    if !options.pjl_ready_message.is_empty() && (!options.tcp || !options.extended_checks) {
        return Err("PJL ready message mutation requires TCP and extended checks".into());
    }
    if !options.http_virtual_hosts.is_empty() && (!options.tcp || !options.extended_checks) {
        return Err(
            "Explicit HTTP virtual-host comparisons require TCP and extended checks".into(),
        );
    }
    if !options.http_metadata_paths.is_empty() && (!options.tcp || !options.extended_checks) {
        return Err("Explicit HTTP resource metadata requires TCP and extended checks".into());
    }
    if !options.ldap_search_base.is_empty() && (!options.tcp || !options.extended_checks) {
        return Err("Explicit LDAP object metadata requires TCP and extended checks".into());
    }
    let udp_records =
        options.udp && ports(options)?.contains(&53) && !options.dns_record_types.is_empty();
    if !(options.tcp || options.dns_zone.is_empty() || udp_records) {
        return Err(
            "Explicit DNS zone diagnostics require TCP discovery or selected UDP record inventory"
                .into(),
        );
    }
    if !options.extended_checks && !options.dns_zone.is_empty() {
        return Err("Explicit DNS zone diagnostics require extended native checks".into());
    }
    if !options.extended_checks && options.coap_resource != crate::native_coap::DEFAULT_RESOURCE {
        return Err("Enable extended checks for a custom CoAP resource".into());
    }
    if options.trace_port == 0 || !(1..=32).contains(&options.trace_hops) {
        return Err("Path probing requires a nonzero UDP port and 1–32 hops".into());
    }
    if options.udp_ports.len() > 1024 {
        return Err("UDP port expression exceeds 1024 bytes".into());
    }
    if options.local_broadcast_discovery && !options.extended_checks {
        return Err("Local broadcast discovery requires extended native checks".into());
    }
    if options.external_service_queries && !options.extended_checks {
        return Err("External service queries require extended native checks".into());
    }
    if options.external_service_queries && options.external_service_endpoint.len() > 2048 {
        return Err("External service endpoint template exceeds 2048 bytes".into());
    }
    if options.external_service_api_key.len() > 512
        || options
            .external_service_api_key
            .bytes()
            .any(|byte| byte.is_ascii_control())
    {
        return Err("External service API key exceeds 512 printable bytes".into());
    }
    if options.external_service_aux.len() > 1024 {
        return Err("External service aux parameters exceed 1024 bytes".into());
    }
    if !options.wake_on_lan_mac.is_empty() {
        let hex: String = options
            .wake_on_lan_mac
            .chars()
            .filter(|ch| ch.is_ascii_hexdigit())
            .collect();
        if hex.len() != 12 {
            return Err(
                "Wake-on-LAN MAC requires six octets in xx:xx:xx:xx:xx:xx or xx-xx-xx-xx-xx-xx form"
                    .into(),
            );
        }
        if !options.local_broadcast_discovery {
            return Err("Wake-on-LAN requires local broadcast discovery opt-in".into());
        }
    }
    if !options.wake_on_lan_broadcast.is_empty() {
        options
            .wake_on_lan_broadcast
            .parse::<std::net::Ipv4Addr>()
            .map_err(|_| "Wake-on-LAN broadcast must be a literal IPv4 address")?;
    }
    if !options.tcp
        && !options.icmp_ping
        && !options.netbios
        && !options.llmnr
        && !options.trace_route
        && !options.local_neighbor
        && !options.arp_discovery
        && !options.local_broadcast_discovery
        && ports(options)?.is_empty()
    {
        if options.exclude_printers && options.udp {
            return Err("All selected UDP ports were excluded by printer policy; select another port or discovery method".into());
        }
        return Err(
            "Enable TCP, UDP, ICMP, mDNS, UPnP, NetBIOS, LLMNR or local broadcast discovery".into(),
        );
    }
    let selected = ports(options)?;
    if selected.len()
        + usize::from(options.netbios && !selected.contains(&137))
        + usize::from(options.llmnr && !selected.contains(&5355))
        > 128
    {
        return Err("Select at most 128 total UDP and directed name-service ports".into());
    }
    Ok(())
}
pub fn probe_count(options: &Options) -> usize {
    ports(options).map_or(0, |p| p.len())
        + usize::from(options.icmp_ping)
        + usize::from(options.local_broadcast_discovery)
        + usize::from(options.netbios)
        + usize::from(options.llmnr)
        + if options.trace_route {
            usize::from(options.trace_hops)
        } else {
            0
        }
        + usize::from(options.local_neighbor)
        + usize::from(options.arp_discovery)
}

/// Maximum progress units reserved per host for the liveness gate.
pub fn liveness_probe_budget(options: &Options, tcp_ports: &[u16]) -> usize {
    if !options.host_liveness {
        return 0;
    }
    // First-pass ICMP + TCP probes. Retries can exceed this estimate; ARP is evidence-only.
    1 + liveness_tcp_ports(tcp_ports).len()
}

const LIVENESS_PREFERRED_PORTS: &[u16] = &[80, 443, 22, 445];
const LIVENESS_TCP_LIMIT: usize = 4;

/// Bounded ICMP echo attempts inside one liveness window.
///
/// A single datagram is enough on a wired LAN, but wireless links drop echo
/// replies and a lost reply becomes an honest yet avoidable `unconfirmed`.
/// Spacing a few sends across the same per-host timeout recovers most of them
/// without extending that timeout: every attempt still requires a correlated
/// echo reply for the exact nonce, identifier and sequence, so additional sends
/// cannot confirm a host that never answered.
const ICMP_ECHO_ATTEMPTS: usize = 3;

/// Up to four TCP ports used for open-connect liveness probes.
/// Prefer common services, but reserve slots for other selected ports so hosts
/// that only listen on e.g. 8080/8443 are not starved when preferred ports are listed.
pub fn liveness_tcp_ports(selected: &[u16]) -> Vec<u16> {
    let other: Vec<u16> = selected
        .iter()
        .copied()
        .filter(|port| !LIVENESS_PREFERRED_PORTS.contains(port))
        .collect();
    let preferred_budget = if other.is_empty() {
        LIVENESS_TCP_LIMIT
    } else {
        LIVENESS_TCP_LIMIT.saturating_sub(other.len().min(2))
    };
    let mut chosen = Vec::new();
    for port in LIVENESS_PREFERRED_PORTS {
        if selected.contains(port) && !chosen.contains(port) {
            chosen.push(*port);
        }
        if chosen.len() == preferred_budget {
            break;
        }
    }
    for port in other {
        if !chosen.contains(&port) {
            chosen.push(port);
        }
        if chosen.len() == LIVENESS_TCP_LIMIT {
            return chosen;
        }
    }
    for port in LIVENESS_PREFERRED_PORTS {
        if selected.contains(port) && !chosen.contains(port) {
            chosen.push(*port);
        }
        if chosen.len() == LIVENESS_TCP_LIMIT {
            break;
        }
    }
    chosen
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Report {
    /// Host/link metadata is not an open transport service.
    pub host_checks: Vec<crate::protocol_checks::ResultRow>,
    pub identity_evidence: Vec<crate::native_metadata::Identity>,
    pub address: Option<String>,
    pub ping: Option<PingResult>,
    pub liveness: Option<LivenessReport>,
    pub udp: Vec<UdpObservation>,
    /// Network-stack estimate derived from validated TCP replies; never an exact OS claim.
    #[serde(default)]
    pub os_fingerprint: Option<OsFingerprint>,
    pub network_path: Option<crate::network_path::Report>,
    pub neighbor: Option<crate::neighbor_discovery::Observation>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(default)]
pub struct TcpStackObservation {
    pub ttl: u8,
    pub window_size: u16,
    pub dont_fragment: bool,
    pub tcp_options: Vec<String>,
    pub mss: Option<u16>,
    pub window_scale: Option<u8>,
    pub sack_permitted: bool,
    pub timestamp: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OsFingerprint {
    pub family: String,
    /// `low` or `moderate`; network-stack traits cannot prove the installed OS.
    pub confidence: String,
    pub observations: usize,
    pub evidence: Vec<String>,
    pub candidates: Vec<OsCandidate>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct OsCandidate {
    pub family: String,
    pub score: u8,
}

pub fn infer_os(observations: &[TcpStackObservation]) -> Option<OsFingerprint> {
    if observations.is_empty() {
        return None;
    }
    // Independent feature categories carry weight; repeated replies never multiply certainty.
    let signatures: BTreeSet<_> = observations
        .iter()
        .take(4096)
        .map(|o| (o.ttl, o.window_size, o.window_scale, o.timestamp))
        .collect();
    let distinct_observations = signatures.len();
    let mut scores = [0u8; 3];
    let mut evidence = BTreeSet::new();
    let mut categories = BTreeSet::new();
    let mut ttl_families = BTreeSet::new();
    for (ttl, window, scale, timestamp) in signatures {
        if ttl > 0 && ttl <= 64 {
            scores[0] = scores[0].max(2);
            ttl_families.insert(0);
            evidence.insert(format!(
                "Observed TTL {ttl}; initial TTL 64 is a hypothesis shared by several OS families"
            ));
        } else if ttl <= 128 && ttl > 0 {
            scores[1] = scores[1].max(2);
            ttl_families.insert(1);
            evidence.insert(format!(
                "Observed TTL {ttl}; initial TTL 128 is a Windows-like stack hypothesis"
            ));
        } else if ttl > 128 {
            scores[2] = scores[2].max(1);
            ttl_families.insert(2);
            evidence.insert(format!(
                "Observed TTL {ttl}; initial TTL 255 is an appliance/other-stack hypothesis"
            ));
        }
        if window == 64240 {
            categories.insert((1, 1));
            evidence.insert("Observed TCP window 64240".into());
        }
        if window == 5840 {
            categories.insert((0, 1));
            evidence.insert("Observed TCP window 5840".into());
        }
        if scale.is_some() && timestamp {
            categories.insert((0, 2));
            evidence.insert(
                "Observed window scaling and timestamps; this behavior is not OS-exclusive".into(),
            );
        }
    }
    for (family, _) in &categories {
        scores[*family] += 1;
    }
    let mut ranked: Vec<_> = [
        (0, "Linux-like TCP/IP stack"),
        (1, "Windows-like TCP/IP stack"),
        (2, "Network-device-like TCP/IP stack"),
    ]
    .into_iter()
    .map(|(index, family)| (scores[index], index, family))
    .filter(|(score, _, _)| *score > 0)
    .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0));
    let (top, index, family) = *ranked.first()?;
    let conflict = ttl_families.len() > 1 || ranked.get(1).is_some_and(|other| other.0 == top);
    Some(OsFingerprint {
        family: if conflict {
            "Conflicting network-stack traits"
        } else {
            family
        }
        .into(),
        confidence: if conflict {
            "conflicting"
        } else if distinct_observations >= 3
            && categories
                .iter()
                .filter(|(candidate, _)| *candidate == index)
                .count()
                >= 2
        {
            "moderate"
        } else {
            "low"
        }
        .into(),
        observations: observations.len().min(4096),
        evidence: evidence.into_iter().take(8).collect(),
        candidates: ranked
            .into_iter()
            .map(|(score, _, family)| OsCandidate {
                family: family.into(),
                score,
            })
            .collect(),
    })
}

#[cfg(test)]
mod os_fingerprint_tests {
    use super::*;

    #[test]
    fn os_estimates_need_positive_stack_traits_and_remain_cautious() {
        assert!(infer_os(&[]).is_none());
        let linux = TcpStackObservation {
            ttl: 61,
            window_size: 5840,
            window_scale: Some(7),
            timestamp: true,
            ..Default::default()
        };
        let estimate = infer_os(std::slice::from_ref(&linux)).unwrap();
        assert_eq!(estimate.family, "Linux-like TCP/IP stack");
        assert_eq!(estimate.confidence, "low");
        assert_eq!(estimate.observations, 1);

        let windows = TcpStackObservation {
            ttl: 125,
            window_size: 64240,
            ..Default::default()
        };
        assert_eq!(
            infer_os(&[windows]).unwrap().family,
            "Windows-like TCP/IP stack"
        );
        assert!(infer_os(&[TcpStackObservation::default()]).is_none());
    }
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LivenessReport {
    /// `alive` when any method confirmed the host; otherwise `unconfirmed`.
    pub outcome: String,
    pub icmp: Option<PingResult>,
    pub tcp: Option<PingResult>,
    pub arp: Option<PingResult>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PingResult {
    pub status: String,
    pub latency_ms: Option<f64>,
    pub evidence: String,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UdpObservation {
    pub port: u16,
    pub status: String,
    pub protocol: String,
    pub evidence: String,
    pub records: Vec<Record>,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Record {
    pub kind: String,
    pub name: String,
    pub value: String,
}
fn validate_ping(ping: &PingResult) -> bool {
    ping.evidence.len() <= 1024
        && ["responded", "unknown", "error", "unavailable"].contains(&ping.status.as_str())
        && ping.latency_ms.is_none_or(|n| n.is_finite() && n >= 0.0)
}

pub fn validate_report(report: &Report) -> Result<(), String> {
    if report
        .address
        .as_ref()
        .is_some_and(|a| a.parse::<IpAddr>().is_err())
        || !crate::protocol_checks::validate(&report.host_checks)
        || report.identity_evidence.len() > 16
        || report.identity_evidence.iter().any(|i| !i.valid())
        || report.udp.len() > 128
        || report.ping.as_ref().is_some_and(|p| !validate_ping(p))
        || report.liveness.as_ref().is_some_and(|liveness| {
            !["alive", "unconfirmed"].contains(&liveness.outcome.as_str())
                || liveness.icmp.as_ref().is_some_and(|p| !validate_ping(p))
                || liveness.tcp.as_ref().is_some_and(|p| !validate_ping(p))
                || liveness.arp.as_ref().is_some_and(|p| !validate_ping(p))
        })
        || report
            .neighbor
            .as_ref()
            .is_some_and(|neighbor| !crate::neighbor_discovery::valid(neighbor))
        || report
            .network_path
            .as_ref()
            .is_some_and(|path| !crate::network_path::valid(path))
        || report.os_fingerprint.as_ref().is_some_and(|fingerprint| {
            fingerprint.family.len() > 100
                || fingerprint.candidates.len() > 3
                || fingerprint
                    .candidates
                    .iter()
                    .any(|candidate| candidate.family.len() > 100 || candidate.score > 10)
                || !["low", "moderate", "conflicting"].contains(&fingerprint.confidence.as_str())
                || fingerprint.observations == 0
                || fingerprint.observations > 4096
                || fingerprint.evidence.len() > 8
                || fingerprint.evidence.iter().any(|item| item.len() > 160)
        })
        || report.udp.iter().any(|p| {
            p.port == 0
                || p.evidence.len() > 1024
                || p.protocol.len() > 80
                || !["responded", "unknown", "closed", "error"].contains(&p.status.as_str())
                || p.records.len() > 64
                || p.records
                    .iter()
                    .any(|r| r.name.len() > 512 || r.kind.len() > 40 || r.value.len() > 1024)
        })
    {
        return Err("Invalid advanced discovery evidence".into());
    }
    Ok(())
}

fn method_alive(result: &PingResult) -> bool {
    result.status == "responded"
}

/// Strict host liveness: correlated ICMP and TCP open-connect race concurrently.
/// Connection refused and ARP neighbor hints are recorded but never confirm alone.
/// Returns `(report, probes_consumed)` for progress accounting.
#[cfg(test)]
pub fn check_host(
    ip: IpAddr,
    tcp_ports: &[u16],
    timeout: Duration,
    allow_icmp: bool,
) -> (LivenessReport, usize) {
    check_host_on(ip, tcp_ports, timeout, allow_icmp, "")
}
pub fn check_host_on(
    ip: IpAddr,
    tcp_ports: &[u16],
    timeout: Duration,
    allow_icmp: bool,
    interface: &str,
) -> (LivenessReport, usize) {
    if !valid_liveness_target(ip) {
        return (LivenessReport { outcome: "unconfirmed".into(), icmp: None,
            tcp: Some(PingResult { status: "unavailable".into(), latency_ms: None,
                evidence: "Unspecified, multicast and broadcast addresses cannot identify a live unicast host".into() }), arp: None }, 0);
    }
    let ports = liveness_tcp_ports(tcp_ports);
    let (icmp, tcp, checked) = race_liveness(
        allow_icmp,
        &ports,
        &|active| ping_on_cancellable(ip, timeout, interface, active),
        &|port, active| {
            crate::net_policy::tcp_connect_cancellable(
                SocketAddr::new(ip, port),
                timeout,
                interface,
                active,
            )
            .map(drop)
        },
    );
    // Retries belong to the host scheduler, so a silent target does not pay
    // for a second serial echo before the first pass can advance.
    let confirmed = icmp.as_ref().is_some_and(method_alive) || method_alive(&tcp);
    (
        LivenessReport {
            outcome: if confirmed { "alive" } else { "unconfirmed" }.into(),
            icmp: icmp.or_else(|| {
                Some(PingResult {
                    status: "unavailable".into(),
                    latency_ms: None,
                    evidence: "ICMP liveness skipped by the enforced central network policy".into(),
                })
            }),
            tcp: Some(tcp),
            arp: (!confirmed).then(|| arp_evidence(ip)),
        },
        checked,
    )
}

fn valid_liveness_target(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip,IpAddr::V4(ip) if ip.is_broadcast())
}

/// Bounded race: a correlated echo or completed handshake cancels silent peers.
fn race_liveness(
    allow_icmp: bool,
    ports: &[u16],
    ping: &(impl Fn(&mut dyn FnMut() -> bool) -> PingResult + Sync),
    connect: &(impl Fn(u16, &mut dyn FnMut() -> bool) -> Result<(), String> + Sync),
) -> (Option<PingResult>, PingResult, usize) {
    let confirmed = AtomicBool::new(false);
    let pacing = crate::scan_runtime::live::current();
    let (icmp, results) = std::thread::scope(|scope| {
        let echo = allow_icmp.then(|| {
            scope.spawn(|| {
                let _pacing = crate::scan_runtime::live::enter(pacing.clone());
                let result = ping(&mut || !confirmed.load(Ordering::Acquire));
                if method_alive(&result) {
                    confirmed.store(true, Ordering::Release);
                }
                result
            })
        });
        let probes = ports
            .iter()
            .map(|port| {
                scope.spawn(|| {
                    let _pacing = crate::scan_runtime::live::enter(pacing.clone());
                    let started = Instant::now();
                    let result = connect(*port, &mut || !confirmed.load(Ordering::Acquire));
                    let latency = started.elapsed().as_secs_f64() * 1000.0;
                    if result.is_ok() {
                        confirmed.store(true, Ordering::Release);
                    }
                    (*port, result, latency)
                })
            })
            .collect::<Vec<_>>();
        (
            echo.map(|worker| worker.join().expect("liveness echo worker")),
            probes
                .into_iter()
                .map(|worker| worker.join().expect("liveness TCP worker"))
                .collect::<Vec<_>>(),
        )
    });
    let checked = usize::from(allow_icmp) + results.len();
    let tcp = if let Some((port, _, latency)) = results.iter().find(|(_, result, _)| result.is_ok())
    {
        PingResult {
            status: "responded".into(),
            latency_ms: Some(*latency),
            evidence: format!(
                "TCP connect to port {port} succeeded; open service confirms the host"
            ),
        }
    } else {
        PingResult {
            status: if ports.is_empty() {
                "unavailable"
            } else {
                "unknown"
            }
            .into(),
            latency_ms: None,
            evidence: format!(
                "No TCP handshake confirmed the host. Refused/reset responses and cancelled probes are inconclusive. {}",
                results
                    .iter()
                    .map(|(port, result, _)| format!("{port}: {}", result.as_ref().unwrap_err()))
                    .collect::<Vec<_>>()
                    .join("; ")
            ),
        }
    };
    (icmp, tcp, checked)
}

/// Only a completed TCP handshake confirms liveness. Refused/reset is inconclusive.
#[cfg(test)]
fn tcp_open_liveness(ip: IpAddr, ports: &[u16], timeout: Duration) -> (PingResult, usize) {
    tcp_open_liveness_on(ip, ports, timeout, "")
}
#[cfg(test)]
fn tcp_open_liveness_on(
    ip: IpAddr,
    ports: &[u16],
    timeout: Duration,
    interface: &str,
) -> (PingResult, usize) {
    let (_, result, checked) = race_liveness(false, ports, &|_| unreachable!(), &|port, active| {
        crate::net_policy::tcp_connect_cancellable(
            SocketAddr::new(ip, port),
            timeout,
            interface,
            active,
        )
        .map(drop)
    });
    (result, checked)
}

fn arp_evidence(ip: IpAddr) -> PingResult {
    let IpAddr::V4(v4) = ip else {
        return PingResult {
            status: "unavailable".into(),
            latency_ms: None,
            evidence: "ARP evidence applies only to IPv4 addresses".into(),
        };
    };
    arp_probe_ipv4(v4)
}

#[cfg(target_os = "linux")]
fn arp_probe_ipv4(ip: Ipv4Addr) -> PingResult {
    use std::fs;
    if let Ok(table) = fs::read_to_string("/proc/net/arp") {
        for line in table.lines().skip(1) {
            let mut parts = line.split_whitespace();
            let Some(address) = parts.next() else {
                continue;
            };
            let Some(hw) = parts.nth(2) else {
                continue;
            };
            if address == ip.to_string() && hw != "00:00:00:00:00:00" {
                // Observed only — stale STALE/DELAY rows must not confirm liveness alone.
                return PingResult {
                    status: "unknown".into(),
                    latency_ms: None,
                    evidence: format!(
                        "Kernel ARP table lists {ip} as {hw}; neighbor hints alone do not confirm liveness"
                    ),
                };
            }
        }
    }
    PingResult {
        status: "unavailable".into(),
        latency_ms: None,
        evidence: format!(
            "No ARP neighbor entry for {ip}; ARP is not used as a positive liveness confirmation"
        ),
    }
}

#[cfg(not(target_os = "linux"))]
fn arp_probe_ipv4(ip: Ipv4Addr) -> PingResult {
    PingResult {
        status: "unavailable".into(),
        latency_ms: None,
        evidence: format!("ARP evidence for {ip} is only collected on Linux"),
    }
}

static SEQUENCE: AtomicU64 = AtomicU64::new(1);
fn nonce() -> [u8; 8] {
    let n = SEQUENCE.fetch_add(1, Ordering::Relaxed) ^ (u64::from(std::process::id()) << 32);
    n.to_be_bytes()
}
fn dns_query(id: u16, mdns: bool) -> Vec<u8> {
    let mut p = vec![];
    p.extend(id.to_be_bytes());
    p.extend([0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    if mdns {
        for label in ["_services", "_dns-sd", "_udp", "local"] {
            p.push(label.len() as u8);
            p.extend(label.as_bytes());
        }
    }
    p.push(0);
    p.extend(if mdns { 12u16 } else { 2u16 }.to_be_bytes());
    p.extend(1u16.to_be_bytes());
    p
}
pub fn query(port: u16) -> Vec<u8> {
    let nonce = nonce();
    if let Some(packet) = crate::native_murmur::query(port, nonce) {
        return packet;
    }
    if let Some(packet) = crate::native_natpmp::query(port) {
        return packet;
    }
    if let Some(packet) = crate::native_bacnet::query(port, nonce) {
        return packet;
    }
    if let Some(packet) = crate::native_coap::query(port, nonce) {
        return packet;
    }
    if let Some(packet) = crate::native_enip::query(port, nonce) {
        return packet;
    }
    if let Some(packet) = crate::native_datagrams::query(port, nonce) {
        return packet;
    }
    if let Some(packet) = crate::datagram_discovery::query(port, nonce) {
        return packet;
    }
    match port {
        53 | 5353 => dns_query(u16::from_be_bytes([nonce[6], nonce[7]]), port == 5353),
        123 => {
            let mut p = vec![0; 48];
            p[0] = 0x23;
            p[40..48].copy_from_slice(&nonce);
            p
        }
        _ => vec![0],
    }
}
fn ssdp_query(address: SocketAddr) -> Vec<u8> {
    format!(
        "M-SEARCH * HTTP/1.1\r\nHOST: {address}\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\n\r\n"
    )
    .into_bytes()
}
#[cfg(test)]
fn llmnr_a_query(transaction_id: u16, label: &str) -> Vec<u8> {
    let mut packet = Vec::with_capacity(64);
    packet.extend(transaction_id.to_be_bytes());
    packet.extend([0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let label = label.as_bytes();
    let len = label.len().min(63);
    packet.push(len as u8);
    packet.extend(&label[..len]);
    packet.push(0);
    packet.extend(1u16.to_be_bytes()); // A
    packet.extend(1u16.to_be_bytes()); // IN
    packet
}

fn udp_exchange_on(
    address: SocketAddr,
    packet: &[u8],
    timeout: Duration,
    interface: &str,
) -> Result<Vec<u8>, std::io::Error> {
    let socket =
        crate::net_policy::udp_bind(interface, address.is_ipv6()).map_err(std::io::Error::other)?;
    let address = crate::net_policy::scoped_address(address.ip(), address.port(), interface)
        .map_err(std::io::Error::other)?;
    socket.set_read_timeout(Some(timeout))?;
    socket.set_write_timeout(Some(timeout))?;
    socket.connect(address)?;
    socket.send(packet)?;
    let mut reply = [0u8; 8192];
    let n = socket.recv(&mut reply)?;
    Ok(reply[..n].to_vec())
}

fn udp_error_observation(port: u16, protocol: &str, error: std::io::Error) -> UdpObservation {
    UdpObservation {
        port,
        status: match error.kind() {
            std::io::ErrorKind::ConnectionRefused => "closed",
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "unknown",
            _ => "error",
        }
        .into(),
        protocol: protocol.into(),
        evidence: if matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        ) {
            format!(
                "No {protocol} response; open/filtered/unsupported probe cannot be distinguished"
            )
        } else {
            format!("{protocol} probe: {error}")
        },
        records: vec![],
    }
}

/// Directed IPv4 NetBIOS node-status query. Does not invent TCP services or hosts.
pub fn netbios_probe_on(
    ip: IpAddr,
    timeout: Duration,
    interface: &str,
    active: &mut dyn FnMut() -> bool,
) -> Option<UdpObservation> {
    if !ip.is_ipv4() {
        return None;
    }
    Some(crate::native_netbios::node_probe(
        crate::native_wire::Endpoint {
            address: SocketAddr::new(ip, 137),
            host: "",
            interface,
            tls: false,
        },
        timeout,
        active,
    ))
}

pub fn llmnr_probe_on(
    ip: IpAddr,
    timeout: Duration,
    interface: &str,
    active: &mut dyn FnMut() -> bool,
) -> Option<UdpObservation> {
    if !ip.is_ipv4() {
        return None;
    }
    let address = SocketAddr::new(ip, 5355);
    let packet = crate::native_llmnr_resolve::probe(u16::from_be_bytes([nonce()[6], nonce()[7]]));
    let result = (|| {
        let mut wire = crate::native_wire::Datagram::connect(
            crate::native_wire::Endpoint {
                address,
                host: "",
                interface,
                tls: false,
            },
            crate::native_wire::deadline(timeout),
            active,
        )?;
        wire.send(&packet)?;
        let reply = wire.receive()?;
        let ad = crate::native_llmnr_resolve::parse_reply(&packet, address, &reply)
            .ok_or(crate::native_wire::Error::InvalidResponse)?;
        Ok::<_, crate::native_wire::Error>(UdpObservation {
            port: 5355,
            status: "responded".into(),
            protocol: "LLMNR".into(),
            evidence: format!(
                "Correlated directed LLMNR reply; RCODE {}; returned addresses are advertisements only",
                ad.rcode
            ),
            records: ad
                .addresses
                .into_iter()
                .map(|value| Record {
                    kind: "LLMNR".into(),
                    name: "address_advertisement".into(),
                    value,
                })
                .collect(),
        })
    })();
    Some(result.unwrap_or_else(|error| UdpObservation {
        port: 5355,
        status: "unknown".into(),
        protocol: "LLMNR (unverified)".into(),
        evidence: error.reason().into(),
        records: vec![],
    }))
}

#[cfg(test)]
pub fn udp_probe(address: SocketAddr, timeout: Duration) -> UdpObservation {
    udp_probe_on(address, timeout, "")
}
pub fn udp_probe_on(address: SocketAddr, timeout: Duration, interface: &str) -> UdpObservation {
    let port = address.port();
    let packet = if port == 1900 {
        ssdp_query(address)
    } else {
        query(port)
    };
    let timeout = if port == 1900 {
        timeout.max(Duration::from_secs(1))
    } else {
        timeout
    };
    match udp_exchange_on(address, &packet, timeout, interface) {
        Ok(reply) => classify(port, &packet, &reply),
        Err(error) => udp_error_observation(port, "UDP", error),
    }
}
fn classify(port: u16, query: &[u8], reply: &[u8]) -> UdpObservation {
    if let Some(observation) = crate::native_murmur::classify(port, query, reply) {
        return observation;
    }
    if let Some(observation) = crate::native_natpmp::classify(port, query, reply) {
        return observation;
    }
    if let Some(observation) = crate::native_bacnet::classify(port, query, reply) {
        return observation;
    }
    if let Some(observation) = crate::native_coap::classify(port, query, reply) {
        return observation;
    }
    if let Some(observation) = crate::native_enip::classify(port, query, reply) {
        return observation;
    }
    if let Some(observation) = crate::native_datagrams::classify(port, query, reply) {
        return observation;
    }
    if let Some(observation) = crate::datagram_discovery::classify(port, query, reply) {
        return observation;
    }
    // An opaque datagram is an observation, not a liveness signal. Only a
    // protocol-specific classifier that correlates the reply with the sent query
    // may promote the status to `responded`; everything else stays `unknown`.
    let mut observation = UdpObservation {
        port,
        status: "unknown".into(),
        protocol: "UDP (unverified)".into(),
        evidence: format!(
            "Received {} bytes that did not match a correlated protocol response; liveness unconfirmed",
            reply.len()
        ),
        records: vec![],
    };
    match port {
        53 | 5353
            if reply.len() >= 12
                && query.len() >= 2
                && reply[..2] == query[..2]
                && reply[2] & 0x80 != 0 =>
        {
            // The transaction ID echo plus the response bit correlates the reply.
            // A metadata parsing failure does not erase that correlation.
            observation.status = "responded".into();
            observation.protocol = if port == 5353 { "mDNS / DNS-SD" } else { "DNS" }.into();
            match dns_records(reply) {
                Ok(records) => {
                    observation.evidence = format!(
                        "Correlated DNS-format response; RCODE {}; directed unicast query only",
                        reply[3] & 15
                    );
                    observation.records = records;
                }
                Err(error) => {
                    observation.evidence =
                        format!("Correlated DNS-format response; metadata rejected: {error}")
                }
            }
        }
        123 => {
            if let Some(records) = crate::native_ntp::time_records(query, reply) {
                observation.status = "responded".into();
                observation.protocol = "NTP".into();
                observation.records = records;
                observation.evidence = "Correlated NTP server response with bounded typed clock metadata; timestamps retain era ambiguity and do not verify clock accuracy or synchronization".into();
            }
        }
        1900 => {
            if let Ok(records) = ssdp_records(reply) {
                observation.status = "responded".into();
                observation.protocol = "SSDP / UPnP".into();
                observation.evidence =
                    "Received directed SSDP response; advertised locations were not fetched".into();
                observation.records = records;
            }
        }
        _ => {}
    }
    observation
}
fn u16_at(packet: &[u8], at: usize) -> Result<u16, String> {
    let bytes = packet.get(at..at + 2).ok_or("Truncated DNS field")?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}
pub(crate) fn name(packet: &[u8], offset: &mut usize) -> Result<String, String> {
    let mut pos = *offset;
    let mut jumped = false;
    let mut labels = vec![];
    let mut visited = BTreeSet::new();
    for _ in 0..64 {
        if !visited.insert(pos) {
            return Err("DNS name compression loop".into());
        }
        let size = *packet.get(pos).ok_or("Truncated DNS name")?;
        pos += 1;
        if size == 0 {
            if !jumped {
                *offset = pos;
            }
            let result = labels.join(".");
            if result.len() > 253 {
                return Err("DNS name too long".into());
            }
            return Ok(result);
        }
        if size & 0xc0 == 0xc0 {
            let low = *packet.get(pos).ok_or("Truncated DNS compression pointer")?;
            if !jumped {
                *offset = pos + 1;
            }
            pos = ((usize::from(size) & 63) << 8) | usize::from(low);
            jumped = true;
            continue;
        }
        if size > 63 {
            return Err("Invalid DNS label".into());
        }
        let label = packet
            .get(pos..pos + usize::from(size))
            .ok_or("Truncated DNS label")?;
        if label.iter().any(|b| b.is_ascii_control()) {
            return Err("Control character in DNS label".into());
        }
        labels.push(String::from_utf8_lossy(label).to_string());
        pos += usize::from(size);
    }
    Err("DNS name recursion limit".into())
}
fn dns_records(packet: &[u8]) -> Result<Vec<Record>, String> {
    let questions = u16_at(packet, 4)?;
    let count = usize::from(u16_at(packet, 6)?)
        + usize::from(u16_at(packet, 8)?)
        + usize::from(u16_at(packet, 10)?);
    if questions > 64 || count > 64 {
        return Err("DNS record limit exceeded".into());
    }
    let mut at = 12;
    for _ in 0..questions {
        name(packet, &mut at)?;
        at = at.checked_add(4).ok_or("DNS offset overflow")?;
        if at > packet.len() {
            return Err("Truncated DNS question".into());
        }
    }
    let mut records = vec![];
    for _ in 0..count {
        let owner = name(packet, &mut at)?;
        let kind = u16_at(packet, at)?;
        let len = usize::from(u16_at(packet, at + 8)?);
        at += 10;
        let end = at.checked_add(len).ok_or("DNS size overflow")?;
        let data = packet.get(at..end).ok_or("Truncated DNS RDATA")?;
        let value = match kind {
            1 if len == 4 => Some(Ipv4Addr::new(data[0], data[1], data[2], data[3]).to_string()),
            28 if len == 16 => {
                Some(Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap()).to_string())
            }
            2 | 5 | 12 => {
                let mut start = at;
                let value = name(packet, &mut start)?;
                if start > end {
                    return Err("DNS name exceeds RDATA".into());
                }
                Some(value)
            }
            33 if len >= 7 => {
                let port = u16_at(packet, at + 4)?;
                let mut start = at + 6;
                let target = name(packet, &mut start)?;
                if start > end {
                    return Err("DNS SRV target exceeds RDATA".into());
                }
                Some(format!("{target}:{port}"))
            }
            16 => {
                let mut offset = 0;
                let mut entries = vec![];
                while offset < data.len() {
                    let size = usize::from(data[offset]);
                    offset += 1;
                    let text = std::str::from_utf8(
                        data.get(offset..offset + size)
                            .ok_or("Truncated TXT entry")?,
                    )
                    .map_err(|_| "Non-UTF8 TXT entry")?;
                    offset += size;
                    let (key, value) = text.split_once('=').unwrap_or((text, ""));
                    if key.chars().any(char::is_control) {
                        return Err("Invalid TXT key".into());
                    }
                    let shown = if ["os", "model", "manufacturer", "product", "ty", "md"]
                        .contains(&key.to_ascii_lowercase().as_str())
                    {
                        value
                            .chars()
                            .filter(|c| !c.is_control())
                            .take(128)
                            .collect::<String>()
                    } else {
                        "[redacted]".into()
                    };
                    entries.push(format!(
                        "{}={shown}",
                        key.chars().take(60).collect::<String>()
                    ));
                }
                Some(entries.join("; ").chars().take(512).collect())
            }
            _ => None,
        };
        if let Some(value) = value {
            records.push(Record {
                kind: match kind {
                    1 => "A",
                    28 => "AAAA",
                    2 => "NS",
                    5 => "CNAME",
                    12 => "PTR",
                    33 => "SRV",
                    16 => "TXT",
                    _ => "DNS",
                }
                .into(),
                name: owner,
                value,
            });
        }
        at = end;
    }
    Ok(records)
}
fn ssdp_records(packet: &[u8]) -> Result<Vec<Record>, String> {
    let text = std::str::from_utf8(packet).map_err(|_| "Non-UTF8 SSDP response")?;
    let (head, _) = text
        .split_once("\r\n\r\n")
        .ok_or("Incomplete SSDP response")?;
    if !head
        .lines()
        .next()
        .is_some_and(|s| s.starts_with("HTTP/1.1 200 ") || s.starts_with("HTTP/1.0 200 "))
    {
        return Err("Not an SSDP response".into());
    }
    let mut records = vec![];
    for line in head.lines().skip(1) {
        if let Some((key, value)) = line.split_once(':')
            && ["server", "st", "usn", "location"].contains(&key.to_ascii_lowercase().as_str())
        {
            if records
                .iter()
                .any(|record: &Record| record.name == key.to_ascii_lowercase())
            {
                return Err("Duplicate SSDP identity field".into());
            }
            records.push(Record {
                kind: "SSDP".into(),
                name: key.to_ascii_lowercase(),
                value: value
                    .trim()
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(512)
                    .collect(),
            });
        }
    }
    if !records.iter().any(|r| r.name == "st") || !records.iter().any(|r| r.name == "usn") {
        return Err("Missing SSDP ST/USN identity".into());
    }
    Ok(records)
}

unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
}
fn checksum(packet: &[u8]) -> u16 {
    let sum = packet.chunks(2).fold(0u32, |sum, b| {
        sum + u32::from(u16::from_be_bytes([b[0], *b.get(1).unwrap_or(&0)]))
    });
    let sum = (sum & 0xffff) + (sum >> 16);
    !((sum & 0xffff) + (sum >> 16)) as u16
}
pub fn ping(ip: IpAddr, timeout: Duration) -> PingResult {
    ping_on(ip, timeout, "")
}
pub fn ping_on(ip: IpAddr, timeout: Duration, interface: &str) -> PingResult {
    ping_on_cancellable(ip, timeout, interface, &mut || true)
}
fn correlated_echo(
    ip: IpAddr,
    source: IpAddr,
    identifier: u16,
    nonce: [u8; 8],
    reply: &[u8],
) -> bool {
    source == ip
        && reply.len() == 16
        && reply[0] == if ip.is_ipv4() { 0 } else { 129 }
        && reply[1] == 0
        && reply[4..6] == identifier.to_be_bytes()
        && reply[6..8] == [0, 1]
        && reply[8..] == nonce
        && (!ip.is_ipv4() || checksum(reply) == 0)
}
fn ping_on_cancellable(
    ip: IpAddr,
    timeout: Duration,
    interface: &str,
    active: &mut dyn FnMut() -> bool,
) -> PingResult {
    let started = Instant::now();
    let result = (|| -> Result<(), std::io::Error> {
        if !valid_liveness_target(ip) {
            return Err(std::io::Error::other("Not a unicast host address"));
        }
        if !active() {
            return Err(std::io::Error::other("Liveness probe cancelled"));
        }
        let _operation =
            crate::scan_runtime::live::operation_while(active).map_err(std::io::Error::other)?;
        if !active() {
            return Err(std::io::Error::other("Liveness probe cancelled"));
        }
        let fd = unsafe {
            socket(
                if ip.is_ipv4() { 2 } else { 10 },
                2 | 0x80000,
                if ip.is_ipv4() { 1 } else { 58 },
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let socket = unsafe { UdpSocket::from_raw_fd(fd) };
        let socket = crate::net_policy::bind_existing_datagram(socket, interface)
            .map_err(std::io::Error::other)?;
        socket.set_read_timeout(Some(timeout))?;
        socket.set_write_timeout(Some(timeout))?;
        socket.connect(
            crate::net_policy::scoped_address(ip, 0, interface).map_err(std::io::Error::other)?,
        )?;
        let mut nonce = [0u8; 8];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut nonce)?;
        let mut packet = vec![if ip.is_ipv4() { 8 } else { 128 }, 0, 0, 0, 0, 0, 0, 1];
        packet.extend(nonce);
        if ip.is_ipv4() {
            let c = checksum(&packet);
            packet[2..4].copy_from_slice(&c.to_be_bytes());
        }
        let identifier = socket.local_addr()?.port();
        let deadline = Instant::now() + timeout;
        let mut reply = [0u8; 2048];
        for attempt in 0..ICMP_ECHO_ATTEMPTS {
            if !active() || Instant::now() >= deadline {
                break;
            }
            // Each attempt owns one equal slice of what remains, so a late
            // attempt cannot extend the per-host deadline.
            let remaining = deadline.saturating_duration_since(Instant::now());
            let slice = remaining / (ICMP_ECHO_ATTEMPTS - attempt) as u32;
            let attempt_deadline = (Instant::now() + slice).min(deadline);
            // A failed send is not fatal: the next attempt may still reach the
            // peer, and the overall timeout remains authoritative.
            if socket.send(&packet).is_err() {
                continue;
            }
            while Instant::now() < attempt_deadline && active() {
                socket.set_read_timeout(Some(
                    attempt_deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(20))
                        .max(Duration::from_millis(1)),
                ))?;
                match socket.recv_from(&mut reply) {
                    Ok((size, source))
                        if correlated_echo(ip, source.ip(), identifier, nonce, &reply[..size]) =>
                    {
                        return Ok(());
                    }
                    Ok(_) => continue,
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::Interrupted
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(error) => return Err(error),
                }
            }
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "No correlated ICMP echo reply",
        ))
    })();
    match result {
        Ok(()) => PingResult {
            status: "responded".into(),
            latency_ms: Some(started.elapsed().as_secs_f64() * 1000.0),
            evidence: format!(
                "Correlated ICMP{} echo reply; not an OS fingerprint",
                if ip.is_ipv4() { "v4" } else { "v6" }
            ),
        },
        Err(error) => PingResult {
            status: match error.kind() {
                std::io::ErrorKind::PermissionDenied => "unavailable",
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "unknown",
                _ => "error",
            }
            .into(),
            latency_ms: None,
            evidence: format!(
                "ICMP echo: {error}; lack of a reply does not establish that the host is down"
            ),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlated_echo_rejects_wrong_peer_identifier_nonce_type_and_trailing_bytes() {
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let nonce = [7; 8];
        let mut reply = vec![0, 0, 0, 0, 0x12, 0x34, 0, 1];
        reply.extend(nonce);
        let sum = checksum(&reply);
        reply[2..4].copy_from_slice(&sum.to_be_bytes());
        assert!(correlated_echo(ip, ip, 0x1234, nonce, &reply));
        assert!(!correlated_echo(
            ip,
            "127.0.0.2".parse().unwrap(),
            0x1234,
            nonce,
            &reply
        ));
        assert!(!correlated_echo(ip, ip, 0x4321, nonce, &reply));
        assert!(!correlated_echo(ip, ip, 0x1234, [8; 8], &reply));
        for index in [0, 1, 2, 6, 8] {
            let mut forged = reply.clone();
            forged[index] ^= 1;
            assert!(!correlated_echo(ip, ip, 0x1234, nonce, &forged));
        }
        reply.push(0);
        assert!(!correlated_echo(ip, ip, 0x1234, nonce, &reply));
        let ip: IpAddr = "::1".parse().unwrap();
        let mut reply = vec![129, 0, 0, 0, 0x12, 0x34, 0, 1];
        reply.extend(nonce);
        assert!(correlated_echo(ip, ip, 0x1234, nonce, &reply));
    }
    #[test]
    fn non_unicast_addresses_never_become_live_hosts() {
        for ip in ["0.0.0.0", "255.255.255.255", "224.0.0.1", "::", "ff02::1"] {
            let (report, checked) =
                check_host(ip.parse().unwrap(), &[80], Duration::from_millis(100), true);
            assert_eq!(report.outcome, "unconfirmed");
            assert_eq!(checked, 0);
        }
    }
    #[test]
    fn liveness_race_cancels_silent_peers_and_refused_ports_cannot_confirm() {
        let (icmp, tcp, checked) = race_liveness(
            true,
            &[1, 2],
            &|active| {
                let deadline = Instant::now() + Duration::from_secs(2);
                while active() && Instant::now() < deadline {
                    std::thread::yield_now();
                }
                assert!(!active(), "Positive handshake did not cancel the echo wait");
                PingResult {
                    status: "unknown".into(),
                    latency_ms: None,
                    evidence: "Cancelled echo fixture".into(),
                }
            },
            &|port, active| {
                if port == 2 {
                    return Ok(());
                }
                let deadline = Instant::now() + Duration::from_secs(2);
                while active() && Instant::now() < deadline {
                    std::thread::yield_now();
                }
                assert!(
                    !active(),
                    "Positive handshake did not cancel the other port"
                );
                Err("Liveness probe cancelled".into())
            },
        );
        assert!(method_alive(&tcp));
        assert!(!method_alive(&icmp.unwrap()));
        assert_eq!(checked, 3);
        let (_, tcp, _) = race_liveness(false, &[1, 2], &|_| unreachable!(), &|_, _| {
            Err("Connection refused".into())
        });
        assert!(!method_alive(&tcp));
    }
    #[test]
    fn correlated_echo_works_with_kernel_ping_socket_identifiers_on_loopback() {
        for ip in ["127.0.0.1", "::1"] {
            let result = ping(ip.parse().unwrap(), Duration::from_millis(200));
            if result.status == "unavailable" {
                eprintln!(
                    "ICMP unavailable in this test environment: {}",
                    result.evidence
                );
                continue;
            }
            assert_eq!(result.status, "responded", "{}", result.evidence);
        }
    }

    #[test]
    fn a_silent_icmp_target_stays_bounded_across_the_echo_budget() {
        // 192.0.2.0/24 is the reserved documentation range: no host answers, so the
        // probe must exhaust its bounded echo attempts inside one timeout window and
        // report `unknown` rather than hang or claim liveness.
        let timeout = Duration::from_millis(300);
        let started = Instant::now();
        let result = ping("192.0.2.1".parse().unwrap(), timeout);
        let elapsed = started.elapsed();
        assert_ne!(result.status, "responded");
        // The whole attempt budget shares the single per-host deadline.
        assert!(
            elapsed < timeout + Duration::from_millis(600),
            "echo budget exceeded its window: {elapsed:?}"
        );
        const { assert!(super::ICMP_ECHO_ATTEMPTS >= 2) };
    }
    #[test]
    fn echo_attempt_budget_is_small_and_documented() {
        // Three spaced sends recover most wireless reply loss without turning a
        // silent subnet into a long scan; the constant is the single source of truth.
        assert_eq!(super::ICMP_ECHO_ATTEMPTS, 3);
    }
    #[test]
    #[ignore = "Controlled timing benchmark; no external targets"]
    fn liveness_race_timing_benchmark() {
        let wait = Duration::from_millis(120);
        let started = Instant::now();
        std::thread::sleep(wait);
        std::thread::sleep(Duration::from_millis(150));
        std::thread::sleep(wait);
        std::thread::sleep(wait);
        let sequential = started.elapsed();
        let started = Instant::now();
        let (_, tcp, _) = race_liveness(
            true,
            &[1, 2, 3, 4],
            &|active| {
                let deadline = Instant::now() + wait;
                while active() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
                PingResult {
                    status: "unknown".into(),
                    latency_ms: None,
                    evidence: "Silent ICMP fixture".into(),
                }
            },
            &|port, active| {
                let deadline = Instant::now()
                    + if port == 4 {
                        Duration::from_millis(5)
                    } else {
                        wait
                    };
                while active() && Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(1));
                }
                if port == 4 {
                    Ok(())
                } else {
                    Err("Liveness probe cancelled".into())
                }
            },
        );
        assert!(method_alive(&tcp));
        println!(
            "Controlled liveness benchmark: sequential={:.2}ms parallel={:.2}ms",
            sequential.as_secs_f64() * 1000.0,
            started.elapsed().as_secs_f64() * 1000.0
        );
    }
    #[test]
    fn liveness_tcp_ports_prefer_common_services_and_cap_at_four() {
        assert_eq!(
            liveness_tcp_ports(&[443, 22, 9, 80, 1, 2, 3, 4, 5, 6]),
            vec![80, 443, 9, 1]
        );
        // Preferred ports alone still fill the cap; others must not be starved when present.
        assert_eq!(
            liveness_tcp_ports(&[443, 22, 9, 80, 445, 1]),
            vec![80, 443, 9, 1]
        );
        assert_eq!(
            liveness_tcp_ports(&[80, 443, 22, 445]),
            vec![80, 443, 22, 445]
        );
        assert_eq!(liveness_tcp_ports(&[9, 10, 11]), vec![9, 10, 11]);
        assert!(liveness_tcp_ports(&[]).is_empty());
    }

    #[test]
    fn parallel_liveness_counts_all_probes_and_finds_a_later_open_port() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let (result, checked) = tcp_open_liveness(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &[closed_port, port],
            Duration::from_millis(200),
        );
        assert!(method_alive(&result));
        assert_eq!(checked, 2);
        assert!(result.evidence.contains(&format!("port {port} succeeded")));
    }

    #[test]
    fn liveness_requires_icmp_reply_or_open_tcp_not_refuse_or_arp() {
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let (tcp, checked) = tcp_open_liveness(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &[closed_port],
            Duration::from_millis(200),
        );
        assert_eq!(checked, 1);
        assert!(!method_alive(&tcp));
        assert_eq!(tcp.status, "unknown");
        assert!(tcp.evidence.contains("refused"));

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let (open, _) = check_host(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            &[port],
            Duration::from_millis(200),
            false,
        );
        assert_eq!(open.outcome, "alive");
        assert!(open.tcp.as_ref().is_some_and(method_alive));
        assert!(
            open.icmp
                .as_ref()
                .is_some_and(|p| p.status == "unavailable")
        );
        drop(listener);

        let arp = arp_evidence(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10)));
        assert!(!method_alive(&arp));
    }

    #[test]
    fn options_are_bounded_and_preserve_legacy_tcp_defaults() {
        let options = Options::default();
        assert!(options.tcp);
        assert!(options.host_liveness);
        assert_eq!(probe_count(&options), 0);
        let options = Options {
            tcp: false,
            mdns: true,
            upnp: true,
            icmp_ping: true,
            ..Options::default()
        };
        assert_eq!(ports(&options).unwrap(), vec![1900, 5353]);
        assert_eq!(probe_count(&options), 3);
        assert!(
            validate(&Options {
                udp: true,
                udp_ports: "1-129".into(),
                ..options
            })
            .is_err()
        );
    }
    #[test]
    fn printer_exclusion_filters_udp_work_and_progress_before_scheduling() {
        let options = Options {
            udp: true,
            udp_ports: "53,177,631,8611,8612,9100".into(),
            exclude_printers: true,
            ..Options::default()
        };
        assert_eq!(ports(&options).unwrap(), vec![53, 177]);
        assert_eq!(probe_count(&options), 2);
        let excluded = Options {
            tcp: false,
            udp_ports: "8611,8612".into(),
            ..options.clone()
        };
        assert!(
            validate(&excluded)
                .unwrap_err()
                .contains("excluded by printer policy")
        );
        assert_eq!(
            ports(&Options {
                exclude_printers: false,
                ..options
            })
            .unwrap(),
            vec![53, 177, 631, 8611, 8612, 9100]
        );
    }
    #[test]
    fn dns_compression_and_txt_redaction_handle_untrusted_packets() {
        let mut packet = dns_query(42, false);
        packet[2] = 0x80;
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        packet.extend([0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 1, 0, 20, 19]);
        packet.extend(b"token=hide");
        assert!(dns_records(&packet).is_err());
        let mut packet = dns_query(42, true);
        packet[2] = 0x80;
        packet[6..8].copy_from_slice(&1u16.to_be_bytes());
        packet.extend([0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 1, 0, 12, 11]);
        packet.extend(b"token=hide!");
        let records = dns_records(&packet).unwrap();
        assert_eq!(records[0].value, "token=[redacted]");
        let mut offset = 0;
        assert!(name(&[0xc0, 0], &mut offset).is_err());
        for end in 0..packet.len() {
            let _ = dns_records(&packet[..end]);
        }
    }
    #[test]
    fn protocol_identity_requires_correlated_responses() {
        let request = query(123);
        let mut reply = vec![0; 48];
        reply[0] = 0x24;
        reply[24..32].copy_from_slice(&request[40..48]);
        let correlated = classify(123, &request, &reply);
        assert_eq!(correlated.protocol, "NTP");
        assert_eq!(correlated.status, "responded");
        reply[24] ^= 1;
        let uncorrelated = classify(123, &request, &reply);
        assert_eq!(uncorrelated.protocol, "UDP (unverified)");
        assert_eq!(uncorrelated.status, "unknown");
        assert!(uncorrelated.evidence.contains("liveness unconfirmed"));
        let reply=b"HTTP/1.1 200 OK\r\nST: upnp:rootdevice\r\nUSN: uuid:fixture\r\nLOCATION: http://external.invalid/device.xml\r\nSERVER: Linux/1 UPnP/1.1 Fixture/1\r\n\r\n";
        let result = classify(1900, &query(1900), reply);
        assert_eq!(result.protocol, "SSDP / UPnP");
        assert_eq!(result.status, "responded");
        assert_eq!(result.records.len(), 4);
    }
    #[test]
    fn ssdp_unicast_query_uses_selected_ipv4_or_ipv6_authority() {
        for address in ["127.0.0.1:1900", "[::1]:1900"] {
            let packet = String::from_utf8(ssdp_query(address.parse().unwrap())).unwrap();
            assert!(packet.contains(&format!("HOST: {address}\r\n")));
            assert!(!packet.contains("MX:"));
            assert!(!packet.contains("239.255"));
            assert!(packet.ends_with("\r\n\r\n"));
        }
    }
    #[test]
    fn netbios_nbstat_query_fixture_bytes_are_well_formed() {
        let packet = crate::native_netbios::status_query(0x1234);
        assert_eq!(&packet[..2], &[0x12, 0x34]);
        assert_eq!(packet[12], 32);
        assert_eq!(&packet[46..48], &0x0021u16.to_be_bytes());
        let encoded = &packet[12..46];
        assert_eq!(encoded[0], 32);
        assert_eq!(&encoded[1..3], b"CK");
        assert_eq!(&encoded[3..33], &[b'A'; 30]);
    }

    #[test]
    fn llmnr_a_query_fixture_bytes_are_well_formed() {
        let packet = llmnr_a_query(0xabcd, "cumo-probe");
        assert_eq!(&packet[..2], &[0xab, 0xcd]);
        assert_eq!(packet[12], 10);
        assert_eq!(&packet[13..23], b"cumo-probe");
        assert_eq!(&packet[24..26], &1u16.to_be_bytes());
    }

    #[test]
    fn udp_loopback_fixture_returns_actual_datagram_evidence() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buffer = [0u8; 64];
            let (_, peer) = server.recv_from(&mut buffer).unwrap();
            server.send_to(b"fixture", peer).unwrap();
        });
        let result = udp_probe(address, Duration::from_secs(1));
        handle.join().unwrap();
        // User-requested stricter semantics: an opaque reply is recorded, but it
        // does not confirm a correlated protocol and must not mark the host live.
        assert_eq!(result.status, "unknown");
        assert_eq!(result.protocol, "UDP (unverified)");
        assert!(result.evidence.contains("7 bytes"));
        assert!(result.evidence.contains("liveness unconfirmed"));
    }
    #[test]
    fn correlated_loopback_reply_is_confirmed_while_opaque_and_closed_are_not() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let mut request = [0; 64];
            let (length, peer) = server.recv_from(&mut request).unwrap();
            assert_eq!(length, 48);
            let mut response = vec![0; 48];
            response[0] = 0x24;
            // Echo the client transmit timestamp so the NTP reply is correlated.
            response[24..32].copy_from_slice(&request[40..48]);
            server.send_to(&response, peer).unwrap();
        });
        let request = query(123);
        let response = udp_exchange_on(address, &request, Duration::from_secs(1), "").unwrap();
        thread.join().unwrap();
        let correlated = classify(123, &request, &response);
        assert_eq!(correlated.status, "responded");
        assert_eq!(correlated.protocol, "NTP");

        let closed_socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_address = closed_socket.local_addr().unwrap();
        drop(closed_socket);
        let closed = udp_probe(closed_address, Duration::from_millis(500));
        assert_eq!(closed.status, "closed", "{}", closed.evidence);
    }
    #[test]
    fn native_stun_query_and_classifier_use_the_actual_udp_transaction() {
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        let thread = std::thread::spawn(move || {
            let mut request = [0; 64];
            let (length, peer) = server.recv_from(&mut request).unwrap();
            assert_eq!(length, 20);
            assert_eq!(&request[..4], &[0, 1, 0, 0]);
            let mut response = vec![1, 1, 0, 12];
            response.extend(&request[4..20]);
            response.extend([0, 1, 0, 8, 0, 1, 0x0d, 0x96, 192, 0, 2, 44]);
            server.send_to(&response, peer).unwrap();
        });
        let request = query(3478);
        let response = udp_exchange_on(address, &request, Duration::from_secs(1), "").unwrap();
        thread.join().unwrap();
        let result = classify(3478, &request, &response);
        assert_eq!(result.protocol, "STUN");
        assert_eq!(result.status, "responded");
        assert_eq!(result.records[0].value, "192.0.2.44:3478");
        let mut unrelated = response;
        unrelated[19] ^= 1;
        let uncorrelated = classify(3478, &request, &unrelated);
        assert_eq!(uncorrelated.protocol, "UDP (unverified)");
        assert_eq!(uncorrelated.status, "unknown");
    }
}

#[cfg(test)]
mod configured_inventory_tests {
    use super::*;
    #[test]
    fn configured_inventory_requires_tcp_extended_checks_and_bounded_explicit_inputs() {
        let mut options = Options {
            nrpe_checks: vec!["check_load".into()],
            ftp_data_ports: vec![50000],
            cics_inventory: true,
            netbus_inventory: true,
            extended_checks: true,
            ..Default::default()
        };
        assert!(validate(&options).is_ok());
        options.pjl_ready_message = "probe".into();
        assert!(validate(&options).is_ok());
        options.pjl_ready_message = "bad\"quote".into();
        assert!(validate(&options).is_err());
        options.pjl_ready_message.clear();
        options.extended_checks = false;
        assert!(validate(&options).is_err());
        options.extended_checks = true;
        for name in [
            "check_load -w 5",
            "check_load!1",
            "check_load;id",
            "",
            "../check",
        ] {
            options.nrpe_checks = vec![name.into()];
            assert!(validate(&options).is_err());
        }
        options.nrpe_checks = vec!["check_load".into()];
        options.ftp_data_ports = vec![0];
        assert!(validate(&options).is_err());
        options.ftp_data_ports = vec![50000, 50000];
        assert!(validate(&options).is_err());
        options.ftp_data_ports = vec![631];
        options.exclude_printers = true;
        assert!(validate(&options).is_err());
    }
}

#[cfg(test)]
mod guest_inventory_option_tests {
    use super::*;
    #[test]
    fn session_creating_diagnostics_require_explicit_transport_and_extended_opt_in() {
        let mut o = Options {
            netbus_anonymous_check: true,
            extended_checks: false,
            ..Default::default()
        };
        assert!(validate(&o).is_err());
        o.extended_checks = true;
        assert!(validate(&o).is_ok());
        o.tcp = false;
        assert!(validate(&o).is_err());
        let mut o = Options {
            teamspeak2_guest_inventory: true,
            extended_checks: true,
            ..Default::default()
        };
        assert!(validate(&o).is_err());
        o.udp = true;
        assert!(validate(&o).is_ok());
        let legacy: Options = serde_json::from_str("{}").unwrap();
        assert!(!legacy.netbus_anonymous_check && !legacy.teamspeak2_guest_inventory);
    }
}

#[cfg(test)]
mod explicit_pending_inventory_tests {
    use super::*;
    #[test]
    fn selected_dns_irc_tftp_smb_scopes_validate_before_network_work() {
        let mut options = Options {
            extended_checks: true,
            dns_zone: "example.test".into(),
            dns_candidates: vec!["www".into()],
            dns_ipv6_scope: "2001:db8::10/124".into(),
            ..Default::default()
        };
        assert!(validate(&options).is_ok());
        options.tcp = false;
        assert!(validate(&options).is_err());
        options.tcp = true;
        options.irc_channels = vec!["#ops".into()];
        assert!(validate(&options).is_err());
        options.irc_guest_inventory = true;
        assert!(validate(&options).is_ok());
        options.smb_share = "Public".into();
        assert!(validate(&options).is_err());
        options.smb_inventory = true;
        assert!(validate(&options).is_ok());
        options.smb_directory = "..\\escape".into();
        assert!(validate(&options).is_err());
        options.smb_directory.clear();
        options.tftp_filenames = vec!["public.txt".into()];
        assert!(validate(&options).is_err());
        options.udp = true;
        assert!(validate(&options).is_ok());
        options.tftp_transfer_ports = vec![50000, 50000];
        assert!(validate(&options).is_err());
        options.tftp_transfer_ports = vec![631];
        options.exclude_printers = true;
        assert!(validate(&options).is_err());
        let legacy: Options = serde_json::from_str("{}").unwrap();
        assert!(!legacy.smb_inventory && !legacy.irc_guest_inventory);
        assert!(legacy.known_tls_fingerprints.is_empty() && legacy.dns_candidates.is_empty());
    }
}

#[cfg(test)]
mod next_inventory_option_tests {
    use super::*;
    #[test]
    fn new_protocol_checks_are_explicit_and_require_matching_discovery_transport() {
        let mut options = Options {
            smb_service_inventory: true,
            extended_checks: false,
            ..Default::default()
        };
        assert!(validate(&options).is_err());
        options.extended_checks = true;
        assert!(validate(&options).is_ok());
        options.tcp = false;
        assert!(validate(&options).is_err());
        let mut options = Options {
            http_readonly_vulnerability_checks: true,
            extended_checks: true,
            ..Default::default()
        };
        assert!(validate(&options).is_ok());
        options.tcp = false;
        assert!(validate(&options).is_err());
        let mut options = Options {
            profinet_cm_lookup: true,
            extended_checks: true,
            ..Default::default()
        };
        assert!(validate(&options).is_err());
        options.udp = true;
        options.udp_ports = "34964".into();
        assert!(validate(&options).is_ok());
        assert_eq!(ports(&options).unwrap(), [34964]);
        let legacy: Options = serde_json::from_str("{}").unwrap();
        assert!(
            !legacy.smb_service_inventory
                && !legacy.smb_registry_inventory
                && !legacy.profinet_cm_lookup
                && !legacy.http_readonly_vulnerability_checks
                && !legacy.http_put_probe
                && !legacy.http_mutation_checks
                && !legacy.secret_extraction
                && !legacy.execution_checks
                && !legacy.disruption_checks
                && !legacy.intrusive_mutation
                && !legacy.fuzz_checks
                && !legacy.exploit_checks
                && !legacy.brute_force
                && legacy.http_put_path.is_empty()
                && legacy.dns_update_name.is_empty()
                && legacy.http_sql_injection_path.is_empty()
                && legacy.execution_command.is_empty()
        );
    }
}

#[cfg(test)]
mod explicit_identity_inventory_tests {
    use super::*;
    #[test]
    fn bounded_identity_lists_and_monitor_opt_in_validate_without_implicit_ports() {
        let mut options = Options {
            ntp_monitor_inventory: true,
            ..Default::default()
        };
        assert!(validate(&options).is_err());
        options.udp = true;
        options.extended_checks = true;
        assert!(validate(&options).is_ok());
        options.sip_user_candidates = vec!["operator.1".into()];
        assert!(validate(&options).is_ok());
        options.sip_user_candidates.push("operator.1".into());
        assert!(validate(&options).is_err());
        options.sip_user_candidates = vec!["bad\r\nVia".into()];
        assert!(validate(&options).is_err());
        options.sip_user_candidates.clear();
        options.kerberos_user_candidates = vec!["operator".into()];
        assert!(validate(&options).is_err());
        options.kerberos_realm = "LAB.EXAMPLE".into();
        assert!(validate(&options).is_ok());
        options.kerberos_realm = "LAB..EXAMPLE".into();
        assert!(validate(&options).is_err());
        options.kerberos_realm = "LAB.EXAMPLE".into();
        options.tcp = false;
        assert!(validate(&options).is_err());
        options.tcp = true;
        options.kerberos_user_candidates = vec!["operator".into(); 9];
        assert!(validate(&options).is_err());
        options.kerberos_user_candidates.clear();
        options.kerberos_realm.clear();
        options.oracle_user_candidates = vec!["scott".into()];
        assert!(validate(&options).is_err());
        options.oracle_sid = "ORCL".into();
        assert!(validate(&options).is_ok());
        let legacy: Options = serde_json::from_str("{}").unwrap();
        assert!(
            !legacy.ntp_monitor_inventory
                && legacy.sip_user_candidates.is_empty()
                && legacy.kerberos_user_candidates.is_empty()
                && legacy.kerberos_realm.is_empty()
                && legacy.oracle_sid.is_empty()
                && legacy.oracle_user_candidates.is_empty()
                && legacy.domino_user_candidates.is_empty()
        );
    }
}
