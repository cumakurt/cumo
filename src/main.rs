// SPDX-License-Identifier: AGPL-3.0-only
mod ad;
mod ad_api;
mod ad_discovery;
mod ad_healthcheck;
mod ad_reporting;
mod ad_transport;
mod advanced;
mod api;
mod applicability;
mod assurance;
#[cfg(test)]
mod assurance_tests;
mod audit_chain;
mod auth;
mod auth_attempt;
mod auxiliary_discovery;
mod backup;
mod backup_crypto;
mod builtin_rules;
mod check_catalog;
mod chromium;
mod comparison;
mod coverage;
mod datagram_discovery;
mod desktop_capture;
mod desktop_import;
#[cfg(test)]
mod desktop_storage_tests;
mod detection;
mod detection_api;
#[cfg(test)]
mod detection_quality_tests;
mod digest;
mod engine;
mod epss;
mod factory_credentials;
mod fingerprint;
#[cfg(test)]
mod http_tests;
mod identification;
mod import_migrate;
mod integrations;
mod inventory;
mod kerberos;
mod kerberos_ccache;
mod manufacturer_defaults;
mod model;
mod native_acarsd;
mod native_address;
mod native_afp;
mod native_afp_ls;
mod native_afp_volumes;
mod native_agent_document;
mod native_ajp;
mod native_ajp_context;
mod native_alpn;
mod native_amqp;
mod native_arp;
mod native_asa_advisory;
mod native_ase;
mod native_aspnet_trace;
mod native_audit_io;
mod native_backorifice;
mod native_bacnet;
mod native_banner;
mod native_bencode;
mod native_bitcoin;
mod native_bitcoin_peers;
mod native_bitcoin_rpc;
mod native_bjnp;
mod native_broadcast_ataoe;
mod native_broadcast_bjnp;
mod native_broadcast_db2;
mod native_broadcast_desktop;
mod native_broadcast_dhcp;
mod native_broadcast_dhcp6;
mod native_broadcast_dns_sd;
mod native_broadcast_dropbox;
mod native_broadcast_eigrp;
mod native_broadcast_hid;
mod native_broadcast_igmp;
mod native_broadcast_infra;
mod native_broadcast_jenkins;
mod native_broadcast_listener;
mod native_broadcast_mssql;
mod native_broadcast_netbios_mb;
mod native_broadcast_networker;
mod native_broadcast_novell;
mod native_broadcast_ospf;
mod native_broadcast_pcanywhere;
mod native_broadcast_pcduo;
mod native_broadcast_pim;
mod native_broadcast_ping;
mod native_broadcast_pppoe;
mod native_broadcast_rip;
mod native_broadcast_ripng;
mod native_broadcast_routing;
mod native_broadcast_scope;
mod native_broadcast_sonicwall;
mod native_broadcast_sybase;
mod native_broadcast_tellstick;
mod native_broadcast_upnp;
mod native_broadcast_versant;
mod native_broadcast_wake_on_lan;
mod native_broadcast_wpad;
mod native_broadcast_wsdd;
mod native_broadcast_xdmcp;
mod native_brute;
mod native_bson;
mod native_cassandra;
mod native_cccam;
mod native_ccs_injection;
mod native_certificate;
mod native_cics;
mod native_cipher_inventory;
mod native_citrix_xml;
mod native_cms_users;
mod native_coap;
mod native_comments;
mod native_conficker;
mod native_couchbase;
mod native_datagrams;
mod native_datastore;
mod native_db2_das;
mod native_der;
mod native_dhcp;
mod native_dht;
mod native_dicom;
mod native_dicom_cfind;
mod native_dicom_cmove;
mod native_dicom_get;
mod native_dicom_store_inject;
mod native_dicomweb;
mod native_dict;
mod native_directory;
#[cfg(test)]
mod native_discovery_tests;
mod native_disruption_extended;
mod native_dns;
mod native_dns_cache;
mod native_dns_candidates;
mod native_dns_nsec;
mod native_dns_recursion;
mod native_dns_update;
mod native_dns_zone;
mod native_dnssd;
mod native_domcon_cmd;
mod native_domino_enum_users;
mod native_drda;
mod native_drupal_manifest;
mod native_eap_info;
mod native_enip;
mod native_epmd;
mod native_epo;
mod native_eppc;
mod native_etcd;
mod native_execution_output;
mod native_exploit_http;
mod native_exploit_protocol;
mod native_external;
mod native_external_contract;
mod native_external_host;
mod native_external_protocol;
mod native_feed;
mod native_finger;
mod native_fins;
mod native_firewalk;
mod native_firewall_bypass;
mod native_flume;
mod native_forms;
mod native_fox;
mod native_freelancer;
mod native_ftp;
mod native_ftp_bounce;
mod native_ftp_cve2010_4221;
mod native_ftp_libopie;
mod native_fuzz_checks;
mod native_ganglia;
mod native_geo_export;
mod native_giop;
mod native_gkrellm;
mod native_gopher;
mod native_gpsd;
mod native_hadoop;
mod native_hartip;
mod native_hddtemp;
mod native_heartbleed;
mod native_html;
mod native_http;
mod native_http2;
mod native_http_api;
mod native_http_chrono;
mod native_http_content;
mod native_http_context;
mod native_http_devices;
mod native_http_domino_enum_passwords;
mod native_http_elasticsearch_version;
mod native_http_exploit_wire;
mod native_http_extra;
mod native_http_fetch;
mod native_http_legacy;
mod native_http_metadata;
mod native_http_negotiation;
mod native_http_put;
mod native_http_readonly_vulns;
mod native_http_resources;
mod native_http_rfi_spider;
mod native_http_slowloris_check;
mod native_http_sql_injection;
mod native_http_struts_content_type;
mod native_http_trace;
mod native_http_vhosts;
mod native_http_waf;
mod native_http_wp_rest_date;
mod native_https_redirect;
mod native_iax2;
mod native_ica_browser;
mod native_icap;
mod native_ident;
mod native_iec104;
mod native_ignition;
mod native_ike;
mod native_image_metadata;
mod native_informix_query;
mod native_informix_session;
mod native_informix_tables;
mod native_inventory;
mod native_ip_forward;
mod native_iphttps;
mod native_ipidseq;
mod native_ipmi;
mod native_ipp;
mod native_ipp_jobs;
mod native_ipv6_mld_list;
mod native_ipv6_nodeinfo;
mod native_irc;
mod native_irc_channels;
mod native_iscsi;
mod native_isns;
mod native_jdwp;
mod native_json;
mod native_kerberos_users;
mod native_known_keys;
mod native_knx;
mod native_knx_gateway;
mod native_ldap;
mod native_ldap_novell_getpass;
mod native_ldap_search;
mod native_lexmark;
mod native_link_format;
mod native_llmnr_resolve;
mod native_lltd_discovery;
mod native_local_broadcast;
mod native_mail_ntlm;
#[cfg(all(test, target_os = "linux"))]
mod native_management_real_tests;
mod native_maxdb;
mod native_mcast_profinet;
mod native_mcmp;
mod native_memcached;
mod native_metadata;
mod native_metasploit_info;
mod native_mikrotik;
mod native_mikrotik_user_brute;
mod native_mmouse_exec;
mod native_mms;
mod native_mobile;
mod native_modbus;
mod native_mongodb;
mod native_mqtt;
mod native_mrinfo;
mod native_msrpc;
mod native_mssql_dump_hashes;
mod native_mssql_info;
mod native_mssql_ntlm;
mod native_mssql_session;
mod native_mssql_xp_cmdshell;
mod native_mtrace;
mod native_murmur;
mod native_mysql;
mod native_mysql_cve2012_2122;
mod native_mysql_dump_hashes;
mod native_mysql_session;
mod native_natpmp;
mod native_natpmp_map;
mod native_nbd;
mod native_ncp;
mod native_ncp_users;
mod native_ndmp;
mod native_netbios;
mod native_netbus;
mod native_nfs4;
mod native_nfs_mount;
mod native_nntp;
mod native_npn;
mod native_nrpe;
mod native_ntlm;
mod native_ntp;
mod native_ntp_monitor;
mod native_obix_about;
mod native_omp_targets;
mod native_opcua;
mod native_openflow;
mod native_openlookup;
mod native_openwebnet;
mod native_oracle_enum_users;
mod native_output_context;
mod native_passive;
mod native_path_mtu;
mod native_pcworx;
mod native_php;
mod native_pjl_ready_message;
mod native_pptp;
mod native_profinet_cm;
mod native_prometheus;
mod native_puppet_naivesigning;
mod native_qscan;
mod native_quake;
mod native_quake1;
mod native_quake_master;
mod native_rdp;
mod native_rdp_encryption;
mod native_rdp_ms12_020;
mod native_redirect_query;
mod native_rmi;
mod native_rmi_classloader;
mod native_roca;
mod native_rocketmq;
mod native_rpc;
mod native_rpc_programs;
mod native_rpcap;
mod native_rtsp;
mod native_s7;
mod native_samba_cve_2012_1182;
mod native_sap_control;
mod native_sap_navigation;
mod native_sap_ports;
mod native_saved_analysis;
mod native_saved_states;
mod native_selected_media;
mod native_service_tags;
mod native_sip;
mod native_sip_call_spoof;
mod native_sip_users;
mod native_skype;
mod native_smb;
mod native_smb_accounts;
#[cfg(all(test, target_os = "linux"))]
mod native_smb_fixture;
mod native_smb_inventory;
mod native_smb_mbenum;
mod native_smb_ms10_061;
mod native_smb_ms17;
mod native_smb_ntlm;
mod native_smb_print_text;
mod native_smb_psexec;
mod native_smb_pulsar;
mod native_smb_registry;
mod native_smb_rpc;
mod native_smb_sambacry_pipe;
mod native_smb_server;
mod native_smb_services;
mod native_smb_session;
mod native_smb_webexec;
mod native_smtp_cve2011_1720;
mod native_smtp_cve2011_1764;
mod native_sniffer_detect;
mod native_snmp;
mod native_snmp_hh3c_logins;
mod native_snmp_inventory;
mod native_snmp_ios_config;
mod native_socks_echo;
mod native_spnego;
mod native_sql_browser;
mod native_ssh;
mod native_ssh1;
mod native_ssh_crypto;
mod native_ssh_hostkey;
mod native_ssh_protected;
mod native_ssh_run;
mod native_ssh_userauth;
mod native_sslv2;
mod native_sslv2_drown;
mod native_sslv3_cbc;
mod native_sstp;
mod native_starttls;
mod native_stuxnet_detect;
mod native_svn;
mod native_t3;
mod native_target_planner;
mod native_targets_mcast_echo;
mod native_targets_mcast_invalid;
mod native_targets_mcast_mld;
mod native_targets_mcast_slaac;
mod native_targets_sniffer;
mod native_teamspeak2;
mod native_telnet;
mod native_tftp;
mod native_tftp_enum;
mod native_ticketbleed;
mod native_tls_clock;
mod native_tls_params;
mod native_tn3270;
mod native_tns;
#[cfg(test)]
mod native_transport_fixture;
mod native_tso_brute;
mod native_ubiquiti;
mod native_udp;
mod native_unicast_safe;
mod native_unittest;
mod native_upnp;
mod native_uptime;
mod native_url_snarf;
mod native_ventrilo;
mod native_versant;
mod native_vim;
mod native_vnc;
mod native_vnc_enforcement;
mod native_vnc_title;
mod native_voldemort;
mod native_vpn_init;
mod native_vuze;
mod native_waf_advertisements;
mod native_wdb;
mod native_web_inventory;
mod native_webdav;
mod native_wire;
mod native_wsdd;
mod native_x11;
mod native_xdmcp;
mod native_xml;
mod native_xmlrpc;
mod native_xmpp;
mod native_zookeeper;
mod neighbor_discovery;
mod net_policy;
mod network_path;
mod nuclei;
mod nvd_mirror;
mod operations;
#[cfg(test)]
mod operations_tests;
mod operations_worker;
mod osv;
mod pcap_scan;
mod poc;
#[cfg(test)]
mod poc_callback_tests;
mod poc_rules;
mod poc_transport;
mod protocol_checks;
mod remote_desktop;
mod remote_inventory;
mod report;
mod rules;
mod safe_scan;
mod sarif;
mod scan_policy;
mod scan_reconcile;
mod scan_runtime;
mod scanner;
mod service_detect;
mod service_probe;
mod smb_content;
mod smb_report;
mod smb_scan;
mod smb_share_access;
#[cfg(test)]
mod state_benchmark_tests;
mod store;
mod surface_api;
mod targets;
mod task_commands;
mod task_log;
#[cfg(test)]
mod test_peer;
mod time_format;
mod tls;
mod vendor_catalog;
mod vuln_intel;
mod vulnerability;
mod web;
mod web_assessment;
mod web_coverage;
mod web_findings;
mod build_artifact;
mod web_scanner;
mod web_sessions;

use std::{
    io::{BufRead, Read, Write},
    net::{TcpListener, TcpStream},
    path::PathBuf,
    sync::{Arc, Condvar, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

/// Absolute request-read budget. Per-I/O timeouts alone let a peer retain a
/// worker by making steady slow progress; this bounds the whole request.
const REQUEST_READ_DEADLINE: Duration = Duration::from_secs(15);

/// Long report and verification requests may hold a connection worker for up to
/// minutes. Capping them at two preserves workers for control/state traffic.
const MAX_LONG_JOBS: usize = 2;
static LONG_JOBS: Mutex<usize> = Mutex::new(0);
static LONG_JOBS_CHANGED: Condvar = Condvar::new();

struct LongJobSlot;

impl LongJobSlot {
    fn acquire() -> Result<Self, String> {
        let mut active = LONG_JOBS
            .lock()
            .map_err(|_| "Long job lock was poisoned; restart Cumo")?;
        while *active >= MAX_LONG_JOBS {
            let (guard, outcome) = LONG_JOBS_CHANGED
                .wait_timeout(active, Duration::from_secs(60))
                .map_err(|_| "Long job lock was poisoned; restart Cumo")?;
            active = guard;
            if outcome.timed_out() && *active >= MAX_LONG_JOBS {
                return Err(
                    "Server is busy with report or verification work; retry shortly".into(),
                );
            }
        }
        *active += 1;
        Ok(Self)
    }
}

impl Drop for LongJobSlot {
    fn drop(&mut self) {
        if let Ok(mut active) = LONG_JOBS.lock() {
            *active = active.saturating_sub(1);
            LONG_JOBS_CHANGED.notify_one();
        }
    }
}

const MAX_BODY: usize = {
    let nvd = crate::vuln_intel::MAX_IMPORT_BYTES;
    let epss = crate::epss::MAX_IMPORT_BYTES;
    if epss > nvd { epss } else { nvd }
};
const HTML: &str = include_str!("../ui/index.html");
const DESIGN_CSS: &str = include_str!("../ui/design.css");
const CSS: &str = include_str!("../ui/style.css");
const JS: &str = include_str!("../ui/app.js");
const UX_JS: &str = include_str!("../ui/ux.js");
const SURFACE_JS: &str = include_str!("../ui/surface.js");
const WEB_FINDINGS_JS: &str = include_str!("../ui/web-findings.js");
const SURFACE_CSS: &str = include_str!("../ui/surface.css");
const AD_JS: &str = include_str!("../ui/ad.js");
const SMB_SCAN_JS: &str = include_str!("../ui/smb-scan.js");
const SCAN_LAUNCHER_JS: &str = include_str!("../ui/scan-launcher.js");
const DETECTION_JS: &str = include_str!("../ui/detection.js");
const WEB_RECORDER_JS: &str = include_str!("../ui/web-recorder.js");
const ASSURANCE_JS: &str = include_str!("../ui/assurance.js");
const OPERATIONS_JS: &str = include_str!("../ui/operations.js");
const ANALYSIS_JS: &str = include_str!("../ui/analysis.js");
const ICON_CATALOG: &str = concat!(
    "const technologyIconCatalog=",
    include_str!("../ui/catalog/brands.json"),
    ";"
);
const ICON_JS: &str = include_str!("../ui/technology-icons.js");

fn main() {
    if let Err(error) = run() {
        eprintln!("Cumo: {error}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), String> {
    let first_argument = std::env::args().nth(1);
    let expected_prompt = std::env::var("CUMO_ASKPASS_PROMPT").ok();
    if first_argument.as_deref() == Some("--ssh-askpass")
        || (expected_prompt.is_some() && std::env::var_os("CUMO_ASKPASS_FILE").is_some())
    {
        let prompt = if first_argument.as_deref() == Some("--ssh-askpass") {
            std::env::args().nth(2)
        } else {
            first_argument
        };
        if !prompt
            .as_deref()
            .zip(expected_prompt.as_deref())
            .is_some_and(|(prompt, expected)| auth_attempt::askpass_allowed(prompt, expected))
        {
            return Err(
                "SSH credential helper rejected an unexpected or password-change prompt.".into(),
            );
        }
        let path = std::env::var("CUMO_ASKPASS_FILE")
            .map_err(|_| "SSH credential helper input is unavailable")?;
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|file| file.take(1026).read_to_end(&mut bytes))
            .map_err(|_| "SSH credential helper input is unavailable")?;
        if bytes.len() > 1025 {
            return Err("SSH credential helper input exceeds its limit".into());
        }
        std::io::stdout()
            .write_all(&bytes)
            .and_then(|_| std::io::stdout().flush())
            .map_err(|_| "SSH credential helper output failed")?;
        return Ok(());
    }
    let mut port = 8362u16;
    let mut bind_address: std::net::IpAddr = "127.0.0.1".parse().unwrap();
    let mut directory = PathBuf::from("/usr/local/cumo");
    let mut stdio = false;
    let mut open = false;
    let mut update_nvd = false;
    let mut vendor_catalog: Option<(PathBuf, bool)> = None;
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--review-build-artifact" => {
                let path = args.next().ok_or("Missing build artifact path")?;
                if args.next().is_some(){return Err("Review one build artifact per invocation".into());}
                println!("{}", build_artifact::inspect(std::path::Path::new(&path))?);
                return Ok(());
            }
            "--bind" => {
                bind_address = parse_loopback_address(&args.next().ok_or("Missing bind address")?)?;
            }
            "--port" => {
                port = args
                    .next()
                    .ok_or("Missing port")?
                    .parse()
                    .map_err(|_| "Invalid port")?
            }
            "--data-dir" => directory = PathBuf::from(args.next().ok_or("Missing data directory")?),
            "--stdio" => stdio = true,
            "--open" => open = true,
            "--update-nvd" => update_nvd = true,
            "--build-vendor-catalog" => {
                vendor_catalog = Some((
                    PathBuf::from(args.next().ok_or("Missing vendor catalog directory")?),
                    false,
                ));
            }
            "--check-vendor-catalog" => {
                vendor_catalog = Some((
                    PathBuf::from(args.next().ok_or("Missing vendor catalog directory")?),
                    true,
                ));
            }
            "--version" | "-V" => {
                println!(
                    "Cumo {} · {} · AGPL-3.0-only\nhttps://github.com/cumakurt/cumo",
                    env!("CARGO_PKG_VERSION"),
                    env!("CARGO_PKG_AUTHORS")
                );
                return Ok(());
            }
            "--help" | "-h" => {
                println!(
                    "Cumo 0.1\nUsage: cumo --review-build-artifact FILE\n       cumo [--bind 127.0.0.1] [--port 8362] [--data-dir /usr/local/cumo] [--open] [--stdio] [--update-nvd] [--build-vendor-catalog DIR | --check-vendor-catalog DIR]\nBinds only loopback addresses. --open launches your browser. --stdio accepts JSON API requests without starting scans, updates or a server. --update-nvd refreshes the complete NVD mirror and exits. Normal server startup refreshes NVD in the background. --build-vendor-catalog regenerates the embedded vendor catalog from an operator-supplied directory; --check-vendor-catalog verifies it is current."
                );
                return Ok(());
            }
            _ => return Err(format!("Unknown argument: {arg}; use --help")),
        }
    }
    if stdio && update_nvd {
        return Err("--stdio and --update-nvd cannot be combined".into());
    }
    if let Some((source, check)) = vendor_catalog {
        if stdio || update_nvd {
            return Err("--build-vendor-catalog and --check-vendor-catalog run alone".into());
        }
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("resources");
        let summary = vendor_catalog::import::write(&source, &root, check)?;
        println!(
            "{}",
            if check {
                "Vendor catalog verified"
            } else {
                "Vendor catalog built"
            }
        );
        println!("{summary}");
        return Ok(());
    }
    let engine = engine::Engine::open(&directory)?;
    if update_nvd {
        let status = engine.nvd().update_blocking()?;
        println!(
            "NVD complete: {} source CVEs, {} indexed CVEs, {} product/version ranges across {} years",
            status.source_cves, status.indexed_cves, status.ranges, status.cached_years
        );
        return Ok(());
    }
    if stdio {
        for line in std::io::stdin().lock().lines() {
            let result = (|| -> Result<serde_json::Value, String> {
                let line = line.map_err(|e| e.to_string())?;
                if line.len() > MAX_BODY {
                    return Err("Request exceeds 16 MiB".into());
                }
                let request: serde_json::Value =
                    serde_json::from_str(&line).map_err(|e| e.to_string())?;
                let workspace = request["workspace"].as_str();
                dispatch_request(
                    &engine,
                    request["method"].as_str().ok_or("Missing method")?,
                    request["path"].as_str().ok_or("Missing path")?,
                    &serde_json::to_vec(&request["body"]).map_err(|e| e.to_string())?,
                    workspace,
                )
            })();
            println!(
                "{}",
                match result {
                    Ok(v) => serde_json::json!({"ok":true,"result":v}),
                    Err(e) => serde_json::json!({"ok":false,"error":e}),
                }
            );
        }
        return Ok(());
    }
    let address = std::net::SocketAddr::new(bind_address, port);
    let listener = TcpListener::bind(address).map_err(|e| format!("Listen on {address}: {e}"))?;
    let host = listener
        .local_addr()
        .map_err(|e| e.to_string())?
        .to_string();
    let mut secret = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut secret))
        .map_err(|e| format!("Generate session token: {e}"))?;
    let token = Arc::new(
        secret
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>(),
    );
    if let Err(error) = engine.nvd().start_periodic() {
        eprintln!("Automatic NVD update: {error}");
    }
    engine.start_workers();
    println!(
        "Cumo is ready: http://{host}\nData directory: {}",
        directory.display()
    );
    if open {
        std::process::Command::new("xdg-open")
            .arg(format!("http://{host}"))
            .spawn()
            .map_err(|e| format!("Open browser (server URL shown above): {e}"))?;
    }
    let (sender, receiver) = mpsc::sync_channel::<TcpStream>(16);
    let receiver = Arc::new(Mutex::new(receiver));
    for _ in 0..4 {
        let receiver = receiver.clone();
        let engine = engine.clone();
        let token = token.clone();
        let host = host.clone();
        thread::spawn(move || {
            loop {
                let stream = match receiver.lock() {
                    Ok(receiver) => receiver.recv(),
                    Err(_) => {
                        eprintln!("HTTP worker stopped: connection queue lock poisoned");
                        return;
                    }
                };
                let Ok(mut stream) = stream else {
                    return;
                };
                match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    serve(&mut stream, &engine, &host, &token)
                })) {
                    Ok(Ok(())) => {}
                    Ok(Err(error)) => eprintln!("HTTP connection: {error}"),
                    Err(payload) => eprintln!("HTTP connection panicked: {}", panic_message(&*payload)),
                }
            }
        });
    }
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = sender.try_send(s) {
                    eprintln!("Connection queue full: {e}");
                }
            }
            Err(e) => eprintln!("Accept connection: {e}"),
        }
    }
    Ok(())
}

fn panic_message(payload: &(dyn std::any::Any + Send)) -> &str {
    payload
        .downcast_ref::<&str>()
        .copied()
        .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
        .unwrap_or("non-string panic payload")
}

/// Only the backup upload may exceed MAX_BODY; non-POST requests carry no body.
fn request_body_limit(method: &str, path_base: &str) -> usize {
    match (method, path_base) {
        ("POST", "/api/operations/backups/upload") => 96 * 1024 * 1024,
        ("POST", _) => MAX_BODY,
        _ => 0,
    }
}

/// DNS-rebinding guard: Host must name the bound loopback socket, optionally as
/// `localhost` for the canonical loopback addresses, and any Origin must match it.
fn local_origin_allowed(bound: &str, host: Option<&str>, origin: Option<&str>) -> bool {
    let Some(host) = host else {
        return false;
    };
    let localhost_alias = ["127.0.0.1:", "[::1]:"]
        .iter()
        .find_map(|prefix| bound.strip_prefix(prefix))
        .is_some_and(|port| host.strip_prefix("localhost:") == Some(port));
    (host == bound || localhost_alias)
        && origin.is_none_or(|origin| origin.strip_prefix("http://") == Some(host))
}

fn attachment_header(mime: &str, filename: &str, length: usize) -> String {
    // Header parameters cannot contain quotes or line breaks. Current callers
    // pass constants or validated IDs, but keeping the sink safe means a future
    // caller cannot turn a filename into response-splitting input.
    let safe_filename: String = filename
        .chars()
        .filter(|character| !matches!(character, '"' | '\\' | '\r' | '\n'))
        .collect();
    let safe_filename = if safe_filename.is_empty() {
        "download"
    } else {
        &safe_filename
    };
    format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {mime}\r\nContent-Length: {length}\r\nContent-Disposition: attachment; filename=\"{safe_filename}\"\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\n\r\n"
    )
}

fn respond_attachment(
    stream: &mut TcpStream,
    mime: &str,
    filename: &str,
    body: &[u8],
) -> std::io::Result<()> {
    stream.write_all(attachment_header(mime, filename, body.len()).as_bytes())?;
    stream.write_all(body)
}

fn respond(stream: &mut TcpStream, status: u16, mime: &str, body: &[u8]) -> std::io::Result<()> {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        413 => "Payload Too Large",
        408 => "Request Timeout",
        429 => "Too Many Requests",
        _ => "Internal Server Error",
    };
    write!(
        stream,
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {mime}\r\nContent-Length: {}\r\nConnection: close\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nContent-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)
}

fn dispatch_request(
    engine: &engine::Engine,
    method: &str,
    path: &str,
    body: &[u8],
    workspace: Option<&str>,
) -> Result<serde_json::Value, String> {
    if method == "GET" && path == "/api/workspaces" {
        return engine.list();
    }
    if method == "POST" && path == "/api/workspaces" {
        let value: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| format!("Invalid request: {e}"))?;
        return engine.create(value["name"].as_str().unwrap_or(""));
    }
    if method == "POST" && path == "/api/workspaces/select" {
        let value: serde_json::Value =
            serde_json::from_slice(body).map_err(|e| format!("Invalid request: {e}"))?;
        return engine.select(value["id"].as_str().ok_or("Missing workspace id")?);
    }
    if method == "POST"
        && let Some(rest) = path.strip_prefix("/api/workspaces/")
        && let Some(id) = rest.strip_suffix("/delete")
    {
        return engine.delete(id);
    }
    let (entry, store) = engine.resolve(workspace)?;
    let mut value = api::dispatch(&store, method, path, body)?;
    if method == "GET" && matches!(path, "/api/state" | "/api/state?view=workspace") {
        value["workspace"] = serde_json::json!({
            "id": entry.id,
            "name": entry.name,
            "slug": entry.slug,
        });
        value["workspaces"] = engine.list()?["workspaces"].clone();
    }
    Ok(value)
}

fn serve(
    stream: &mut TcpStream,
    engine: &engine::Engine,
    host: &str,
    token: &str,
) -> std::io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    let deadline = Instant::now() + REQUEST_READ_DEADLINE;
    let mut request = Vec::new();
    let mut buffer = [0u8; 8192];
    let header_end = loop {
        if Instant::now() >= deadline {
            return respond(stream, 408, "text/plain", b"Request timed out");
        }
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            return Ok(());
        }
        request.extend_from_slice(&buffer[..n]);
        if let Some(index) = request.windows(4).position(|w| w == b"\r\n\r\n") {
            break index + 4;
        }
        if request.len() > 16384 {
            return respond(stream, 413, "text/plain", b"Headers too large");
        }
    };
    if header_end > 16384 {
        return respond(stream, 413, "text/plain", b"Headers too large");
    }
    let headers = String::from_utf8_lossy(&request[..header_end]).into_owned();
    let mut lines = headers.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("");
    let fields: Vec<_> = lines
        .filter_map(|line| line.split_once(':'))
        .map(|(k, v)| (k.to_ascii_lowercase(), v.trim()))
        .collect();
    let field = |name: &str| fields.iter().find(|(k, _)| k == name).map(|(_, v)| *v);
    // Compare the session token without an early exit so a local observer cannot
    // learn the prefix through response timing.
    let valid_token = |candidate: Option<&str>| {
        let Some(candidate) = candidate else {
            return false;
        };
        let (a, b) = (candidate.as_bytes(), token.as_bytes());
        if a.len() != b.len() {
            return false;
        }
        let mut difference = 0u8;
        for (left, right) in a.iter().zip(b) {
            difference |= left ^ right;
        }
        difference == 0
    };
    if !local_origin_allowed(host, field("host"), field("origin"))
        || field("sec-fetch-site") == Some("cross-site")
    {
        return respond(
            stream,
            403,
            "text/plain",
            b"Local same-origin access required",
        );
    }
    if field("transfer-encoding").is_some()
        || fields.iter().filter(|(k, _)| k == "content-length").count() > 1
    {
        return respond(stream, 400, "text/plain", b"Unsupported request framing");
    }
    let path_for_auth = path.split_once('?').map(|(base, _)| base).unwrap_or(path);
    let body_limit = request_body_limit(method, path_for_auth);
    let length = match field("content-length").unwrap_or("0").parse::<usize>() {
        Ok(n) if n <= body_limit => n,
        Ok(_) if body_limit == 0 => {
            return respond(stream, 413, "text/plain", b"Request body is only accepted for POST");
        }
        _ => {
            let message = format!(
                "Invalid content length or body exceeds {} MiB",
                body_limit / (1024 * 1024)
            );
            return respond(stream, 413, "text/plain", message.as_bytes());
        }
    };
    if method == "POST"
        && (!valid_token(field("x-cumo-token"))
            || !field("content-type")
                .unwrap_or("")
                .starts_with("application/json"))
    {
        return respond(
            stream,
            403,
            "text/plain",
            b"JSON and a valid session token are required",
        );
    }
    // Downloaded SMB evidence can contain credentials; anchors cannot carry a
    // header, so the client fetches it with the session token.
    if method == "GET"
        && path_for_auth.starts_with("/smb-files/")
        && !valid_token(field("x-cumo-token"))
    {
        return respond(
            stream,
            403,
            "text/plain",
            b"A valid session token is required for SMB evidence",
        );
    }
    // Dictionary documents include full credential rows; require the session token.
    if method == "GET"
        && path_for_auth.starts_with("/api/dictionaries/")
        && path_for_auth != "/api/dictionaries/"
        && !valid_token(field("x-cumo-token"))
    {
        return respond(
            stream,
            403,
            "text/plain",
            b"A valid session token is required for dictionary contents",
        );
    }
    request.reserve_exact((header_end + length).saturating_sub(request.len()));
    while request.len() < header_end + length {
        if Instant::now() >= deadline {
            return respond(stream, 408, "text/plain", b"Request timed out");
        }
        let n = stream.read(&mut buffer)?;
        if n == 0 {
            return respond(stream, 400, "text/plain", b"Incomplete body");
        }
        request.extend_from_slice(&buffer[..n]);
    }
    let workspace_query = path
        .split_once('?')
        .map(|(_, query)| query)
        .and_then(|query| {
            query.split('&').find_map(|part| {
                let (key, value) = part.split_once('=')?;
                (key == "workspace").then_some(value)
            })
        });
    let workspace_header = field("x-cumo-workspace").or(workspace_query);
    let path_base = path.split_once('?').map(|(base, _)| base).unwrap_or(path);
    let ad_attachment = method == "GET" && ad_reporting::binary_route(path_base);
    let smb_pdf = method == "GET" && path_base == "/api/smb-scan/report.pdf";
    if method == "GET"
        && (path_base == "/api/report.html"
            || path_base == "/api/report.pdf"
            || ad_attachment
            || smb_pdf)
    {
        stream.set_write_timeout(Some(Duration::from_secs(180)))?;
        let _slot = match LongJobSlot::acquire() {
            Ok(slot) => slot,
            Err(error) => {
                return respond(stream, 429, "text/plain; charset=utf-8", error.as_bytes());
            }
        };
        let pdf = path_base.starts_with("/api/report.pdf");
        let store = match engine.resolve(workspace_header) {
            Ok((_, store)) => store,
            Err(error) => {
                return respond(stream, 400, "text/plain; charset=utf-8", error.as_bytes());
            }
        };
        let rendered = if smb_pdf {
            smb_scan::report_pdf(&store, path)
                .map(|(filename, bytes)| ("application/pdf".to_owned(), filename, bytes))
        } else if ad_attachment {
            ad_reporting::binary_export(&store, path).map(|attachment| {
                (
                    attachment.mime.to_owned(),
                    attachment.filename.to_owned(),
                    attachment.bytes,
                )
            })
        } else if pdf {
            report::pdf_report(&store, path).map(|bytes| {
                (
                    "application/pdf".to_owned(),
                    "cumo-assessment.pdf".to_owned(),
                    bytes,
                )
            })
        } else {
            report::html_report(&store, path).map(|html| {
                (
                    "text/html; charset=utf-8".to_owned(),
                    "cumo-assessment.html".to_owned(),
                    html.into_bytes(),
                )
            })
        };
        return match rendered {
            Ok((mime, filename, bytes)) => respond_attachment(stream, &mime, &filename, &bytes),
            Err(error) => respond(stream, 400, "text/plain; charset=utf-8", error.as_bytes()),
        };
    }
    if method == "GET"
        && let Some(id) = path_base.strip_prefix("/backups/")
    {
        let result = engine.resolve(workspace_header).and_then(|(_, store)| {
            store
                .lock()
                .map_err(|_| "Workspace lock failed".to_string())
                .and_then(|db| backup::download(&db, id))
        });
        return match result {
            Ok(bytes) => respond_attachment(stream, "application/octet-stream", id, &bytes),
            Err(error) => respond(stream, 400, "text/plain", error.as_bytes()),
        };
    }
    if method == "GET"
        && let Some(rest) = path_base.strip_prefix("/smb-files/")
    {
        let parsed = rest
            .split_once('/')
            .and_then(|(scan_id, file_id)| Some((scan_id, file_id.parse::<u64>().ok()?)))
            .ok_or_else(|| "Invalid SMB evidence path".to_string());
        let result = parsed.and_then(|(scan_id, file_id)| {
            let (_, store) = engine.resolve(workspace_header)?;
            smb_scan::download_path(&store, scan_id, file_id)
        });
        return match result {
            Ok((name, bytes)) => {
                stream.set_write_timeout(Some(Duration::from_secs(60)))?;
                // The remote file name is untrusted header input; keep it ASCII
                // and let attachment_header strip quotes and line breaks.
                let filename: String = name
                    .chars()
                    .map(|character| {
                        if character.is_ascii_graphic() && character != '"' {
                            character
                        } else {
                            '_'
                        }
                    })
                    .collect();
                respond_attachment(stream, "application/octet-stream", &filename, &bytes)
            }
            Err(error) => respond(stream, 404, "text/plain", error.as_bytes()),
        };
    }
    if path_base.starts_with("/api/") {
        let long_job = path_base.ends_with("/recheck") || path_base == "/api/detection/verify";
        let _slot = if long_job {
            match LongJobSlot::acquire() {
                Ok(slot) => Some(slot),
                Err(error) => {
                    return respond(stream, 429, "text/plain; charset=utf-8", error.as_bytes());
                }
            }
        } else {
            None
        };
        let (status, value) = match dispatch_request(
            engine,
            method,
            path,
            &request[header_end..header_end + length],
            workspace_header,
        ) {
            Ok(v) => (200, v),
            Err(e) => (400, serde_json::json!({"error":e})),
        };
        return respond(
            stream,
            status,
            "application/json; charset=utf-8",
            value.to_string().as_bytes(),
        );
    }
    if method != "GET" {
        return respond(stream, 400, "text/plain", b"Use GET");
    }
    match path {
        _ if path_base.starts_with("/screenshots/") => {
            let name = path_base.trim_start_matches("/screenshots/");
            match engine.resolve(workspace_header).and_then(|(_, store)| {
                store
                    .lock()
                    .map_err(|_| "Workspace lock failed".to_string())
                    .and_then(|db| db.read_screenshot(name))
            }) {
                Ok(bytes) => respond(stream, 200, "image/png", &bytes),
                Err(_) => respond(stream, 404, "text/plain", b"Screenshot not found"),
            }
        }
        "/"=>respond(stream,200,"text/html; charset=utf-8",HTML.replace("__SESSION_TOKEN__",token).as_bytes()),
        "/license"=>respond(stream,200,"text/plain; charset=utf-8",include_bytes!("../LICENSE")),
        "/design.css"=>respond(stream,200,"text/css; charset=utf-8",DESIGN_CSS.as_bytes()),
        "/style.css"=>respond(stream,200,"text/css; charset=utf-8",CSS.as_bytes()),
        "/surface.js"=>respond(stream,200,"text/javascript; charset=utf-8",SURFACE_JS.as_bytes()),
        "/web-findings.js"=>respond(stream,200,"text/javascript; charset=utf-8",WEB_FINDINGS_JS.as_bytes()),
        "/surface.css"=>respond(stream,200,"text/css; charset=utf-8",SURFACE_CSS.as_bytes()),
        "/ad.js"=>respond(stream,200,"text/javascript; charset=utf-8",AD_JS.as_bytes()),
        "/smb-scan.js"=>respond(stream,200,"text/javascript; charset=utf-8",SMB_SCAN_JS.as_bytes()),
        "/scan-launcher.js"=>respond(stream,200,"text/javascript; charset=utf-8",SCAN_LAUNCHER_JS.as_bytes()),
        "/detection.js"=>respond(stream,200,"text/javascript; charset=utf-8",DETECTION_JS.as_bytes()),
        "/web-recorder.js"=>respond(stream,200,"text/javascript; charset=utf-8",WEB_RECORDER_JS.as_bytes()),
        "/assurance.js"=>respond(stream,200,"text/javascript; charset=utf-8",ASSURANCE_JS.as_bytes()),
        "/operations.js"=>respond(stream,200,"text/javascript; charset=utf-8",OPERATIONS_JS.as_bytes()),
        "/analysis.js"=>respond(stream,200,"text/javascript; charset=utf-8",ANALYSIS_JS.as_bytes()),
        "/app.js"=>respond(stream,200,"text/javascript; charset=utf-8",JS.as_bytes()),
        "/ux.js"=>respond(stream,200,"text/javascript; charset=utf-8",UX_JS.as_bytes()),
        "/icon-catalog.js"=>respond(stream,200,"text/javascript; charset=utf-8",ICON_CATALOG.as_bytes()),
        "/port-registry.js"=>respond(stream,200,"text/javascript; charset=utf-8",include_bytes!("../ui/port-registry.js")),
        "/technology-icons.js"=>respond(stream,200,"text/javascript; charset=utf-8",ICON_JS.as_bytes()),
        "/icon-attribution"=>respond(stream,200,"text/plain; charset=utf-8",concat!("Simple Icons\n",include_str!("../ui/catalog/LICENSE-SIMPLE-ICONS.md"),"\n",include_str!("../ui/catalog/TRADEMARKS.md"),"\nDashboard Icons\n",include_str!("../ui/catalog/LICENSE-DASHBOARD-ICONS.txt")).as_bytes()),
        "/favicon.svg"=>respond(stream,200,"image/svg+xml",br##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 40 40"><rect width="40" height="40" rx="12" fill="#167861"/><path d="M28 12a11 11 0 1 0 0 16" fill="none" stroke="white" stroke-width="3"/></svg>"##),
        _=>respond(stream,404,"text/plain",b"Not found"),
    }
}

fn parse_loopback_address(value: &str) -> Result<std::net::IpAddr, String> {
    let address: std::net::IpAddr = value
        .parse()
        .map_err(|_| "Bind address must be a loopback IP address")?;
    if !address.is_loopback() {
        return Err("Bind address must be a loopback IP address".into());
    }
    Ok(address)
}

#[cfg(test)]
mod curl_config_tests;

#[cfg(test)]
mod request_gate_tests {
    use super::{MAX_BODY, local_origin_allowed, panic_message, request_body_limit};

    #[test]
    fn large_body_limit_is_reserved_for_backup_upload_posts() {
        let upload = "/api/operations/backups/upload";
        assert_eq!(request_body_limit("POST", upload), 96 * 1024 * 1024);
        assert_eq!(request_body_limit("POST", "/api/workspaces"), MAX_BODY);
        assert_eq!(request_body_limit("GET", upload), 0);
        assert_eq!(request_body_limit("PUT", upload), 0);
        assert_eq!(request_body_limit("GET", "/api/state"), 0);
    }

    #[test]
    fn host_must_name_the_bound_loopback_socket() {
        let v4 = "127.0.0.1:8080";
        assert!(local_origin_allowed(v4, Some(v4), None));
        assert!(local_origin_allowed(v4, Some(v4), Some("http://127.0.0.1:8080")));
        assert!(local_origin_allowed(v4, Some("localhost:8080"), None));
        assert!(local_origin_allowed(v4, Some("localhost:8080"), Some("http://localhost:8080")));
        assert!(!local_origin_allowed(v4, None, None));
        assert!(!local_origin_allowed(v4, Some("localhost:8081"), None));
        assert!(!local_origin_allowed(v4, Some("attacker.example:8080"), None));
        assert!(!local_origin_allowed(v4, Some("localhost.attacker.example:8080"), None));
        assert!(!local_origin_allowed(v4, Some("[::1]:8080"), None));
        assert!(!local_origin_allowed(v4, Some("localhost:8080"), Some("http://127.0.0.1:8080")));
        assert!(!local_origin_allowed(v4, Some(v4), Some("http://attacker.example")));
        assert!(!local_origin_allowed(v4, Some(v4), Some("https://127.0.0.1:8080")));

        let v6 = "[::1]:8080";
        assert!(local_origin_allowed(v6, Some(v6), Some("http://[::1]:8080")));
        assert!(local_origin_allowed(v6, Some("localhost:8080"), Some("http://localhost:8080")));
        assert!(!local_origin_allowed(v6, Some("127.0.0.1:8080"), None));

        let other = "127.0.0.2:8080";
        assert!(local_origin_allowed(other, Some(other), None));
        assert!(!local_origin_allowed(other, Some("localhost:8080"), None));
    }

    #[test]
    fn panic_payloads_are_rendered_for_logging() {
        let literal = std::panic::catch_unwind(|| panic!("boom")).unwrap_err();
        assert_eq!(panic_message(&*literal), "boom");
        let formatted = std::panic::catch_unwind(|| panic!("code {}", 7)).unwrap_err();
        assert_eq!(panic_message(&*formatted), "code 7");
    }
}

#[cfg(test)]
mod attachment_header_tests {
    use super::attachment_header;

    #[test]
    fn header_parameters_cannot_inject_response_headers() {
        let header = attachment_header(
            "application/octet-stream",
            "report\r\nSet-Cookie: injected=\"x\"",
            4,
        );
        let disposition = header
            .lines()
            .find(|line| line.starts_with("Content-Disposition:"))
            .expect("attachment header must carry the disposition");
        assert_eq!(
            disposition,
            "Content-Disposition: attachment; filename=\"reportSet-Cookie: injected=x\""
        );
        assert!(!header.contains("\r\nSet-Cookie"));
        assert!(header.contains("Content-Length: 4"));
    }

    #[test]
    fn empty_filename_falls_back_to_a_stable_name() {
        let header = attachment_header("text/plain", "\r\n", 0);
        assert!(header.contains("filename=\"download\""));
    }
}
