// SPDX-License-Identifier: AGPL-3.0-only
//! Evidence-based, unauthenticated service metadata. Unknown values stay unknown.
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, sync::mpsc, thread, time::Duration};

#[path = "observe.rs"]
mod observe;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Technology {
    pub name: String,
    pub version: Option<String>,
    pub evidence: String,
}

/// Observed software package with an ecosystem suitable for OSV / advisory lookup.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct PackageEvidence {
    pub ecosystem: String,
    pub name: String,
    pub version: String,
    pub evidence: String,
    /// Exact versioned identifier supplied by the original inventory document,
    /// including any qualifiers. A network guess must not populate this field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    /// Debian advisories identify source packages; binary-only rebuilds can have another revision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub debian_source: Option<(String, String)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Fingerprint {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rule_evaluations: Vec<crate::vulnerability::RuleEvaluation>,
    pub identity_evidence: Vec<crate::native_metadata::Identity>,
    pub service_detection: Option<crate::service_probe::Detection>,
    pub safe_observation: Option<crate::safe_scan::Observation>,
    pub resolved_address: Option<String>,
    /// Exact operator-supplied CPE inventory, separate from network hints.
    pub inventory_cpes: Vec<String>,
    pub inventory_checks: Vec<crate::remote_inventory::Check>,
    pub protocol_checks: Vec<crate::protocol_checks::ResultRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub web_scans: Vec<crate::web_scanner::Report>,
    pub detection_checks: Vec<crate::detection::ProbeOutcome>,
    pub certificate: Option<crate::tls::CertificateInfo>,
    pub mac_address: Option<String>,
    pub hardware_vendor: Option<String>,
    pub service_name: Option<String>,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub operating_system: Option<String>,
    /// `unverified_hint`, `consistent_hints`, `conflicting`, or empty when no OS signal.
    #[serde(default)]
    pub os_confidence: String,
    /// Coarse device class from product/vendor/service keywords (not from OUI alone as OS).
    #[serde(default)]
    pub device_class: Option<String>,
    pub os_hints: Vec<crate::identification::OsHint>,
    /// TCP/IP traits observed from the SYN-ACK during packet-capture discovery.
    #[serde(default)]
    pub tcp_stack: Option<crate::advanced::TcpStackObservation>,
    pub edge_services: Vec<crate::identification::EdgeSignal>,
    pub fid: Option<String>,
    pub web_fids: std::collections::BTreeMap<String, String>,
    /// Redacted wire-header evidence from discovery, keyed by the observed scheme.
    #[serde(skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub web_probe_exchanges: std::collections::BTreeMap<String, crate::model::HttpExchange>,
    pub hostname: Option<String>,
    pub technologies: Vec<Technology>,
    /// Package observations with ecosystem+name+version (OSV candidates).
    #[serde(default)]
    pub packages: Vec<PackageEvidence>,
    /// Deduplicated product/version inventory candidates derived from evidence.
    /// Version candidates stay distinct from exposure observations and verified issues.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub product_inventory: Vec<crate::identification::ProductRecord>,
    pub evidence: Vec<String>,
    pub errors: Vec<String>,
}

pub fn enrich(host: &str, address: SocketAddr, service: &crate::model::Service) -> Fingerprint {
    enrich_on(host, address, service, "")
}
pub fn enrich_on(
    host: &str,
    address: SocketAddr,
    service: &crate::model::Service,
    interface: &str,
) -> Fingerprint {
    let (sender, receiver) = mpsc::channel();
    let host = crate::targets::Target::parse(host)
        .map(|t| t.host)
        .unwrap_or_else(|_| host.to_owned());
    let ip = address.ip().to_string();
    let port = address.port();
    let name = service.name.clone();
    let evidence = service.evidence.clone();
    let pages = service.web_pages.clone();
    let interface = interface.to_owned();
    // Inherit scan pacing so fingerprint TCP/HTTP work counts against the same
    // rate and concurrency limits as the rest of the task. observe::run already
    // bounds itself to ~9.5s; joining after the channel wait reaps that worker.
    let pacing = crate::scan_runtime::live::current();
    let worker = thread::spawn(move || {
        let _pacing = crate::scan_runtime::live::enter(pacing);
        let _ = sender.send(observe::run(
            &host, &ip, port, &name, &evidence, &pages, &interface,
        ));
    });
    let fingerprint = receiver
        .recv_timeout(Duration::from_secs(12))
        .unwrap_or_else(|_| Fingerprint {
            errors: vec!["Fingerprint observation exceeded 12 seconds".into()],
            ..Fingerprint::default()
        });
    let _ = worker.join();
    fingerprint
}
