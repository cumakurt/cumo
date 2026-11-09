// SPDX-License-Identifier: AGPL-3.0-only
//! Minimal, read-only protocol assessment. Raw protocol payloads are never persisted.
mod protocols;
mod transport;
use crate::{
    model::{Finding, FindingEvent, Service},
    store::now,
};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, net::SocketAddr};
pub use transport::{Native, sql_browser};
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Protocol {
    Ftp,
    Ssh,
    Ldap,
    Ldaps,
    Wmi,
    Nfs,
    NfsMount,
    Smb,
    Rdp,
    Vnc,
    Winrm,
    Mssql,
    Unknown,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub port_hints: BTreeMap<u16, Protocol>,
    pub sql_browser: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Observation {
    pub protocol: String,
    pub verification: String,
    pub version: Option<String>,
    pub tls: String,
    pub observed_at: u64,
    pub resolved_address: String,
    pub method: String,
    pub domain: String,
    pub ad_controller: bool,
    pub checks: Vec<Check>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    pub title: String,
    pub status: String,
    pub severity: String,
    pub reason: String,
    pub evidence: String,
    pub impact: String,
    pub remediation: String,
}
#[derive(Default)]
pub struct Wire {
    pub first: Vec<u8>,
    pub second: Vec<u8>,
    pub tls: String,
}
pub trait Transport {
    fn exchange(&mut self, protocol: Protocol) -> Result<Wire, String>;
}
pub const DEFAULT_PORTS: &str = "21,22,80,88,111,135,139,389,443,445,636,990,1433,2049,3268,3269,3389,5900,5985,5986,8080,8443,20048";
pub fn hint(port: u16, config: &Config) -> Protocol {
    config.port_hints.get(&port).copied().unwrap_or(match port {
        21 | 990 => Protocol::Ftp,
        22 => Protocol::Ssh,
        389 | 3268 => Protocol::Ldap,
        636 | 3269 => Protocol::Ldaps,
        135 => Protocol::Wmi,
        111 | 2049 => Protocol::Nfs,
        20048 => Protocol::NfsMount,
        139 | 445 => Protocol::Smb,
        3389 => Protocol::Rdp,
        5900..=5909 => Protocol::Vnc,
        80 | 443 | 5985 | 5986 | 8080 | 8443 => Protocol::Winrm,
        1433 => Protocol::Mssql,
        _ => Protocol::Unknown,
    })
}
pub fn validate(config: &Config) -> Result<(), String> {
    if config.port_hints.len() > 64 || config.port_hints.contains_key(&0) {
        return Err("Use at most 64 nonzero custom protocol port hints".into());
    }
    Ok(())
}
pub fn check(
    o: &mut Observation,
    id: &str,
    title: &str,
    status: &str,
    severity: &str,
    evidence: &str,
) {
    o.checks.push(Check{id:id.into(),title:title.into(),status:status.into(),severity:severity.into(),reason:if status=="confirmed_misconfiguration"{"Direct negotiation/configuration evidence"}else if status=="risk_indicator"{"Advertised capability requires applicability review"}else{"Evidence or authorized access is insufficient"}.into(),evidence:evidence.into(),impact:match id{"ssh_legacy"=>"Legacy algorithms may weaken negotiated connections.","vnc_none"=>"An unauthenticated desktop mode is advertised; no desktop was opened.","smb_signing"=>"Unsigned SMB sessions may be possible.","smb1"=>"SMB1 is a legacy protocol with limited security protections.","rdp_nla"=>"A security layer without CredSSP was selected; effective logon policy remains unverified.","tds_encryption"=>"The server did not require full session encryption in pre-login negotiation.","nfs_exports"=>"Broad export visibility may expose storage to unintended clients.","ftp_cleartext"=>"FTP can carry credentials without transport encryption unless TLS is enforced.",_=>"No exploitation or effective authorization outcome was established."}.into(),remediation:match id{"ssh_legacy"=>"Disable obsolete KEX/ciphers and prefer current algorithms after compatibility testing.","vnc_none"=>"Require strong authentication and an encrypted transport; restrict VNC access.","smb_signing"=>"Require SMB signing and validate client compatibility.","smb1"=>"Disable SMB1 after migrating dependent clients.","rdp_nla"=>"Require Network Level Authentication and trusted TLS certificates.","tds_encryption"=>"Require encrypted SQL Server connections with a trusted certificate.","nfs_exports"=>"Restrict exports to approved clients and verify server-side identity/root-squash policy.","ftp_cleartext"=>"Require FTPS or migrate to SFTP; disable plaintext authentication.",_=>"Review effective server configuration with the minimum authorized read access."}.into()});
}
pub fn assess(port: u16, config: &Config, t: &mut impl Transport) -> Observation {
    let p = hint(port, config);
    let mut o = Observation {
        protocol: format!("{p:?}"),
        verification: "possible_service".into(),
        tls: "not_assessed".into(),
        observed_at: now(),
        method: "Bounded native read-only negotiation; no authentication, session or file access"
            .into(),
        ..Default::default()
    };
    match t.exchange(p) {
        Ok(w) => {
            o.tls = if w.tls.is_empty() {
                "not_assessed".into()
            } else {
                w.tls.clone()
            };
            if protocols::parse(p, port, &w, &mut o).is_err() {
                check(
                    &mut o,
                    "identity",
                    "Protocol identity not established",
                    "not_assessed",
                    "info",
                    "Response did not satisfy the protocol parser; a port convention is not service proof",
                );
            }
        }
        Err(_) => check(
            &mut o,
            "transport",
            "Negotiation not assessed",
            "not_assessed",
            "info",
            "Connection, trust, permissions or time/byte budget prevented collection; raw error details are not retained",
        ),
    }
    o
}
pub fn service(address: SocketAddr, host: &str, config: &Config, interface: &str) -> Service {
    let mut native = Native::new(address, host, interface);
    let mut o = assess(address.port(), config, &mut native);
    o.resolved_address = address.ip().to_string();
    let mut fp = crate::fingerprint::Fingerprint {
        service_name: (o.verification == "protocol_verified").then(|| o.protocol.clone()),
        version: o.version.clone(),
        safe_observation: Some(o.clone()),
        resolved_address: Some(address.ip().to_string()),
        ..Default::default()
    };
    if o.protocol == "SSH" && o.version.is_some() {
        fp.product = Some("OpenSSH".into());
        fp.vendor = Some("openbsd".into());
    }
    Service {
        port: address.port(),
        protocol: "TCP".into(),
        name: o.protocol.clone(),
        evidence: format!(
            "{}; {}; {}",
            o.verification,
            o.method,
            o.checks
                .iter()
                .map(|c| c.evidence.as_str())
                .take(3)
                .collect::<Vec<_>>()
                .join("; ")
        ),
        basis: o.verification,
        fingerprint: fp,
        web_pages: vec![],
        web_probe_error: None,
        desktop_captures: Vec::new(),
        audit: Default::default(),
        exposure_observations: vec![],
    }
}
pub fn findings(host: &str, s: &Service) -> Vec<Finding> {
    let Some(o) = &s.fingerprint.safe_observation else {
        return vec![];
    };
    o.checks
        .iter()
        .filter(|c| ["risk_indicator", "confirmed_misconfiguration"].contains(&c.status.as_str()))
        .map(|c| {
            let rule_id = format!("safe-{}", c.id);
            let evidence = format!(
                "{} Evidence: {}. Impact: {}. Method: {}",
                c.reason, c.evidence, c.impact, o.method
            );
            Finding {
                id: format!("{host}:{}:{rule_id}", s.port),
                host: host.into(),
                port: s.port,
                title: c.title.clone(),
                severity: c.severity.clone(),
                evidence: evidence.clone(),
                recommendation: c.remediation.clone(),
                rule_id,
                status: "open".into(),
                history: vec![FindingEvent {
                    timestamp: o.observed_at,
                    action: "observed".into(),
                    status: "open".into(),
                    evidence,
                }],
                finding_type: c.status.clone(),
                confidence: o.verification.clone(),
                vulnerability_id: None,
                cvss_score: None,
                known_exploited: false,
                epss_score: None,
                epss_percentile: None,
                description: None,
                http_exchange: None,
                references: vec![],
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Mock {
        response: Option<Wire>,
    }
    impl Transport for Mock {
        fn exchange(&mut self, _: Protocol) -> Result<Wire, String> {
            self.response
                .take()
                .ok_or("private secret connection detail".into())
        }
    }
    #[test]
    fn timeout_and_denial_never_become_vulnerability_or_leak_raw_errors() {
        let o = assess(445, &Config::default(), &mut Mock { response: None });
        assert_eq!(o.verification, "possible_service");
        assert!(o.checks.iter().all(|c| c.status == "not_assessed"));
        assert!(
            !serde_json::to_string(&o)
                .unwrap()
                .contains("private secret")
        );
    }
    #[test]
    fn configured_extra_ports_use_the_same_protocol_parsers() {
        let config = Config {
            port_hints: BTreeMap::from([(2222, Protocol::Ssh)]),
            sql_browser: false,
        };
        let o = assess(
            2222,
            &config,
            &mut Mock {
                response: Some(Wire {
                    first: b"SSH-2.0-OpenSSH_9.6 secret-banner-tail\r\n".to_vec(),
                    ..Default::default()
                }),
            },
        );
        assert_eq!(o.verification, "protocol_verified");
        assert_eq!(o.version.as_deref(), Some("9.6"));
        assert!(
            !serde_json::to_string(&o)
                .unwrap()
                .contains("secret-banner-tail")
        );
    }
}
