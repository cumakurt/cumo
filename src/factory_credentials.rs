// SPDX-License-Identifier: AGPL-3.0-only
//! Public, manufacturer-documented defaults; never inferred from a port or OUI.
use crate::{fingerprint::Technology, model::Service};
use serde_json::{Value, json};
pub struct Profile {
    pub id: &'static str,
    pub product: &'static str,
    pub aliases: &'static [&'static str],
    pub pairs: &'static [(&'static str, &'static str)],
    pub protocols: &'static [&'static str],
    pub path: &'static str,
    pub source: &'static str,
    pub condition: &'static str,
}
const SSH: &[&str] = &["ssh"];
const BASIC: &[&str] = &["http-basic", "https-basic"];
pub const PROFILES: &[Profile] = &[
    Profile {
        id: "fortigate-admin",
        product: "Fortinet FortiGate",
        aliases: &[
            "FortiGate",
            "FortiOS",
            "Fortinet FortiGate",
            "Fortinet FortiOS",
        ],
        pairs: &[("admin", "")],
        protocols: SSH,
        path: "/",
        source: "https://docs.fortinet.com/document/fortigate/7.6.6/administration-guide/99980/default-administrator-password",
        condition: "Factory admin account; password changes required by firmware are never performed.",
    },
    Profile {
        id: "routeros-legacy-admin",
        product: "MikroTik RouterOS",
        aliases: &["RouterOS", "MikroTik RouterOS"],
        pairs: &[("admin", "")],
        protocols: SSH,
        path: "/",
        source: "https://help.mikrotik.com/docs/spaces/RKB/pages/285147143/Default%20password",
        condition: "Legacy blank default only. New devices can use unique printed passwords, which are not guessed.",
    },
    Profile {
        id: "unifi-network-factory",
        product: "UniFi network device",
        aliases: &[
            "UniFi Network Device",
            "UniFi Access Point",
            "UniFi AP",
            "UniFi Switch",
        ],
        pairs: &[("ui", "ui"), ("ubnt", "ubnt")],
        protocols: SSH,
        path: "/",
        source: "https://help.ui.com/hc/en-us/articles/204909374-Connecting-to-UniFi-with-Debug-Tools-SSH",
        condition: "Before setup/adoption; adopted devices use configured or random SSH credentials.",
    },
    Profile {
        id: "unifi-console-factory",
        product: "UniFi console or gateway",
        aliases: &[
            "UniFi console or gateway",
            "UniFi Console",
            "UniFi Gateway",
            "UniFi Dream Machine",
            "UDM Pro",
            "UNVR",
            "CloudKey",
        ],
        pairs: &[("root", "ui"), ("root", "ubnt")],
        protocols: SSH,
        path: "/",
        source: "https://help.ui.com/hc/en-us/articles/204909374-Connecting-to-UniFi-with-Debug-Tools-SSH",
        condition: "Before setup; SSH is normally disabled on consoles. UXG configured credentials are not inferred.",
    },
    Profile {
        id: "idrac8-legacy-root",
        product: "Dell iDRAC8",
        aliases: &["iDRAC8", "iDRAC 8", "Dell iDRAC8", "Dell iDRAC 8"],
        pairs: &[("root", "calvin")],
        protocols: SSH,
        path: "/",
        source: "https://www.dell.com/support/manuals/en-ie/dell-idrac-service-module-2.0/idrac8_ug_pub-v1/logging-into-idrac?guid=guid-8675f9a5-e8be-470b-8d4d-47df4ff6f83e&lang=en-us",
        condition: "Documented iDRAC8 legacy default; no inference for iDRAC9 or unique system-label passwords.",
    },
    Profile {
        id: "cbs350-factory",
        product: "Cisco CBS350",
        aliases: &["CBS350", "Cisco CBS350", "Cisco Business 350"],
        pairs: &[("cisco", "cisco")],
        protocols: SSH,
        path: "/",
        source: "https://www.cisco.com/c/en/us/td/docs/switches/lan/csbms/CBS_250_350/Administration-Guide/cbs-350/cbs_350_chapter_01.html",
        condition: "Factory credentials only; first-login password changes are never performed.",
    },
    Profile {
        id: "rabbitmq-factory-guest",
        product: "RabbitMQ management",
        aliases: &["RabbitMQ", "RabbitMQ Management"],
        pairs: &[("guest", "guest")],
        protocols: BASIC,
        path: "/api/whoami",
        source: "https://www.rabbitmq.com/docs/access-control",
        condition: "Default guest access is normally loopback-only. Read-only management API; no AMQP session or configuration change.",
    },
    Profile {
        id: "activemq-classic-factory",
        product: "Apache ActiveMQ Classic",
        aliases: &["ActiveMQ Classic", "Apache ActiveMQ Classic"],
        pairs: &[("admin", "admin")],
        protocols: BASIC,
        path: "/admin/",
        source: "https://activemq.apache.org/components/classic/documentation/web-console",
        condition: "Classic web console with HTTP Basic. Artemis and unrelated products do not match.",
    },
];
fn normalized(value: &str) -> String {
    value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect()
}
pub fn profile(id: &str) -> Option<&'static Profile> {
    PROFILES.iter().find(|p| p.id == id)
}
pub fn matching(service: &Service) -> Vec<&'static Profile> {
    let identities = service
        .fingerprint
        .product
        .iter()
        .map(String::as_str)
        .chain(
            service
                .fingerprint
                .technologies
                .iter()
                .filter(|t| !t.evidence.trim().is_empty())
                .map(|t| t.name.as_str()),
        )
        .map(normalized)
        .collect::<Vec<_>>();
    PROFILES
        .iter()
        .filter(|p| {
            p.aliases.iter().any(|alias| {
                let alias = normalized(alias);
                identities.iter().any(|v| v == &alias)
            })
        })
        .collect()
}
pub fn host_hints(services: &[Service]) -> Vec<Technology> {
    let mut hints = Vec::new();
    for service in services {
        for profile in matching(service) {
            if !profile.protocols.contains(&"ssh") {
                continue;
            }
            if !hints.iter().any(|t: &Technology| t.name == profile.product) {
                hints.push(Technology {
                    name: profile.product.into(),
                    version: None,
                    evidence: format!(
                        "Product identity observed on this host, port {}",
                        service.port
                    ),
                });
            }
        }
    }
    for hint in crate::manufacturer_defaults::host_hints(services) {
        if !hints
            .iter()
            .any(|existing: &Technology| existing.name == hint.name)
        {
            hints.push(hint);
        }
    }
    hints
}
pub fn catalog() -> Value {
    json!({"profiles":PROFILES.iter().map(|p|json!({"id":p.id,"product":p.product,"aliases":p.aliases,"protocols":p.protocols,"path":p.path,"reference":p.source,"condition":p.condition,"candidate_count":p.pairs.len()})).collect::<Vec<_>>(),"manufacturer_defaults":crate::manufacturer_defaults::catalog(),"passwords_included":false})
}
#[cfg(test)]
mod tests {
    use super::*;
    fn service(product: &str) -> Service {
        serde_json::from_value(json!({"port":443,"protocol":"tcp","name":"https","evidence":"","basis":"fixture","fingerprint":{"product":product}})).unwrap()
    }
    #[test]
    fn profiles_are_scoped_documented_and_do_not_export_passwords() {
        let mut ids = std::collections::BTreeSet::new();
        for p in PROFILES {
            assert!(ids.insert(p.id));
            assert!(p.source.starts_with("https://"));
            assert!(p.path.starts_with('/'));
            assert!(!p.pairs.is_empty());
            assert!(p.pairs.len() <= 2);
            for alias in p.aliases {
                assert!(
                    matching(&service(alias))
                        .iter()
                        .any(|candidate| candidate.id == p.id)
                );
            }
        }
        for unknown in [
            "Fortinet",
            "Cisco",
            "Dell",
            "iDRAC9",
            "ActiveMQ Artemis",
            "nginx",
            "not FortiGate",
        ] {
            assert!(matching(&service(unknown)).is_empty(), "{unknown}");
        }
        let mut port_only = service("");
        port_only.fingerprint.vendor = Some("Fortinet".into());
        assert!(matching(&port_only).is_empty());
        let value = catalog();
        assert_eq!(value["profiles"].as_array().unwrap().len(), 8);
        assert!(!value.to_string().contains("calvin"));
    }
}

/// Explicit page/header product claims, separate from an authentication result.
pub fn observe_http(header: &str, body: &str, result: &mut crate::fingerprint::Fingerprint) {
    let lower = body.to_ascii_lowercase();
    let title = lower
        .split_once("<title>")
        .and_then(|(_, rest)| rest.split_once("</title>"))
        .map(|(title, _)| title.trim())
        .unwrap_or("");
    let server = header
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .find(|(key, _)| key.eq_ignore_ascii_case("server"))
        .map(|(_, value)| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let claims = [
        (
            "Fortinet FortiGate",
            "Fortinet",
            title == "fortigate" && lower.contains("<form"),
        ),
        (
            "MikroTik RouterOS",
            "MikroTik",
            server == "routeros" || (title.starts_with("routeros") && lower.contains("webfig")),
        ),
        (
            "RabbitMQ Management",
            "Broadcom",
            title == "rabbitmq management",
        ),
        (
            "Apache ActiveMQ Classic",
            "Apache Software Foundation",
            matches!(
                title,
                "activemq classic" | "apache activemq classic" | "activemq console"
            ) && lower.contains("/admin/")
                && !lower.contains("artemis"),
        ),
        (
            "Dell iDRAC8",
            "Dell",
            matches!(
                title,
                "idrac8" | "dell idrac8" | "integrated dell remote access controller 8"
            ),
        ),
        (
            "Cisco CBS350",
            "Cisco",
            matches!(title, "cbs350" | "cisco business 350" | "cisco cbs350"),
        ),
    ];
    for (name, vendor, matched) in claims {
        if !matched {
            continue;
        }
        let proof = format!(
            "Observed explicit HTTP product claim: {name}; product identity is not an authentication result"
        );
        if !result.technologies.iter().any(|t| t.name == name) {
            result.technologies.push(Technology {
                name: name.into(),
                version: None,
                evidence: proof.clone(),
            });
        }
        if result.product.is_none() {
            result.product = Some(name.into());
            result.vendor = Some(vendor.into());
        }
        if !result.evidence.contains(&proof) {
            result.evidence.push(proof);
        }
    }
}

#[cfg(test)]
mod identity_tests {
    use super::*;
    #[test]
    fn http_claims_require_product_markers_and_remain_observations() {
        let mut f = crate::fingerprint::Fingerprint::default();
        observe_http(
            "HTTP/1.1 200 OK\r\nServer: nginx",
            "<title>RabbitMQ Management</title>",
            &mut f,
        );
        assert_eq!(f.product.as_deref(), Some("RabbitMQ Management"));
        assert!(!f.evidence[0].contains("guest"));
        let mut f = crate::fingerprint::Fingerprint::default();
        observe_http(
            "HTTP/1.1 200 OK",
            "<title>Example</title><p>FortiGate RabbitMQ Cisco default passwords</p>",
            &mut f,
        );
        assert!(f.technologies.is_empty());
        let mut f = crate::fingerprint::Fingerprint::default();
        observe_http(
            "HTTP/1.1 200 OK",
            "<title>FortiGate</title><form action=\"/login\"></form>",
            &mut f,
        );
        assert_eq!(f.product.as_deref(), Some("Fortinet FortiGate"));
    }
    #[test]
    fn host_hints_select_profiles_without_rewriting_port_identity() {
        let web:Service=serde_json::from_value(json!({"port":443,"protocol":"tcp","name":"https","evidence":"","basis":"fixture","fingerprint":{"product":"FortiGate"}})).unwrap();
        let mut ssh:Service=serde_json::from_value(json!({"port":22,"protocol":"tcp","name":"ssh","evidence":"","basis":"fixture","fingerprint":{"product":"OpenSSH"}})).unwrap();
        ssh.fingerprint.technologies.extend(host_hints(&[web]));
        assert_eq!(ssh.fingerprint.product.as_deref(), Some("OpenSSH"));
        assert_eq!(matching(&ssh)[0].id, "fortigate-admin");
    }
}
