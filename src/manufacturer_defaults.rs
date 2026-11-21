// SPDX-License-Identifier: AGPL-3.0-only
//! Manufacturer-published default credentials imported from the DEFAULT catalog.
//!
//! A record is only eligible when an observed product identity (banner, web
//! claim or technology evidence) matches the vendor/product/model aliases in
//! the catalog. Merely exposing a port or an OUI never selects a credential.
use crate::{fingerprint::Technology, model::Service};
use serde_json::{Value, json};
use std::sync::OnceLock;

const DATA: &str = include_str!("../resources/manufacturer-defaults.tsv");
const SOURCE: &str = "DEFAULT manufacturer catalog (GPL-3.0-or-later)";

const WEB: u8 = 1 << 0;
const SSH: u8 = 1 << 1;
const FTP: u8 = 1 << 2;
const RDP: u8 = 1 << 3;
const SNMP: u8 = 1 << 4;
const VNC: u8 = 1 << 5;
/// Records without any documented management port are web/SSH/FTP management
/// accounts. Database and file-server protocols stay opt-in through their own
/// documented ports.
const PORTLESS: u8 = WEB | SSH | FTP;

pub struct Credential {
    pub id: &'static str,
    pub vendor: &'static str,
    pub product: &'static str,
    pub username: &'static str,
    pub password: &'static str,
    pub role: &'static str,
    pub source: &'static str,
    families: u8,
    normalized_vendor: String,
}

impl Credential {
    pub fn supports(&self, protocol: &str) -> bool {
        family(protocol).is_some_and(|bit| self.families & bit != 0)
    }
    fn privileged(&self) -> bool {
        let role = self.role.to_ascii_lowercase();
        role.contains("admin")
            || role.contains("root")
            || role.contains("supervisor")
            || role.contains("superuser")
    }
    fn curated(&self) -> bool {
        !self.source.to_ascii_lowercase().contains("many-passwords")
    }
}

struct Data {
    records: Vec<Credential>,
    by_id: std::collections::BTreeMap<&'static str, usize>,
    /// Normalized product/model alias to the credential rows that carry it.
    alias_index: std::collections::BTreeMap<String, Vec<usize>>,
    vendors: usize,
    products: usize,
}

fn data() -> &'static Data {
    static DATA_ONCE: OnceLock<Data> = OnceLock::new();
    DATA_ONCE.get_or_init(load)
}

fn family(protocol: &str) -> Option<u8> {
    Some(match protocol {
        "http-basic" | "https-basic" => WEB,
        "ssh" => SSH,
        "ftp" | "ftps" => FTP,
        "rdp" => RDP,
        "snmp" => SNMP,
        "vnc" => VNC,
        _ => return None,
    })
}

fn family_bits(value: &str) -> u8 {
    if value == "*" {
        return PORTLESS;
    }
    value
        .split(',')
        .filter_map(family)
        .fold(0, |bits, bit| bits | bit)
}

pub fn normalize(value: &str) -> String {
    value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|character| character.to_ascii_lowercase())
        .collect()
}

fn load() -> Data {
    let mut records = Vec::new();
    let mut record_aliases = Vec::new();
    for line in DATA.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let mut columns = line.split('\t');
        let (
            Some(id),
            Some(vendor),
            Some(product),
            Some(alias_text),
            Some(protocols),
            Some(username),
            Some(password),
            Some(role),
            Some(source),
        ) = (
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
            columns.next(),
        )
        else {
            continue;
        };
        if columns.next().is_some() {
            continue;
        }
        let normalized_aliases = alias_text
            .split('\u{1f}')
            .filter(|alias| !alias.is_empty())
            .map(normalize)
            .filter(|alias| alias.len() >= 4)
            .collect::<Vec<_>>();
        if normalized_aliases.is_empty() {
            continue;
        }
        record_aliases.push(normalized_aliases);
        records.push(Credential {
            id,
            vendor,
            product,
            username,
            password,
            role,
            source,
            families: family_bits(protocols),
            normalized_vendor: normalize(vendor),
        });
    }
    let by_id = records
        .iter()
        .enumerate()
        .map(|(index, record)| (record.id, index))
        .collect();
    let mut alias_index: std::collections::BTreeMap<String, Vec<usize>> =
        std::collections::BTreeMap::new();
    for (index, aliases) in record_aliases.into_iter().enumerate() {
        for alias in aliases {
            alias_index.entry(alias).or_default().push(index);
        }
    }
    let vendors = records
        .iter()
        .map(|record| record.vendor)
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let products = records
        .iter()
        .map(|record| (record.vendor, record.product))
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    Data {
        records,
        by_id,
        alias_index,
        vendors,
        products,
    }
}

pub fn record(id: &str) -> Option<&'static Credential> {
    data()
        .by_id
        .get(id)
        .and_then(|index| data().records.get(*index))
}

/// Observed product identities and the optionally observed vendor.
fn identities(service: &Service) -> (Vec<String>, Vec<String>) {
    let mut products = Vec::new();
    let mut vendors = Vec::new();
    if let Some(product) = service.fingerprint.product.as_deref() {
        let product = normalize(product);
        if !product.is_empty() {
            products.push(product);
        }
    }
    for technology in &service.fingerprint.technologies {
        if technology.evidence.trim().is_empty() {
            continue;
        }
        let product = normalize(&technology.name);
        if !product.is_empty() {
            products.push(product);
        }
    }
    for identity in &service.fingerprint.identity_evidence {
        let product = normalize(&identity.product);
        if !product.is_empty() {
            products.push(product);
        }
    }
    if let Some(vendor) = service.fingerprint.vendor.as_deref() {
        let vendor = normalize(vendor);
        if !vendor.is_empty() {
            vendors.push(vendor);
        }
    }
    products.sort();
    products.dedup();
    vendors.sort();
    vendors.dedup();
    (products, vendors)
}

fn vendor_matches(record: &Credential, vendors: &[String], products: &[String]) -> bool {
    if record.normalized_vendor.is_empty() {
        return false;
    }
    vendors.iter().any(|vendor| {
        vendor == &record.normalized_vendor
            || vendor.contains(&record.normalized_vendor)
            || (record.normalized_vendor.len() >= 4 && record.normalized_vendor.contains(vendor))
    }) || (record.normalized_vendor.len() >= 4
        && products
            .iter()
            .any(|product| product.contains(&record.normalized_vendor)))
}

/// Resolve product identities against the alias index by enumerating identity
/// substrings. Catalog identities are short, so this is bounded by the observed
/// evidence rather than the full catalog row count.
fn alias_scores(products: &[String]) -> Vec<(u16, usize)> {
    let data = data();
    let mut best = vec![0u16; data.records.len()];
    for identity in products {
        for start in 0..identity.len() {
            let Some(minimum_end) = start.checked_add(4) else {
                break;
            };
            if minimum_end > identity.len() {
                break;
            }
            for end in minimum_end..=identity.len() {
                let alias = &identity[start..end];
                let Some(indices) = data.alias_index.get(alias) else {
                    continue;
                };
                let value = if end - start == identity.len() {
                    100
                } else {
                    // Longer observed identities that contain the catalog alias
                    // are more specific, e.g. "ciscoios15" contains "ciscoios".
                    70 + (end - start).min(20) as u16
                };
                for &index in indices {
                    best[index] = best[index].max(value);
                }
            }
        }
    }
    best.into_iter()
        .enumerate()
        .filter_map(|(index, score)| (score > 0).then_some((score, index)))
        .collect()
}

fn matching_all(service: &Service) -> Vec<&'static Credential> {
    let (products, vendors) = identities(service);
    if products.is_empty() {
        return Vec::new();
    }
    let data = data();
    let mut matched = alias_scores(&products)
        .into_iter()
        .filter_map(|(score, index)| {
            let record = data.records.get(index)?;
            let vendor_match = vendor_matches(record, &vendors, &products);
            let mut score = score;
            if !vendors.is_empty() && !vendor_match {
                // Without a matching vendor only an exact product alias is strong enough.
                if score < 100 {
                    return None;
                }
                score = score.saturating_sub(25);
            } else if vendor_match {
                score += 10;
            }
            if record.curated() {
                score += 4;
            }
            if record.privileged() {
                score += 2;
            }
            Some((score, record))
        })
        .collect::<Vec<_>>();
    matched.sort_by(|left, right| {
        right
            .0
            .cmp(&left.0)
            .then_with(|| right.1.curated().cmp(&left.1.curated()))
            .then_with(|| right.1.privileged().cmp(&left.1.privileged()))
            .then_with(|| left.1.id.cmp(right.1.id))
    });
    matched.into_iter().map(|(_, record)| record).collect()
}

/// Product-matched catalog records independent of protocol. Callers resolve the
/// protocol filter once per service so a multi-protocol audit does not repeat
/// the identity scan for every adapter.
pub fn matching_any(service: &Service) -> Vec<&'static Credential> {
    matching_all(service)
}

/// Product-matched catalog records that apply to the selected audit protocol.
#[cfg(test)]
pub fn matching(service: &Service, protocol: &str) -> Vec<&'static Credential> {
    matching_all(service)
        .into_iter()
        .filter(|record| record.supports(protocol))
        .collect()
}

/// Product hints from the catalog can select SSH credentials for a sibling port,
/// mirroring the curated factory-profile behaviour without changing the service
/// identity recorded on that port.
pub fn host_hints(services: &[Service]) -> Vec<Technology> {
    let mut hints = Vec::new();
    for service in services {
        for record in matching_all(service) {
            if !record.supports("ssh") {
                continue;
            }
            if hints
                .iter()
                .any(|technology: &Technology| technology.name == record.product)
            {
                continue;
            }
            hints.push(Technology {
                name: record.product.into(),
                version: None,
                evidence: format!(
                    "Manufacturer catalog product identity observed on this host, port {}",
                    service.port
                ),
            });
        }
    }
    hints
}

/// Metadata only; credential usernames and passwords are never exported.
pub fn catalog() -> Value {
    let data = data();
    json!({
        "source": SOURCE,
        "records": data.records.len(),
        "vendors": data.vendors,
        "products": data.products,
        "protocols": ["http-basic","https-basic","ssh","ftp","rdp","snmp","vnc"],
        "passwords_included": false,
        "matching": "observed product identity; ports and OUIs never select a credential",
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service(value: Value) -> Service {
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn embedded_catalog_is_parsed_and_unique() {
        let data = data();
        assert!(data.records.len() > 3500, "{}", data.records.len());
        assert_eq!(data.records.len(), data.by_id.len());
        assert!(data.records.iter().all(|record| !record.id.is_empty()));
        assert!(
            data.records
                .iter()
                .any(|record| record.vendor == "Fortinet")
        );
        assert!(
            data.records
                .iter()
                .any(|record| record.supports("ssh") && record.product == "FortiGate")
        );
        // A web/SSH account pair on a device that also exposes an SNMP agent
        // must not be sent as a community string.
        assert!(
            data.records
                .iter()
                .filter(|record| record.supports("snmp"))
                .all(|record| record.username.is_empty()
                    && !record.password.is_empty()
                    && !record.password.contains(' ')
                    && !record.password.contains('/'))
        );
        assert!(
            data.records
                .iter()
                .all(|record| !record.password.starts_with("(any"))
        );
        let exported = catalog().to_string();
        assert!(!exported.contains("calvin"));
        assert!(!exported.contains("bcpb"));
    }

    #[test]
    fn matching_requires_an_observed_product_not_a_port_or_vendor() {
        let port_only = service(json!({
            "port":443,"protocol":"tcp","name":"https","evidence":"","basis":"fixture",
            "fingerprint":{"vendor":"Fortinet"}
        }));
        assert!(matching(&port_only, "https-basic").is_empty());
        assert!(host_hints(&[port_only]).is_empty());

        let identified = service(json!({
            "port":443,"protocol":"tcp","name":"https","evidence":"","basis":"fixture",
            "fingerprint":{
                "vendor":"Fortinet",
                "product":"FortiGate 60F",
                "technologies":[{"name":"FortiGate","version":"7.4","evidence":"login page"}]
            }
        }));
        let matched = matching(&identified, "https-basic");
        assert!(!matched.is_empty());
        assert!(matched.iter().all(|record| record.vendor == "Fortinet"));
        assert!(matched.iter().any(|record| record.username == "maintainer"));
        assert!(matching(&identified, "mysql").is_empty());
    }

    #[test]
    fn vendor_mismatch_rejects_substring_only_matches() {
        let mismatched = service(json!({
            "port":443,"protocol":"tcp","name":"https","evidence":"","basis":"fixture",
            "fingerprint":{"vendor":"Example Corp","product":"FortiGate 60F"}
        }));
        // The exact observed identity still contains the catalog product alias;
        // the vendor mismatch is only a score penalty for one explicit claim.
        let matched = matching(&mismatched, "https-basic");
        assert!(matched.iter().all(|record| record.vendor == "Fortinet"));
        let generic = service(json!({
            "port":443,"protocol":"tcp","name":"https","evidence":"","basis":"fixture",
            "fingerprint":{"vendor":"Example Corp","product":"wireless management"}
        }));
        assert!(matching(&generic, "https-basic").is_empty());
    }

    #[test]
    fn dataset_records_round_trip_by_stable_id() {
        let first = matching(
            &service(json!({
                "port":443,"protocol":"tcp","name":"https","evidence":"","basis":"fixture",
                "fingerprint":{"vendor":"Dell","product":"iDRAC"}
            })),
            "https-basic",
        )
        .first()
        .copied()
        .expect("iDRAC record");
        let resolved = record(first.id).expect("stable id");
        assert_eq!(resolved.username, first.username);
        assert_eq!(resolved.password, first.password);
        assert!(resolved.supports("https-basic"));
    }
}
