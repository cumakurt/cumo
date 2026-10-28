// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]
//! Host-scoped external provider queries (fixture parsers + optional operator live GET).
use crate::{
    native_external_contract::{self, QueryConfig},
    protocol_checks::ResultRow,
};
use std::net::IpAddr;

pub(crate) struct Spec {
    behavior: &'static str,
    id: &'static str,
    title: &'static str,
    needs_key: bool,
}

macro_rules! specs {
    ($($behavior:literal => ($id:literal, $title:literal, $key:expr)),* $(,)?) => {
        &[ $(Spec { behavior: $behavior, id: $id, title: $title, needs_key: $key }),* ]
    };
}

const SPECS: &[Spec] = specs! {
    "asn-query" => ("native-asn-query", "BGP/ASN mapping query", false),
    "targets-asn" => ("native-targets-asn", "Target ASN summary query", false),
    "dns-blacklist" => ("native-dns-blacklist", "DNS blacklist listing query", false),
    "dns-zeustracker" => ("native-dns-zeustracker", "DNS Zeus tracker listing query", false),
    "hostmap-crtsh" => ("native-hostmap-crtsh", "Certificate transparency host map", false),
    "hostmap-robtex" => ("native-hostmap-robtex", "Robtex host map query", false),
    "http-google-malware" => ("native-http-google-malware", "Google Safe Browsing style malware URL check", true),
    "http-icloud-findmyiphone" => ("native-http-icloud-findmyiphone", "iCloud Find My iPhone HTTP probe", false),
    "http-icloud-sendmsg" => ("native-http-icloud-sendmsg", "iCloud send-message HTTP probe", false),
    "http-open-proxy" => ("native-http-open-proxy", "Open HTTP proxy indicator query", false),
    "http-proxy-brute" => ("native-http-proxy-brute", "HTTP proxy brute indicator query", false),
    "http-robtex-reverse-ip" => ("native-http-robtex-reverse-ip", "Robtex reverse IP query", false),
    "http-robtex-shared-ns" => ("native-http-robtex-shared-ns", "Robtex shared nameserver query", false),
    "http-virustotal" => ("native-http-virustotal", "VirusTotal report query", true),
    "http-xssed" => ("native-http-xssed", "XSSed archive query", false),
    "ip-geolocation-geoplugin" => ("native-ip-geolocation-geoplugin", "Geoplugin geolocation query", false),
    "ip-geolocation-ipinfodb" => ("native-ip-geolocation-ipinfodb", "IPInfoDB geolocation query", true),
    "ip-geolocation-map-bing" => ("native-ip-geolocation-map-bing", "Bing static map URL builder", true),
    "ip-geolocation-map-google" => ("native-ip-geolocation-map-google", "Google static map URL builder", true),
    "ip-geolocation-maxmind" => ("native-ip-geolocation-maxmind", "MaxMind geolocation query", true),
    "shodan-api" => ("native-shodan-api", "Shodan host API query", true),
    "tor-consensus-checker" => ("native-tor-consensus-checker", "Tor consensus exit query", false),
    "traceroute-geolocation" => ("native-traceroute-geolocation", "Traceroute geolocation enrichment query", false),
    "vulners" => ("native-vulners", "Vulners bulletin query", true),
    "whois-domain" => ("native-whois-domain", "WHOIS domain query", false),
    "whois-ip" => ("native-whois-ip", "WHOIS IP query", false),
};

pub fn parse_fixture(behavior: &str, body: &str) -> Result<Vec<String>, &'static str> {
    if body.len() > native_external_contract::MAX_BODY {
        return Err("Body exceeds cap");
    }
    let ok = match behavior {
        "asn-query" | "targets-asn" => {
            body.contains("Origin AS:")
                || body.contains("| Origin AS")
                || body.contains("as_number")
        }
        "dns-blacklist" | "dns-zeustracker" => {
            body.contains("listed") || body.contains("127.0.0.") || body.contains("\"listed\":")
        }
        "hostmap-crtsh" => {
            body.contains("common_name") || body.contains("\"cn\"") || body.contains("CN=")
        }
        "hostmap-robtex" | "http-robtex-reverse-ip" | "http-robtex-shared-ns" => {
            body.contains("robtex")
                || body.contains("\"rrname\"")
                || body.contains("\"rrdata\"")
                || body.contains("\"nserver\"")
                || (body.contains('{') && body.contains('}'))
        }
        "http-google-malware" => body.contains("malware") || body.contains("\"matches\""),
        "http-icloud-findmyiphone" | "http-icloud-sendmsg" => {
            body.contains("HTTP/1") && body.contains(" 200")
        }
        "http-open-proxy" | "http-proxy-brute" => {
            body.contains("Via:") || body.contains("proxy-agent") || body.contains("X-Proxy")
        }
        "http-virustotal" => {
            body.contains("\"positives\"")
                || body.contains("\"detected\"")
                || body.contains("positives")
        }
        "http-xssed" => body.contains("xss") || body.contains("XSS"),
        "ip-geolocation-geoplugin" | "ip-geolocation-ipinfodb" | "ip-geolocation-maxmind" => {
            body.contains("\"latitude\"")
                || body.contains("Latitude")
                || body.contains("geoplugin_latitude")
                || body.contains("\"lat\"")
        }
        "ip-geolocation-map-bing" | "ip-geolocation-map-google" => {
            body.starts_with("http://") || body.starts_with("https://")
        }
        "shodan-api" => body.contains("\"ports\"") || body.contains("\"data\""),
        "tor-consensus-checker" => {
            body.contains("Exit") || body.contains("\"exit\"") || body.contains("IsExit")
        }
        "traceroute-geolocation" => {
            body.contains("\"hop\"") || body.contains("hop ") || body.contains("\"latitude\"")
        }
        "vulners" => {
            body.contains("CVE-") || body.contains("\"bulletin\"") || body.contains("vulners")
        }
        "whois-domain" => body.contains("Domain Name:") || body.contains("\ndomain:"),
        "whois-ip" => body.contains("NetRange") || body.contains("inetnum"),
        _ => return Err("Unknown external host behavior"),
    };
    if !ok {
        return Err("Fixture body failed validation markers");
    }
    Ok(vec![
        body.lines()
            .next()
            .unwrap_or("record")
            .chars()
            .take(120)
            .collect(),
    ])
}

fn row_from_fixture(spec: &Spec, ads: Vec<String>) -> ResultRow {
    native_external_contract::observed(
        spec.id,
        spec.title,
        &format!(
            "Parsed {} provider advertisement(s) for {}; API key {}",
            ads.len(),
            spec.behavior,
            native_external_contract::REDACTED
        ),
        vec![("external_advertisements", ads)],
    )
}

pub fn run_one(
    spec: &Spec,
    ip: IpAddr,
    host: &str,
    config: &QueryConfig<'_>,
    timeout: std::time::Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    if let Some(row) = native_external_contract::gate(config, spec.id, spec.title) {
        return row;
    }
    if spec.needs_key && config.api_key.is_empty() {
        return native_external_contract::unassessed(
            spec.id,
            spec.title,
            "This provider requires external_service_api_key",
        );
    }
    if spec.behavior.starts_with("ip-geolocation-map-") && config.aux.is_empty() {
        return native_external_contract::unassessed(
            spec.id,
            spec.title,
            "Map builders require external_service_aux coordinates (lat,lon pairs)",
        );
    }
    let url = match native_external_contract::substitute(config.endpoint, ip, host, config.aux) {
        Ok(url) => url,
        Err(reason) => return native_external_contract::unassessed(spec.id, spec.title, reason),
    };
    match native_external_contract::fetch_bounded(&url, config.api_key, timeout, active) {
        Ok(body) => match parse_fixture(spec.behavior, &String::from_utf8_lossy(&body)) {
            Ok(ads) => row_from_fixture(spec, ads),
            Err(reason) => native_external_contract::unassessed(
                spec.id,
                spec.title,
                &format!("Live provider body failed fixture validation: {reason}"),
            ),
        },
        Err(reason) => native_external_contract::unassessed(
            spec.id,
            spec.title,
            &format!("Live provider query failed: {reason}"),
        ),
    }
}

pub fn probe_host(
    ip: IpAddr,
    host: &str,
    config: &QueryConfig<'_>,
    timeout: std::time::Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !config.enabled {
        return Vec::new();
    }
    SPECS
        .iter()
        .map(|spec| run_one(spec, ip, host, config, timeout, active))
        .collect()
}

pub fn rows_from_fixture(behavior: &str, body: &str) -> ResultRow {
    let spec = SPECS
        .iter()
        .find(|spec| spec.behavior == behavior)
        .unwrap_or_else(|| panic!("unknown behavior {behavior}"));
    row_from_fixture(spec, parse_fixture(behavior, body).expect("fixture"))
}

#[cfg(test)]
#[path = "native_external_host_tests.rs"]
mod tests;
