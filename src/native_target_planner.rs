// SPDX-License-Identifier: AGPL-3.0-only
//! Offline target preparation. No resolution, scan, task creation or network I/O.
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
const LIMIT: usize = 128;
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Xml,
    ObservedPath,
    Ipv6Eui64,
    Ipv4InIpv6,
    Ipv6Suffixes,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub mode: Mode,
    #[serde(default)]
    pub prefix: String,
    pub values: String,
    #[serde(default)]
    pub exclusions: String,
    #[serde(default)]
    pub align_left: bool,
    #[serde(default = "default_host_state")]
    pub host_state: String,
    #[serde(default = "default_family")]
    pub address_family: String,
    #[serde(default)]
    pub segments: Option<u8>,
}
fn default_host_state() -> String {
    "up".into()
}
fn default_family() -> String {
    "all".into()
}

pub const WORKFLOWS: [(&str, &str); 5] = [
    ("targets-xml", "xml"),
    ("targets-traceroute", "observed_path"),
    ("targets-ipv6-eui64", "ipv6_eui64"),
    ("targets-ipv6-map4to6", "ipv4_in_ipv6"),
    ("targets-ipv6-wordlist", "ipv6_suffixes"),
];

const SUFFIX_WORDS: &str =
    "1\n2\n10\n20\n100\n200\ncafe\nbeef\ndead\nface\nfeed\ndead:beef\ncafe:babe\nbead\nf00d\nbabe";

#[derive(Serialize)]
pub struct Prepared {
    pub targets: Vec<String>,
    pub excluded: usize,
    pub duplicates: usize,
    pub network_requests: usize,
    pub task_created: bool,
    pub limitations: Vec<String>,
}
fn unicast(ip: IpAddr) -> bool {
    !ip.is_unspecified() && !ip.is_multicast() && !matches!(ip,IpAddr::V4(ip) if ip.is_broadcast())
}
fn prefix(text: &str) -> Result<(u128, u8), String> {
    let (address, bits) = text
        .split_once('/')
        .ok_or("Specify an explicit IPv6 network prefix")?;
    let address: Ipv6Addr = address.parse().map_err(|_| "Invalid IPv6 prefix address")?;
    let bits: u8 = bits.parse().map_err(|_| "Invalid IPv6 prefix length")?;
    if !(16..=120).contains(&bits) || address.is_multicast() {
        return Err("IPv6 prefix requires 16–120 bits and a non-multicast network".into());
    }
    let number = u128::from(address);
    let mask = u128::MAX << (128 - bits);
    if number & !mask != 0 {
        return Err("IPv6 prefix must have zero host bits".into());
    }
    Ok((number, bits))
}
fn tokens(text: &str) -> Result<Vec<&str>, String> {
    let values: Vec<_> = text
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|v| !v.is_empty())
        .collect();
    if values.is_empty() || values.len() > LIMIT {
        return Err(
            "Provide 1–128 explicit input values; ranges and automatic expansion are unsupported"
                .into(),
        );
    }
    Ok(values)
}
fn mac(text: &str) -> Result<[u8; 6], String> {
    let delimiter = if text.contains(':') { ':' } else { '-' };
    let parts: Vec<_> = text.split(delimiter).collect();
    if parts.len() != 6
        || parts
            .iter()
            .any(|p| p.len() != 2 || !p.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("MAC values require six two-digit hexadecimal octets".into());
    }
    let mut result = [0; 6];
    for (out, input) in result.iter_mut().zip(parts) {
        *out = u8::from_str_radix(input, 16).map_err(|_| "Invalid MAC octet")?;
    }
    if result == [0; 6] || result[0] & 1 != 0 {
        return Err("MAC values must identify an explicit nonzero unicast interface".into());
    }
    Ok(result)
}
fn attribute<'a>(node: &'a crate::native_xml::Element, key: &str) -> Option<&'a str> {
    node.attributes
        .get(&(String::new(), key.into()))
        .map(String::as_str)
}
fn xml_hosts(
    node: &crate::native_xml::Element,
    out: &mut Vec<IpAddr>,
    state: &str,
    family: &str,
) -> Result<(), String> {
    if !node.uri.is_empty() {
        return Ok(());
    }
    if node.name == "host" {
        let statuses: Vec<_> = node
            .children
            .iter()
            .filter(|c| c.uri.is_empty() && c.name == "status")
            .collect();
        if statuses.len() > 1 {
            return Err("XML host contains ambiguous status records".into());
        }
        if statuses.first().and_then(|n| attribute(n, "state")) != Some(state) {
            return Ok(());
        }
        for address in node
            .children
            .iter()
            .filter(|c| c.uri.is_empty() && c.name == "address")
        {
            let kind = attribute(address, "addrtype");
            if kind.is_some_and(|k| !matches!(k, "ipv4" | "ipv6")) {
                continue;
            }
            let value: IpAddr = attribute(address, "addr")
                .ok_or("XML address lacks addr")?
                .parse()
                .map_err(|_| "XML host contains an invalid literal IP address")?;
            if kind.is_some_and(|k| (k == "ipv6") != value.is_ipv6()) || !unicast(value) {
                return Err("XML address type or unicast scope is invalid".into());
            }
            if (family == "ipv4" && value.is_ipv6()) || (family == "ipv6" && value.is_ipv4()) {
                continue;
            }
            if out.len() == LIMIT {
                return Err("XML target preparation exceeds 128 addresses".into());
            }
            out.push(value);
        }
        return Ok(());
    }
    for child in &node.children {
        xml_hosts(child, out, state, family)?;
    }
    Ok(())
}
pub fn prepare(request: Request) -> Result<Prepared, String> {
    if request.prefix.len() > 640 {
        return Err("Target preparation accepts at most eight IPv6 prefixes".into());
    }
    if !["all", "ipv4", "ipv6"].contains(&request.address_family.as_str())
        || !["up", "down", "unknown"].contains(&request.host_state.as_str())
        || request.segments.is_some_and(|n| !(1..=7).contains(&n))
    {
        return Err("Invalid target preparation family, host state or suffix segment count".into());
    }
    if !matches!(request.mode, Mode::Xml)
        && (request.address_family != "all" || request.host_state != "up")
    {
        return Err("Host-state and address-family filters apply only to XML preparation".into());
    }
    if !matches!(request.mode, Mode::Ipv6Suffixes) && request.segments.is_some() {
        return Err("Suffix segment count applies only to IPv6 suffix preparation".into());
    }
    if matches!(request.mode, Mode::Xml | Mode::ObservedPath) {
        return prepare_one(request);
    }
    let prefixes: Vec<_> = request
        .prefix
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
        .collect();
    if prefixes.is_empty() || prefixes.len() > 8 {
        return Err("Provide one to eight explicit IPv6 network prefixes".into());
    }
    let mut result = Prepared {
        targets: Vec::new(),
        excluded: 0,
        duplicates: 0,
        network_requests: 0,
        task_created: false,
        limitations: Vec::new(),
    };
    let mut unique = BTreeSet::new();
    let mut generated = 0;
    for prefix in prefixes {
        let mut input = request.clone();
        input.prefix = prefix.into();
        let prepared = prepare_one(input)?;
        generated += prepared.targets.len() + prepared.excluded + prepared.duplicates;
        if generated > LIMIT {
            return Err("Combined target preparation exceeds 128 candidates".into());
        }
        result.excluded += prepared.excluded;
        result.duplicates += prepared.duplicates;
        for target in prepared.targets {
            if !unique.insert(
                target
                    .parse::<IpAddr>()
                    .map_err(|_| "Prepared target is not a literal IP address")?,
            ) {
                result.duplicates += 1;
            }
        }
        if result.limitations.is_empty() {
            result.limitations = prepared.limitations;
        }
    }
    result.targets = unique.into_iter().map(|ip| ip.to_string()).collect();
    Ok(result)
}

fn ipv4_candidates(input: &str) -> Result<Vec<Ipv4Addr>, String> {
    let mut addresses = Vec::new();
    for token in tokens(input)? {
        if let Some((address, bits)) = token.split_once('/') {
            let address: Ipv4Addr = address
                .parse()
                .map_err(|_| "Invalid IPv4 network address")?;
            let bits: u32 = bits.parse().map_err(|_| "Invalid IPv4 network length")?;
            if !(25..=32).contains(&bits) {
                return Err("IPv4 network input is limited to /25 through /32".into());
            }
            let count = 1usize << (32 - bits);
            if addresses.len() + count > LIMIT {
                return Err("IPv4 input exceeds 128 addresses".into());
            }
            let base = u32::from(address);
            if base & (count as u32 - 1) != 0 {
                return Err("IPv4 network input requires zero host bits".into());
            }
            addresses.extend((0..count).map(|offset| Ipv4Addr::from(base + offset as u32)));
        } else {
            if addresses.len() == LIMIT {
                return Err("IPv4 input exceeds 128 addresses".into());
            }
            addresses.push(token.parse().map_err(
                |_| "IPv4 embedding accepts literal addresses or bounded CIDR networks",
            )?);
        }
    }
    Ok(addresses)
}

fn prepare_one(request: Request) -> Result<Prepared, String> {
    if request.values.len() > 32768 || request.prefix.len() > 80 || request.exclusions.len() > 4096
    {
        return Err("Target preparation exceeds bounded input limits".into());
    }
    let exclusions = crate::targets::NetworkScope::from_exclusions(&request.exclusions)?;
    let mut values = Vec::new();
    let limit = match request.mode {
        Mode::Xml => {
            if !request.prefix.is_empty() || request.align_left {
                return Err("XML preparation accepts no prefix or suffix alignment".into());
            }
            let root = crate::native_xml::parse(request.values.as_bytes()).ok_or(
                "XML must be complete bounded UTF-8 metadata without DTD or external entities",
            )?;
            xml_hosts(
                &root,
                &mut values,
                &request.host_state,
                &request.address_family,
            )?;
            "Only unqualified host/status/address[addr] literal IP records matching the explicitly selected state and address family are imported. Other XML fields, MAC addresses and remote links are ignored; reports are untrusted advertisements, not current reachability evidence."
        }
        Mode::ObservedPath => {
            if !request.prefix.is_empty() || request.align_left {
                return Err("Observed-path preparation accepts no IPv6 prefix or alignment".into());
            }
            let reports: Vec<crate::network_path::Report> = if request
                .values
                .trim_start()
                .starts_with('[')
            {
                serde_json::from_str(&request.values).map_err(|_| "Provide one native network-path JSON report or an array of up to four reports")?
            } else {
                vec![
                    serde_json::from_str(&request.values)
                        .map_err(|_| "Provide one complete native network-path JSON report")?,
                ]
            };
            if reports.is_empty() || reports.len() > 4 {
                return Err("Observed-path preparation accepts one to four reports".into());
            }
            for report in reports {
                if !crate::network_path::valid(&report)
                    || !matches!(report.status.as_str(), "complete" | "partial")
                {
                    return Err("Only valid complete/partial path reports with literal target/hop addresses are supported".into());
                }
                let mut previous = 0;
                for hop in report.hops {
                    if hop.ttl <= previous {
                        return Err(
                            "Path hop TTLs must be distinct and increasing within each report"
                                .into(),
                        );
                    }
                    previous = hop.ttl;
                    if let Some(address) = hop.address {
                        let ip: IpAddr = address
                            .parse()
                            .map_err(|_| "Path hop is not a literal IP address")?;
                        if !unicast(ip) {
                            return Err("Path candidates must be unicast literal addresses".into());
                        }
                        values.push(ip);
                    }
                }
            }
            "Only explicitly imported hop-address observations from up to four native complete/partial network-path reports are prepared. Missing hops, target fields, latency, reasons and other metadata create no additional addresses. Reports do not establish current reachability, ownership, authorization or physical links. No route probe, DNS, host scan or automatic target expansion occurs."
        }
        Mode::Ipv6Eui64 => {
            let (network, bits) = prefix(&request.prefix)?;
            if bits != 64 || request.align_left {
                return Err("Modified EUI-64 preparation requires a /64 network and no suffix alignment option".into());
            }
            for value in tokens(&request.values)? {
                let mac = mac(value)?;
                let iid = u64::from_be_bytes([
                    mac[0] ^ 2,
                    mac[1],
                    mac[2],
                    0xff,
                    0xfe,
                    mac[3],
                    mac[4],
                    mac[5],
                ]);
                values.push(IpAddr::V6(Ipv6Addr::from(network | iid as u128)));
            }
            "Modified EUI-64 candidates use only the supplied /64 and explicit MAC values. Modern IPv6 hosts may use privacy/stable identifiers instead; no existence, ownership or reachability is inferred."
        }
        Mode::Ipv4InIpv6 => {
            let (network, bits) = prefix(&request.prefix)?;
            if bits > 96 || request.align_left {
                return Err("Low-order IPv4 embedding requires a network prefix of at most /96 and no suffix alignment option".into());
            }
            for ip in ipv4_candidates(&request.values)? {
                if !unicast(ip.into()) {
                    return Err("IPv4 embedding requires unicast addresses".into());
                }
                values.push(IpAddr::V6(Ipv6Addr::from(network | u32::from(ip) as u128)));
            }
            "Supplied IPv4 values occupy the low 32 bits of the supplied IPv6 network; intermediate bits are zero. This is candidate construction, not proof of a transition mechanism, routing, NAT64 configuration or target presence."
        }
        Mode::Ipv6Suffixes => {
            let (network, bits) = prefix(&request.prefix)?;
            let available = 128 - bits;
            let input = if request.values.trim().is_empty() {
                SUFFIX_WORDS
            } else {
                &request.values
            };
            for value in tokens(input)? {
                let parts: Vec<_> = value.split(':').collect();
                if parts.is_empty()
                    || parts.len() > 7
                    || parts.iter().any(|p| {
                        p.is_empty() || p.len() > 4 || !p.bytes().all(|b| b.is_ascii_hexdigit())
                    })
                {
                    return Err(
                        "Suffixes require 1–7 explicit hexadecimal hextets without compression"
                            .into(),
                    );
                }
                if request
                    .segments
                    .is_some_and(|count| usize::from(count) != parts.len())
                {
                    continue;
                }
                let width = parts.len() as u8 * 16;
                if request.align_left && width > available {
                    return Err("Suffix does not fit inside the supplied IPv6 network".into());
                }
                let mut suffix = 0u128;
                for part in parts {
                    suffix = (suffix << 16)
                        | u16::from_str_radix(part, 16).map_err(|_| "Invalid IPv6 suffix")? as u128;
                }
                if request.align_left {
                    suffix <<= available - width;
                } else if suffix > ((1u128 << available) - 1) {
                    return Err("Suffix does not fit inside the supplied IPv6 network".into());
                }
                let ip = IpAddr::V6(Ipv6Addr::from(network | suffix));
                if !unicast(ip) {
                    return Err("Suffix produced an unspecified or multicast address".into());
                }
                values.push(ip);
            }
            "Explicit hexadecimal suffixes or the built-in 16-word candidate list are combined with the networks; optional segment filtering and left alignment apply. No subnet sweep, resolution or reachability claim is made."
        }
    };
    let mut unique = BTreeSet::new();
    let mut excluded = 0;
    let mut duplicates = 0;
    for ip in values {
        if exclusions.contains(&ip.to_string()) {
            excluded += 1;
        } else if !unique.insert(ip) {
            duplicates += 1;
        }
    }
    Ok(Prepared{targets:unique.into_iter().map(|ip|ip.to_string()).collect(),excluded,duplicates,network_requests:0,task_created:false,limitations:vec![limit.into(),"Review the generated candidates and explicitly add them to the scan scope. Existing task creation limits and exclusions still apply; this preview creates no task.".into()]})
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(mode: Mode, prefix: &str, values: &str) -> Request {
        Request {
            mode,
            prefix: prefix.into(),
            values: values.into(),
            exclusions: String::new(),
            align_left: false,
            host_state: default_host_state(),
            address_family: default_family(),
            segments: None,
        }
    }
    #[test]
    fn observed_path_candidates_import_only_literal_hops_without_target_or_metadata_expansion() {
        let report = serde_json::json!({"status":"partial","target":"192.0.2.99","port":33434,"reason":"PRIVATE_REASON","hops":[{"ttl":1,"address":"192.0.2.1","latency_ms":1.0},{"ttl":2,"address":null},{"ttl":3,"address":"2001:db8::1"},{"ttl":4,"address":"192.0.2.1"}]});
        let mut input = request(Mode::ObservedPath, "", &report.to_string());
        input.exclusions = "2001:db8::/32".into();
        let prepared = prepare(input).unwrap();
        assert_eq!(prepared.targets, ["192.0.2.1"]);
        assert_eq!(prepared.excluded, 1);
        assert_eq!(prepared.duplicates, 1);
        assert_eq!(prepared.network_requests, 0);
        assert!(!prepared.task_created);
        assert!(
            !serde_json::to_string(&prepared)
                .unwrap()
                .contains("PRIVATE")
        );
        let array = serde_json::json!([report.clone(), report]);
        let prepared = prepare(request(Mode::ObservedPath, "", &array.to_string())).unwrap();
        assert_eq!(prepared.targets.len(), 2);
        assert_eq!(prepared.duplicates, 4);
    }
    #[test]
    fn observed_path_preparation_rejects_failed_statuses_ambiguous_hops_or_off_profile_inputs() {
        let good = serde_json::json!({"status":"complete","target":"192.0.2.9","port":33434,"hops":[{"ttl":1,"address":"192.0.2.1"},{"ttl":2,"address":"192.0.2.9"}]});
        for status in ["cancelled", "error", "unavailable", "unknown"] {
            let mut bad = good.clone();
            bad["status"] = status.into();
            assert!(prepare(request(Mode::ObservedPath, "", &bad.to_string())).is_err());
        }
        for address in ["example.test", "0.0.0.0", "224.0.0.1", "::", "ff02::1"] {
            let mut bad = good.clone();
            bad["hops"][0]["address"] = address.into();
            assert!(prepare(request(Mode::ObservedPath, "", &bad.to_string())).is_err());
        }
        for ttl in [0, 1, 33] {
            let mut bad = good.clone();
            bad["hops"][1]["ttl"] = ttl.into();
            assert!(prepare(request(Mode::ObservedPath, "", &bad.to_string())).is_err());
        }
        assert!(
            prepare(request(
                Mode::ObservedPath,
                "2001:db8::/64",
                &good.to_string()
            ))
            .is_err()
        );
        assert!(prepare(request(Mode::ObservedPath, "", "[]")).is_err());
        assert!(
            prepare(request(
                Mode::ObservedPath,
                "",
                &serde_json::json!([good.clone(), good.clone(), good.clone(), good.clone(), good])
                    .to_string()
            ))
            .is_err()
        );
        assert!(prepare(request(Mode::ObservedPath, "", "{\"hops\":[]}")).is_err());
    }
    #[test]
    fn eui64_candidates_use_exact_prefix_flip_ul_insert_fffe_and_apply_exclusions() {
        let mut input = request(
            Mode::Ipv6Eui64,
            "2001:db8:1::/64",
            "00:11:22:33:44:55\n00-11-22-33-44-55\n02:11:22:33:44:56",
        );
        input.exclusions = "2001:db8:1:0:11:22ff:fe33:4456".into();
        let result = prepare(input).unwrap();
        assert_eq!(result.targets, ["2001:db8:1:0:211:22ff:fe33:4455"]);
        assert_eq!(result.duplicates, 1);
        assert_eq!(result.excluded, 1);
        assert_eq!(result.network_requests, 0);
        assert!(!result.task_created);
        for value in [
            "01:11:22:33:44:55",
            "00:00:00:00:00:00",
            "ff:ff:ff:ff:ff:ff",
            "00:11:22:33:44",
            "0:11:22:33:44:55",
            "00:11:22:33:44:gg",
        ] {
            assert!(prepare(request(Mode::Ipv6Eui64, "2001:db8::/64", value)).is_err());
        }
        assert!(
            prepare(request(
                Mode::Ipv6Eui64,
                "2001:db8::/48",
                "00:11:22:33:44:55"
            ))
            .is_err()
        );
    }
    #[test]
    fn low_order_ipv4_embedding_never_expands_ranges_or_infers_a_transition_mechanism() {
        let result = prepare(request(
            Mode::Ipv4InIpv6,
            "2001:db8:1::/48",
            "192.0.2.1\n192.0.2.2",
        ))
        .unwrap();
        assert_eq!(
            result.targets,
            ["2001:db8:1::c000:201", "2001:db8:1::c000:202"]
        );
        let result = prepare(request(Mode::Ipv4InIpv6, "::ffff:0:0/96", "192.0.2.1")).unwrap();
        assert_eq!(result.targets, ["::ffff:192.0.2.1"]);
        for value in [
            "192.0.2.0/24",
            "192.0.2.1-20",
            "example.test",
            "224.0.0.1",
            "255.255.255.255",
            "0.0.0.0",
        ] {
            assert!(prepare(request(Mode::Ipv4InIpv6, "2001:db8::/96", value)).is_err());
        }
    }
    #[test]
    fn suffixes_have_explicit_alignment_and_cannot_escape_prefix_bits() {
        let result = prepare(request(Mode::Ipv6Suffixes, "2001:db8::/64", "1\ndead:beef")).unwrap();
        assert_eq!(result.targets, ["2001:db8::1", "2001:db8::dead:beef"]);
        let mut input = request(Mode::Ipv6Suffixes, "2001:db8::/64", "cafe");
        input.align_left = true;
        assert_eq!(prepare(input).unwrap().targets, ["2001:db8:0:0:cafe::"]);
        assert_eq!(
            prepare(request(Mode::Ipv6Suffixes, "2001:db8::/120", "1"))
                .unwrap()
                .targets,
            ["2001:db8::1"]
        );
        for value in ["100", "1:0", "::1", "../1", "g", "1::2"] {
            assert!(prepare(request(Mode::Ipv6Suffixes, "2001:db8::/120", value)).is_err());
        }
        for prefix in [
            "2001:db8::1/64",
            "ff00::/64",
            "2001:db8::/129",
            "2001:db8::/0",
            "2001:db8::",
            "2001:db8::/128",
        ] {
            assert!(prepare(request(Mode::Ipv6Suffixes, prefix, "1")).is_err());
        }
    }
    #[test]
    fn xml_imports_only_complete_up_host_literal_addresses_without_entities_names_or_remote_links()
    {
        let xml = r#"<scan><host><status state="up"/><address addr="192.0.2.4" addrtype="ipv4"/><address addr="2001:db8::4" addrtype="ipv6"/><address addr="00:11:22:33:44:55" addrtype="mac"/><hostname name="private.example"/></host><host><status state="down"/><address addr="192.0.2.5"/></host><host><address addr="192.0.2.6"/></host><x:host xmlns:x="urn:foreign"><status state="up"/><address addr="192.0.2.7"/></x:host></scan>"#;
        let result = prepare(request(Mode::Xml, "", xml)).unwrap();
        assert_eq!(result.targets, ["192.0.2.4", "2001:db8::4"]);
        for invalid in [
            "<!DOCTYPE scan SYSTEM 'file:///private'><scan/>",
            "<scan>",
            "<host><status state='up'/><address addr='example.test'/></host>",
            "<host><status state='up'/><status state='down'/><address addr='192.0.2.1'/></host>",
            "<host><status state='up'/><address addr='192.0.2.1' addrtype='ipv6'/></host>",
        ] {
            assert!(prepare(request(Mode::Xml, "", invalid)).is_err());
        }
    }
    #[test]
    fn bounded_inputs_reject_large_lists_and_unknown_modes_without_partial_targets() {
        let text = (1..=129)
            .map(|v| format!("192.0.2.{v}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(prepare(request(Mode::Ipv4InIpv6, "2001:db8::/96", &text)).is_err());
        assert!(prepare(request(Mode::Xml, "", &"x".repeat(32769))).is_err());
        assert!(
            serde_json::from_value::<Request>(serde_json::json!({"mode":"shell","values":""}))
                .is_err()
        );
        assert!(
            serde_json::from_value::<Request>(
                serde_json::json!({"mode":"xml","values":"","command":"ignored"})
            )
            .is_err()
        );
    }
}

#[cfg(test)]
mod completion_tests {
    use super::*;
    fn input(mode: &str, prefix: &str, values: &str) -> Request {
        serde_json::from_value(serde_json::json!({"mode":mode,"prefix":prefix,"values":values}))
            .unwrap()
    }
    #[test]
    fn multiple_prefixes_keep_modified_eui64_derivation_and_scope_limits() {
        let mut request = input(
            "ipv6_eui64",
            "2001:db8:1::/64,2001:db8:2::/64,2001:db8:1::/64",
            "00:11:22:33:44:55",
        );
        request.exclusions = "2001:db8:2::/64".into();
        let result = prepare(request).unwrap();
        assert_eq!(result.targets, ["2001:db8:1:0:211:22ff:fe33:4455"]);
        assert_eq!(
            (result.excluded, result.duplicates, result.network_requests),
            (1, 1, 0)
        );
        assert!(!result.task_created);
        assert!(
            prepare(input(
                "ipv6_eui64",
                &["2001:db8::/64"; 9].join(","),
                "00:11:22:33:44:55"
            ))
            .is_err()
        );
    }
    #[test]
    fn ipv4_network_embedding_is_bounded_and_uses_every_explicit_network_value() {
        let result = prepare(input(
            "ipv4_in_ipv6",
            "2001:db8::/96",
            "192.0.2.0/30 198.51.100.9",
        ))
        .unwrap();
        assert_eq!(
            result.targets,
            [
                "2001:db8::c000:200",
                "2001:db8::c000:201",
                "2001:db8::c000:202",
                "2001:db8::c000:203",
                "2001:db8::c633:6409"
            ]
        );
        for bad in [
            "192.0.2.0/24",
            "192.0.2.1/30",
            "192.0.2.0/25 192.0.2.1",
            "255.255.255.255/32",
            "224.0.0.0/30",
        ] {
            assert!(
                prepare(input("ipv4_in_ipv6", "2001:db8::/96", bad)).is_err(),
                "{bad}"
            );
        }
        assert!(
            prepare(input(
                "ipv4_in_ipv6",
                "2001:db8:1::/96,2001:db8:2::/96",
                "192.0.2.0/25"
            ))
            .is_err()
        );
    }
    #[test]
    fn built_in_suffix_candidates_allow_segment_filtering_and_alignment_without_scanning() {
        let mut request = input("ipv6_suffixes", "2001:db8::/64", "");
        request.segments = Some(2);
        request.align_left = true;
        let result = prepare(request).unwrap();
        assert_eq!(
            result.targets,
            ["2001:db8::cafe:babe:0:0", "2001:db8::dead:beef:0:0"]
        );
        assert_eq!(result.network_requests, 0);
        assert!(!result.task_created);
        assert_eq!(
            prepare(input("ipv6_suffixes", "2001:db8::/64", ""))
                .unwrap()
                .targets
                .len(),
            16
        );
    }
    #[test]
    fn xml_status_and_family_filters_are_explicit_and_never_reachability_claims() {
        let xml = r#"<scan><host><status state="up"/><address addr="192.0.2.1" addrtype="ipv4"/><address addr="2001:db8::1" addrtype="ipv6"/></host><host><status state="down"/><address addr="2001:db8::2" addrtype="ipv6"/></host></scan>"#;
        let mut request = input("xml", "", xml);
        request.host_state = "down".into();
        request.address_family = "ipv6".into();
        assert_eq!(prepare(request).unwrap().targets, ["2001:db8::2"]);
        let mut request = input("xml", "", xml);
        request.address_family = "ipv4".into();
        assert_eq!(prepare(request).unwrap().targets, ["192.0.2.1"]);
        let mut bad = input("observed_path", "", "{}");
        bad.host_state = "down".into();
        assert!(prepare(bad).is_err());
        let mut bad = input("ipv6_eui64", "2001:db8::/64", "00:11:22:33:44:55");
        bad.segments = Some(2);
        assert!(prepare(bad).is_err());
    }
}
