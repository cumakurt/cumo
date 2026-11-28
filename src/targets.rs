// SPDX-License-Identifier: AGPL-3.0-only
//! Validated network identities and explicit HTTP target scope.
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub host: String,
    pub scheme: Option<String>,
    pub port: Option<u16>,
    pub path: String,
}
pub fn authority(host: &str) -> String {
    if host.contains(':') {
        format!("[{host}]")
    } else {
        host.into()
    }
}
pub fn http_url(scheme: &str, host: &str, port: u16, path: &str) -> String {
    format!("{scheme}://{}:{port}{path}", authority(host))
}
/// Browser origin serialization for validated HTTP(S) identities. Durable target keys
/// continue to use `http_url`, including their explicitly recorded default port.
pub fn http_origin(scheme: &str, host: &str, port: u16) -> String {
    let scheme = scheme.to_ascii_lowercase();
    let host = authority(&host.to_ascii_lowercase());
    if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
        format!("{scheme}://{host}")
    } else {
        format!("{scheme}://{host}:{port}")
    }
}
pub fn valid_host(value: &str) -> Result<String, String> {
    let value = value
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(value);
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    if value.is_empty()
        || value.len() > 253
        || value
            .split('.')
            .any(|s| s.is_empty() || s.len() > 63 || s.starts_with('-') || s.ends_with('-'))
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
    {
        return Err("Enter an IPv4/IPv6 address, domain, bounded CIDR/range or HTTP(S) URL; scoped IPv6 addresses require an explicit supported interface".into());
    }
    if value.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        return Err("Invalid IPv4 address".into());
    }
    Ok(value.to_ascii_lowercase())
}
impl Target {
    pub fn parse(value: &str) -> Result<Self, String> {
        let Some((scheme, rest)) = value.split_once("://") else {
            return Ok(Self {
                host: valid_host(value)?,
                scheme: None,
                port: None,
                path: "/".into(),
            });
        };
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(scheme.as_str(), "http" | "https")
            || value.len() > 2048
            || value.bytes().any(|b| !b.is_ascii_graphic())
            || value.contains(['#', '\\'])
        {
            return Err("URL targets require HTTP(S), at most 2048 ASCII bytes, and no fragment or backslash".into());
        }
        let split = rest.find(['/', '?']).unwrap_or(rest.len());
        let origin = &rest[..split];
        if origin.contains('@') {
            return Err("Credentials in target URLs are not allowed".into());
        }
        let (host, tail) = if let Some(rest) = origin.strip_prefix('[') {
            let end = rest.find(']').ok_or("Unclosed IPv6 URL authority")?;
            let host = rest[..end]
                .parse::<Ipv6Addr>()
                .map_err(|_| "Invalid IPv6 URL authority")?
                .to_string();
            (host, &rest[end + 1..])
        } else {
            let (host, tail) = origin.split_once(':').map_or((origin, ""), |(host, port)| {
                (host, &origin[host.len()..host.len() + port.len() + 1])
            });
            (valid_host(host)?, tail)
        };
        let port = if tail.is_empty() {
            if scheme == "https" { 443 } else { 80 }
        } else {
            tail.strip_prefix(':')
                .ok_or("Invalid URL authority")?
                .parse::<u16>()
                .map_err(|_| "Invalid URL port")?
        };
        if port == 0 {
            return Err("URL port must be between 1 and 65535".into());
        }
        let path = match &rest[split..] {
            "" => "/".into(),
            query if query.starts_with('?') => format!("/{query}"),
            path => path.into(),
        };
        if path.as_bytes().iter().enumerate().any(|(i, b)| {
            *b == b'%'
                && (i + 2 >= path.len()
                    || !path.as_bytes()[i + 1..i + 3]
                        .iter()
                        .all(u8::is_ascii_hexdigit))
        }) {
            return Err("Invalid URL percent encoding".into());
        }
        let target = Self {
            host,
            scheme: Some(scheme),
            port: Some(port),
            path,
        };
        if target.key().len() > 2048 {
            return Err("Canonical target URL exceeds 2048 bytes".into());
        }
        Ok(target)
    }
    pub fn key(&self) -> String {
        match (&self.scheme, self.port) {
            (Some(scheme), Some(port)) => http_url(scheme, &self.host, port, &self.path),
            _ => self.host.clone(),
        }
    }
}
/// Maximum expanded target identities after exclusions, independent of prefix syntax.
pub const MAX_TARGETS: usize = 65_536;
const MAX_INPUT_BYTES: usize = 1_048_576;
type Interval = (u128, u128);
#[derive(Default)]
struct Scope {
    v4: Vec<Interval>,
    v6: Vec<Interval>,
    names: std::collections::BTreeSet<String>,
}
fn normalize(ranges: &mut Vec<Interval>) {
    ranges.sort_unstable();
    let mut count = 0;
    for index in 0..ranges.len() {
        let (first, last) = ranges[index];
        if count > 0 && first <= ranges[count - 1].1.saturating_add(1) {
            ranges[count - 1].1 = ranges[count - 1].1.max(last);
        } else {
            ranges[count] = (first, last);
            count += 1;
        }
    }
    ranges.truncate(count);
}
fn subtract(included: &[Interval], excluded: &[Interval]) -> Vec<Interval> {
    let mut out = Vec::new();
    let mut offset = 0;
    for &(first, last) in included {
        let mut cursor = first;
        let mut exhausted = false;
        while offset < excluded.len() && excluded[offset].1 < cursor {
            offset += 1;
        }
        for &(start, end) in &excluded[offset..] {
            if start > last {
                break;
            }
            if start > cursor {
                out.push((cursor, start - 1));
            }
            if end >= last {
                exhausted = true;
                break;
            }
            cursor = cursor.max(end + 1);
        }
        if !exhausted {
            out.push((cursor, last));
        }
    }
    out
}
impl Scope {
    fn parse(input: &str, exclusion: bool) -> Result<Self, String> {
        if input.len() > MAX_INPUT_BYTES {
            return Err("Target input exceeds 1 MiB".into());
        }
        let mut result = Self::default();
        let mut expressions = 0;
        for word in input.split_whitespace() {
            // Commas in URL paths/queries are part of that explicit target.
            let words: Vec<_> = if word.contains("://") {
                vec![word]
            } else {
                word.split(',').filter(|s| !s.is_empty()).collect()
            };
            for value in words {
                expressions += 1;
                if expressions > MAX_TARGETS {
                    return Err("Too many target expressions (maximum 65536)".into());
                }
                result.insert(value, exclusion)?;
            }
        }
        normalize(&mut result.v4);
        normalize(&mut result.v6);
        Ok(result)
    }
    fn insert(&mut self, value: &str, exclusion: bool) -> Result<(), String> {
        if value.contains("://") {
            self.names.insert(Target::parse(value)?.key());
        } else if let Some((address, prefix)) = value.split_once('/') {
            let ip = address
                .parse::<IpAddr>()
                .map_err(|_| "CIDR requires an IP address")?;
            let (bits, number, ranges) = match ip {
                IpAddr::V4(ip) => (32, u128::from(u32::from(ip)), &mut self.v4),
                IpAddr::V6(ip) => (128, u128::from(ip), &mut self.v6),
            };
            let prefix = if bits == 32 && prefix.contains('.') {
                let mask = u32::from(
                    prefix
                        .parse::<Ipv4Addr>()
                        .map_err(|_| "Invalid IPv4 netmask")?,
                );
                let length = mask.leading_ones();
                if mask != u32::MAX.checked_shl(32 - length).unwrap_or(0) {
                    return Err("IPv4 netmask must be contiguous".into());
                }
                length
            } else {
                prefix.parse::<u32>().map_err(|_| "Invalid CIDR prefix")?
            };
            if prefix > bits {
                return Err(format!(
                    "IPv{version} CIDR prefix must be /0 through /{bits}",
                    version = if bits == 32 { 4 } else { 6 }
                ));
            }
            let host_bits = bits - prefix;
            let mask = if host_bits == 128 {
                u128::MAX
            } else {
                (1u128 << host_bits) - 1
            };
            let base = number & !mask;
            let last = base | mask;
            ranges.push(if bits == 32 && prefix <= 30 && !exclusion {
                (base + 1, last - 1)
            } else {
                (base, last)
            });
        } else if let Some((first, last)) = value
            .split_once('-')
            .filter(|(a, _)| a.parse::<IpAddr>().is_ok())
        {
            match first
                .parse::<IpAddr>()
                .map_err(|_| "Invalid range address")?
            {
                IpAddr::V4(first) => {
                    let first = u32::from(first);
                    let last = last
                        .parse::<Ipv4Addr>()
                        .map(u32::from)
                        .or_else(|_| last.parse::<u8>().map(|n| (first & !255) | u32::from(n)))
                        .map_err(|_| "Invalid IPv4 range end")?;
                    if last < first {
                        return Err("IP ranges must be ascending".into());
                    }
                    self.v4.push((u128::from(first), u128::from(last)));
                }
                IpAddr::V6(first) => {
                    let last = last
                        .parse::<Ipv6Addr>()
                        .map_err(|_| "IPv6 ranges require full IPv6 endpoints")?;
                    if last < first {
                        return Err("IP ranges must be ascending".into());
                    }
                    self.v6.push((u128::from(first), u128::from(last)));
                }
            }
        } else if value.contains('*')
            || (value.contains('-')
                && value
                    .bytes()
                    .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'-')))
        {
            self.wildcard(value)?;
        } else {
            let target = Target::parse(value)?;
            match target.host.parse::<IpAddr>() {
                Ok(IpAddr::V4(ip)) => self
                    .v4
                    .push((u128::from(u32::from(ip)), u128::from(u32::from(ip)))),
                Ok(IpAddr::V6(ip)) => {
                    // IPv4-mapped addresses reach the same IPv4 host on Linux.
                    // Canonicalize into the V4 interval list so exclusions such as
                    // `192.0.2.0/24` also remove `::ffff:192.0.2.1`.
                    if let Some(mapped) = ip.to_ipv4_mapped() {
                        let n = u128::from(u32::from(mapped));
                        self.v4.push((n, n));
                    } else {
                        self.v6.push((u128::from(ip), u128::from(ip)));
                    }
                }
                Err(_) => {
                    self.names.insert(target.key());
                }
            }
        }
        Ok(())
    }
    fn wildcard(&mut self, value: &str) -> Result<(), String> {
        let octets = value
            .split('.')
            .map(|s| {
                if s == "*" {
                    return Ok((0u8, 255u8));
                }
                let (a, b) = s.split_once('-').unwrap_or((s, s));
                let a = a.parse::<u8>().map_err(|_| "Invalid IPv4 octet range")?;
                let b = b.parse::<u8>().map_err(|_| "Invalid IPv4 octet range")?;
                if b < a {
                    return Err("IPv4 octet ranges must be ascending");
                }
                Ok((a, b))
            })
            .collect::<Result<Vec<_>, _>>()?;
        if octets.len() != 4 {
            return Err("IPv4 wildcard targets require four octets".into());
        }
        let mut trailing = 4;
        while trailing > 0 && octets[trailing - 1] == (0, 255) {
            trailing -= 1;
        }
        let mut bases = vec![0u32];
        for &(first, last) in &octets[..trailing] {
            if bases.len() * (usize::from(last) - usize::from(first) + 1) > MAX_TARGETS {
                return Err("IPv4 wildcard pattern exceeds 65536 address intervals".into());
            }
            bases = bases
                .into_iter()
                .flat_map(|base| (first..=last).map(move |n| (base << 8) | u32::from(n)))
                .collect();
        }
        if self.v4.len() + bases.len() > MAX_TARGETS {
            return Err("Too many IPv4 address intervals (maximum 65536)".into());
        }
        let shift = 8 * (4 - trailing);
        let mask = if shift == 32 {
            u32::MAX
        } else {
            (1u32 << shift) - 1
        };
        self.v4.extend(bases.into_iter().map(|base| {
            let first = base.checked_shl(shift as u32).unwrap_or(0);
            (u128::from(first), u128::from(first | mask))
        }));
        Ok(())
    }
    fn excludes(&self, identity: &str) -> bool {
        if self.names.contains(identity) {
            return true;
        }
        let Ok(target) = Target::parse(identity) else {
            return false;
        };
        if self.names.contains(&target.host) {
            return true;
        }
        match target.host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                let number = u128::from(u32::from(ip));
                Self::in_intervals(number, &self.v4)
            }
            Ok(IpAddr::V6(ip)) => {
                if let Some(mapped) = ip.to_ipv4_mapped() {
                    let number = u128::from(u32::from(mapped));
                    if Self::in_intervals(number, &self.v4) {
                        return true;
                    }
                }
                Self::in_intervals(u128::from(ip), &self.v6)
            }
            Err(_) => false,
        }
    }

    fn in_intervals(number: u128, intervals: &[(u128, u128)]) -> bool {
        let end = intervals.partition_point(|(first, _)| *first <= number);
        end > 0 && number <= intervals[end - 1].1
    }
}
/// Validated interval membership without expanding large CIDRs.
pub struct NetworkScope(Scope);
impl NetworkScope {
    /// Exclusion identities can include DNS names; literal addresses still match intervals.
    pub fn from_exclusions(input: &str) -> Result<Self, String> {
        Ok(Self(Scope::parse(input, true)?))
    }
    pub fn new(text: &str) -> Result<Self, String> {
        let scope = Scope::parse(text, true)?;
        if !scope.names.is_empty() {
            return Err("Policy scopes accept IP addresses, networks and ranges only".into());
        }
        Ok(Self(scope))
    }
    pub fn contains(&self, host: &str) -> bool {
        self.0.excludes(host)
    }
}
pub fn expand(input: &str) -> Result<Vec<String>, String> {
    expand_with_exclusions(input, "")
}
pub fn expand_with_exclusions(input: &str, exclusions: &str) -> Result<Vec<String>, String> {
    let included = Scope::parse(input, false)?;
    let excluded = Scope::parse(exclusions, true)?;
    if included.names.is_empty() && included.v4.is_empty() && included.v6.is_empty() {
        return Err("Enter at least one target".into());
    }
    let v4 = subtract(&included.v4, &excluded.v4);
    let v6 = subtract(&included.v6, &excluded.v6);
    let mut names = included
        .names
        .into_iter()
        .filter(|s| !excluded.excludes(s))
        .collect::<std::collections::BTreeSet<_>>();
    let mut remaining = MAX_TARGETS - names.len();
    for &(first, last) in v4.iter().chain(&v6) {
        // Compare before adding one: ::/0 contains 2^128 addresses.
        if last - first >= remaining as u128 {
            return Err("A task can contain at most 65536 targets after exclusions; narrow the scope or split it into tasks".into());
        }
        remaining -= (last - first) as usize + 1;
    }
    for (first, last) in v4 {
        names.extend((first..=last).map(|n| Ipv4Addr::from(n as u32).to_string()));
    }
    for (first, last) in v6 {
        names.extend((first..=last).map(|n| Ipv6Addr::from(n).to_string()));
    }
    if names.is_empty() {
        return Err("Exclusions remove every target".into());
    }
    Ok(names.into_iter().collect())
}
pub fn explicit_port(target: &str) -> Option<u16> {
    target
        .contains("://")
        .then(|| Target::parse(target).ok().and_then(|t| t.port))
        .flatten()
}
pub fn port_count(target: &str, default: &[u16]) -> usize {
    explicit_port(target).map_or(default.len(), |_| 1)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn browser_origins_canonicalize_defaults_without_changing_target_keys() {
        for (scheme, host, port, expected) in [
            ("http", "Example.COM", 80, "http://example.com"),
            ("HTTPS", "Example.COM", 443, "https://example.com"),
            ("http", "Example.COM", 443, "http://example.com:443"),
            ("https", "Example.COM", 80, "https://example.com:80"),
            ("https", "Example.COM", 8443, "https://example.com:8443"),
            ("http", "127.0.0.1", 80, "http://127.0.0.1"),
            ("https", "2001:DB8::1", 443, "https://[2001:db8::1]"),
            ("http", "::1", 80, "http://[::1]"),
            ("https", "::1", 8443, "https://[::1]:8443"),
        ] {
            assert_eq!(http_origin(scheme, host, port), expected);
        }
        assert_eq!(
            http_url("https", "example.com", 443, "/app"),
            "https://example.com:443/app"
        );
        assert_eq!(
            Target::parse("https://example.com/app").unwrap().key(),
            "https://example.com:443/app"
        );
    }
    #[test]
    fn urls_and_ipv6_preserve_explicit_scope() {
        let url = Target::parse("HTTPS://[::1]:8443/app?q=a,b").unwrap();
        assert_eq!(url.key(), "https://[::1]:8443/app?q=a,b");
        assert_eq!(url.host, "::1");
        assert_eq!(explicit_port(&url.key()), Some(8443));
        assert_eq!(port_count(&url.key(), &[22, 80]), 1);
        assert_eq!(
            expand("https://Example.com/path ::1 2001:db8::/126")
                .unwrap()
                .len(),
            6
        );
        assert_eq!(expand("192.0.2.1-3").unwrap().len(), 3);
        assert_eq!(http_url("http", "::1", 8080, "/"), "http://[::1]:8080/");
        for bad in [
            "http://user:pass@host/",
            "ftp://host/",
            "http://[::1]:0/",
            "http://host/a\r\nX:yes",
            "http://host/%qz",
            "http://host/#x",
            "2001:db8::/64",
            "fe80::1%eth0",
            "http://host:80:90",
        ] {
            assert!(
                Target::parse(bad).is_err() || (bad.contains('/') && expand(bad).is_err()),
                "{bad}"
            );
        }
    }
}

#[cfg(test)]
mod scope_tests {
    use super::*;
    #[test]
    fn wider_networks_and_dotted_masks_are_normalized() {
        let hosts = expand("192.168.1.0/23").unwrap();
        assert_eq!(hosts.len(), 510);
        assert!(hosts.contains(&"192.168.0.1".into()));
        assert!(hosts.contains(&"192.168.1.254".into()));
        assert!(!hosts.contains(&"192.168.0.0".into()));
        assert!(!hosts.contains(&"192.168.1.255".into()));
        assert_eq!(hosts, expand("192.168.1.0/255.255.254.0").unwrap());
        assert_eq!(expand("192.168.0.0/16").unwrap().len(), 65534);
        assert_eq!(expand("2001:db8::/112").unwrap().len(), 65536);
        assert_eq!(
            expand("255.255.255.255/32").unwrap(),
            vec!["255.255.255.255"]
        );
        assert_eq!(
            expand("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128")
                .unwrap()
                .len(),
            1
        );
        for invalid in [
            "192.0.2.0/33",
            "::/129",
            "192.0.2.0/255.0.255.0",
            "0.0.0.0/0",
            "::/0",
            "192.0.2.0/0.0.0.0",
        ] {
            assert!(expand(invalid).is_err(), "{invalid}");
        }
    }
    #[test]
    fn ranges_and_wildcards_preserve_every_explicit_address() {
        assert_eq!(expand("192.168.0.1-192.168.1.254").unwrap().len(), 510);
        assert_eq!(expand("192.168.0-1.*").unwrap().len(), 512);
        assert_eq!(expand("192.168.*.*").unwrap().len(), 65536);
        assert_eq!(expand("::1-::ff").unwrap().len(), 255);
        assert_eq!(
            expand("service.1-test.example").unwrap(),
            vec!["service.1-test.example"]
        );
        assert_eq!(
            expand("192.0.2.1-3 192.0.2.2 192.0.2.0/30").unwrap().len(),
            3
        );
        for invalid in ["192.0.2.3-1", "::ff-::1", "192.168.1-0.*", "192.168.*.999"] {
            assert!(expand(invalid).is_err(), "{invalid}");
        }
    }
    #[test]
    fn exclusions_are_applied_before_expansion_and_capacity_checks() {
        assert_eq!(expand_with_exclusions("192.0.0.0/8","192.0.0.0/9 192.128.0.0/10 192.192.0.0/11 192.224.0.0/12 192.240.0.0/13 192.248.0.0/14 192.252.0.0/15 192.254.0.0/16").unwrap().len(),65535);
        assert!(expand_with_exclusions("192.0.2.1 https://192.0.2.1/a", "0.0.0.0/0").is_err());
        assert!(expand_with_exclusions("::1 https://[::1]/a", "::/0").is_err());
        assert_eq!(
            expand_with_exclusions(
                "example.com https://example.com/a https://example.com/b",
                "https://example.com/a"
            )
            .unwrap()
            .len(),
            2
        );
        assert!(
            expand_with_exclusions("example.com https://example.com/a", "example.com").is_err()
        );
        assert_eq!(
            expand_with_exclusions("192.0.2.0/30 192.0.2.0 192.0.2.3", "192.0.2.0/30").unwrap_err(),
            "Exclusions remove every target"
        );
        assert!(expand_with_exclusions("::/0","::/1 8000::/2 c000::/3 e000::/4 f000::/5 f800::/6 fc00::/7 fe00::/8 ff00::/9 ff80::/10 ffc0::/11 ffe0::/12 fff0::/13 fff8::/14 fffc::/15 fffe::/16").unwrap_err().contains("65536"));
        // IPv4-mapped literals must not bypass an IPv4 exclusion.
        assert_eq!(
            expand_with_exclusions("::ffff:192.0.2.1", "192.0.2.0/24").unwrap_err(),
            "Exclusions remove every target"
        );
        assert!(NetworkScope::from_exclusions("192.0.2.0/24")
            .unwrap()
            .contains("::ffff:192.0.2.1"));
    }
}
