// SPDX-License-Identifier: AGPL-3.0-only
//! Directed SOAP discovery advertisements, without multicast or returned-address access.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
    native_xml::Element,
};
use std::{
    collections::BTreeSet,
    io::Read,
    time::{Duration, Instant},
};
const SOAP: &str = "http://www.w3.org/2003/05/soap-envelope";
#[derive(Clone, Copy)]
struct Profile {
    label: &'static str,
    discovery: &'static str,
    addressing: &'static str,
    to: &'static str,
    anonymous: &'static str,
}
const PROFILES: [Profile; 2] = [
    Profile {
        label: "2005 device",
        discovery: "http://schemas.xmlsoap.org/ws/2005/04/discovery",
        addressing: "http://schemas.xmlsoap.org/ws/2004/08/addressing",
        to: "urn:schemas-xmlsoap-org:ws:2005:04:discovery",
        anonymous: "http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous",
    },
    Profile {
        label: "2009 generic",
        discovery: "http://docs.oasis-open.org/ws-dd/ns/discovery/2009/01",
        addressing: "http://www.w3.org/2005/08/addressing",
        to: "urn:docs-oasis-open-org:ws-dd:ns:discovery:2009:01",
        anonymous: "http://www.w3.org/2005/08/addressing/anonymous",
    },
];
fn record(profile: Profile, name: &str, value: String) -> Record {
    Record {
        kind: format!("WS-Discovery {} advertisement", profile.label),
        name: name.into(),
        value,
    }
}
fn identifier() -> Result<String, Error> {
    let mut bytes = [0; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Crypto)?;
    bytes[6] = (bytes[6] & 15) | 64;
    bytes[8] = (bytes[8] & 63) | 128;
    let hex = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    Ok(format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}
fn request(profile: Profile, id: &str) -> String {
    let filter = if profile.label == "2005 device" {
        "<d:Types xmlns:p=\"http://schemas.xmlsoap.org/ws/2006/02/devprof\">p:Device</d:Types>"
    } else {
        ""
    };
    format!(
        "<s:Envelope xmlns:s=\"{SOAP}\" xmlns:a=\"{}\" xmlns:d=\"{}\"><s:Header><a:To>{}</a:To><a:Action>{}/Probe</a:Action><a:MessageID>{id}</a:MessageID></s:Header><s:Body><d:Probe>{filter}</d:Probe></s:Body></s:Envelope>",
        profile.addressing, profile.discovery, profile.to, profile.discovery
    )
}
fn optional<'a>(node: &'a Element, uri: &str, name: &str) -> Result<Option<&'a Element>, Error> {
    let mut children = node
        .children
        .iter()
        .filter(|child| child.uri == uri && child.name == name);
    let first = children.next();
    if children.next().is_some() {
        return Err(Error::InvalidResponse);
    }
    Ok(first)
}
fn required<'a>(node: &'a Element, uri: &str, name: &str) -> Result<&'a Element, Error> {
    optional(node, uri, name)?.ok_or(Error::InvalidResponse)
}
fn scalar(node: &Element) -> Result<&str, Error> {
    node.scalar()
        .filter(|value| {
            value.len() <= 2048
                && !value
                    .chars()
                    .any(|ch| ch.is_control() && !matches!(ch, '\r' | '\n' | '\t'))
        })
        .ok_or(Error::InvalidResponse)
}
fn unsigned(value: &str) -> Result<u32, Error> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    value.parse().map_err(|_| Error::InvalidResponse)
}
// Only validate URI framing; never resolve, decode or request its contents.
fn uri(value: &str) -> bool {
    let Some((scheme, _)) = value.split_once(':') else {
        return false;
    };
    !scheme.is_empty()
        && scheme.as_bytes()[0].is_ascii_alphabetic()
        && scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'.' | b'-'))
        && value.len() <= 512
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>' | b'"' | b'{' | b'}' | b'\\'))
}
fn uri_list(node: Option<&Element>) -> Result<usize, Error> {
    let Some(node) = node else {
        return Ok(0);
    };
    let values = scalar(node)?.split_whitespace().collect::<Vec<_>>();
    if values.len() > 32 {
        return Err(Error::ByteLimit);
    }
    if values.iter().any(|value| !uri(value)) {
        return Err(Error::InvalidResponse);
    }
    Ok(values.len())
}
fn match_records(
    node: &Element,
    profile: Profile,
    index: usize,
    seen: &mut BTreeSet<String>,
) -> Result<Vec<Record>, Error> {
    if !node.text.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    let endpoint = required(node, profile.addressing, "EndpointReference")?;
    if !endpoint.text.trim().is_empty() || endpoint.children.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    let address = scalar(required(endpoint, profile.addressing, "Address")?)?;
    if !uri(address) {
        return Err(Error::InvalidResponse);
    }
    let identity = if address.starts_with("urn:uuid:") {
        address.to_ascii_lowercase()
    } else {
        address.into()
    };
    if !seen.insert(identity) {
        return Err(Error::InvalidResponse);
    }
    let version = unsigned(scalar(required(
        node,
        profile.discovery,
        "MetadataVersion",
    )?)?)?;
    let types = optional(node, profile.discovery, "Types")?;
    let mut expanded = BTreeSet::new();
    if let Some(types) = types {
        for name in scalar(types)?.split_whitespace() {
            if expanded.len() >= 32 {
                return Err(Error::ByteLimit);
            }
            let (namespace, local) = types.expanded_name(name).ok_or(Error::InvalidResponse)?;
            if namespace.len() > 256 {
                return Err(Error::ByteLimit);
            }
            if !namespace.is_empty() && !uri(namespace) {
                return Err(Error::InvalidResponse);
            }
            expanded.insert(format!("{{{namespace}}}{local}"));
        }
    }
    let addresses = uri_list(optional(node, profile.discovery, "XAddrs")?)?;
    let scopes = uri_list(optional(node, profile.discovery, "Scopes")?)?;
    if index >= 4 {
        return Ok(Vec::new());
    }
    let mut records = vec![
        record(
            profile,
            &format!("match_{}_metadata_version", index + 1),
            version.to_string(),
        ),
        record(
            profile,
            &format!("match_{}_unique_type_count", index + 1),
            expanded.len().to_string(),
        ),
        record(
            profile,
            &format!("match_{}_discarded_transport_uri_count", index + 1),
            addresses.to_string(),
        ),
        record(
            profile,
            &format!("match_{}_discarded_scope_uri_count", index + 1),
            scopes.to_string(),
        ),
    ];
    for (at, name) in expanded.into_iter().take(3).enumerate() {
        records.push(record(
            profile,
            &format!("match_{}_type_{}", index + 1, at + 1),
            name,
        ));
    }
    Ok(records)
}
fn decode(bytes: &[u8], profile: Profile, id: &str) -> Result<Vec<Record>, Error> {
    if bytes.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    let root = crate::native_xml::parse(bytes).ok_or(Error::InvalidResponse)?;
    if root.uri != SOAP
        || root.name != "Envelope"
        || !root.text.trim().is_empty()
        || root.children.len() != 2
    {
        return Err(Error::InvalidResponse);
    }
    let header = required(&root, SOAP, "Header")?;
    let body = required(&root, SOAP, "Body")?;
    if !header.text.trim().is_empty() || !body.text.trim().is_empty() || body.children.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    if header.children.iter().any(|node| {
        !((node.uri == profile.addressing
            && matches!(
                node.name.as_str(),
                "Action" | "MessageID" | "RelatesTo" | "To"
            ))
            || (node.uri == profile.discovery && node.name == "AppSequence"))
    }) {
        return Err(Error::InvalidResponse);
    }
    if scalar(required(header, profile.addressing, "Action")?)?
        != format!("{}/ProbeMatches", profile.discovery)
        || scalar(required(header, profile.addressing, "RelatesTo")?)? != id
        || !uri(scalar(required(header, profile.addressing, "MessageID")?)?)
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(to) = optional(header, profile.addressing, "To")?
        && scalar(to)? != profile.anonymous
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(sequence) = optional(header, profile.discovery, "AppSequence")? {
        if !sequence.children.is_empty() || !sequence.text.trim().is_empty() {
            return Err(Error::InvalidResponse);
        }
        for name in ["InstanceId", "MessageNumber"] {
            unsigned(
                sequence
                    .attributes
                    .get(&(String::new(), name.into()))
                    .ok_or(Error::InvalidResponse)?,
            )?;
        }
        if let Some(value) = sequence
            .attributes
            .get(&(String::new(), "SequenceId".into()))
            && !uri(value)
        {
            return Err(Error::InvalidResponse);
        }
    }
    let matches = required(body, profile.discovery, "ProbeMatches")?;
    if !matches.text.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    let mut count = 0;
    let mut complete = true;
    for node in &matches.children {
        let result = if node.uri != profile.discovery || node.name != "ProbeMatch" {
            Err(Error::InvalidResponse)
        } else if count >= 16 {
            Err(Error::ByteLimit)
        } else {
            match_records(node, profile, count, &mut seen)
        };
        match result {
            Ok(values) => {
                records.extend(values);
                count += 1;
            }
            Err(error) => {
                records.push(record(
                    profile,
                    "remaining_match_assessment",
                    format!(
                        "Not assessed: {}; completed matches retained",
                        error.reason()
                    ),
                ));
                complete = false;
                break;
            }
        }
    }
    if count == 0 && !complete {
        return Err(Error::InvalidResponse);
    }
    records.push(record(profile, "validated_match_count", count.to_string()));
    records.push(record(profile, "coverage", format!("{} selected reply only; at most 16 matches validated, first 4 displayed with first 3 unique expanded types; scopes, transport URIs and endpoint identities discarded; no whole-network, OS or authorization claim", if complete { "Complete" } else { "Incomplete" })));
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let mut records = Vec::new();
    let mut responded = false;
    let deadline = crate::native_wire::deadline(timeout);
    for profile in PROFILES {
        let result = (|| {
            if endpoint.tls || !endpoint.is_unicast() {
                return Err(Error::InvalidResponse);
            }
            let id = identifier()?;
            let until = deadline.min(
                Instant::now() + timeout.clamp(Duration::from_millis(100), Duration::from_secs(1)),
            );
            let mut session = Datagram::connect(endpoint, until, &mut *active)?;
            session.send(request(profile, &id).as_bytes())?;
            for _ in 0..3 {
                let bytes = session.receive()?;
                if let Ok(values) = decode(&bytes, profile, &id) {
                    return Ok(values);
                }
            }
            Err(Error::InvalidResponse)
        })();
        match result {
            Ok(values) => {
                responded = true;
                records.extend(values);
            }
            Err(error) => records.push(record(
                profile,
                "profile_assessment",
                format!(
                    "Not assessed: {}; no inferred absence or security result",
                    error.reason()
                ),
            )),
        }
    }
    UdpObservation { port: endpoint.address.port(), status: if responded { "responded" } else { "unknown" }.into(), protocol: if responded { "WS-Discovery" } else { "WS-Discovery (unverified)" }.into(), records,
        evidence: "At most two endpoint-pinned unicast SOAP/UDP probes use separate fresh UUIDs and sockets for a 2005 device and 2009 generic profile. Only namespace-correct correlated ProbeMatches are accepted; up to three candidate replies/profile and 8192 bytes/datagram. Shared XML limits reject DTD/entities, malformed framing and excessive depth/nodes. QName types resolve in their element namespace scope. Completed matches/profiles survive later unsupported data. Endpoint identities, scope and transport URI contents are discarded. No multicast, broadcast, proxy mode switch, Resolve, HTTP/metadata request, returned target, credential or configuration operation occurs. Advertisements and visible counts do not establish Windows/DC identity, reachability, installed OS, authorization, CVE status or exhaustive inventory. Printer exclusion applies before routing. Unsupported source ports, encodings, signed profiles or discovery variants remain unassessed".into() }
}
#[cfg(test)]
#[path = "native_wsdd_tests.rs"]
mod tests;
