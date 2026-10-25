// SPDX-License-Identifier: AGPL-3.0-only
//! Selected XMPP stream features and same-socket STARTTLS; never SASL, stanzas or domain discovery.
use crate::{
    native_wire::{Endpoint, Error, Session},
    native_xml::{self, Element},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const STREAM: &str = "http://etherx.jabber.org/streams";
const TLS: &str = "urn:ietf:params:xml:ns:xmpp-tls";
const SASL: &str = "urn:ietf:params:xml:ns:xmpp-sasl";
const COMPRESS: &str = "http://jabber.org/features/compress";
#[derive(Clone, Copy)]
pub enum Mode {
    Client,
    Server,
}
impl Mode {
    fn namespace(self) -> &'static str {
        match self {
            Self::Client => "jabber:client",
            Self::Server => "jabber:server",
        }
    }
}
#[derive(Default)]
struct Features {
    starttls: bool,
    required: bool,
    mechanisms: Vec<String>,
    compression: Vec<String>,
    labels: Vec<String>,
    unknown: usize,
}
enum Reply {
    Features(Features),
    Failure(String),
}
fn document(bytes: &[u8]) -> Option<Element> {
    if bytes.len() > 16384 {
        return None;
    }
    if let Some(root) = native_xml::parse(bytes) {
        return Some(root);
    }
    let mut text = std::str::from_utf8(bytes)
        .ok()?
        .trim_start_matches('\u{feff}')
        .trim_start();
    if text.starts_with("<?xml") {
        let end = text.find("?>").filter(|end| *end <= 256)?;
        text = text[end + 2..].trim_start();
    }
    let tail = text.strip_prefix('<')?;
    let end = tail.find(|c: char| c.is_ascii_whitespace() || c == '>')?;
    let name = &tail[..end];
    if name.is_empty()
        || name.len() > 100
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.'))
    {
        return None;
    }
    let mut complete = bytes.to_vec();
    complete.extend(format!("</{name}>").as_bytes());
    native_xml::parse(&complete)
}
fn token(node: &Element, uri: &str, name: &str) -> Result<String, Error> {
    if node.uri != uri || node.name != name || !node.attributes.is_empty() {
        return Err(Error::InvalidResponse);
    }
    let value = node.scalar().ok_or(Error::InvalidResponse)?;
    if value.is_empty()
        || value.len() > 64
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}
fn decode(root: Element) -> Result<Reply, Error> {
    if root.uri != STREAM
        || root.name != "stream"
        || root
            .attributes
            .get(&(String::new(), "version".into()))
            .map(String::as_str)
            != Some("1.0")
        || !root.text.trim().is_empty()
        || root.children.len() != 1
    {
        return Err(Error::InvalidResponse);
    }
    let node = &root.children[0];
    if node.uri != STREAM {
        return Err(Error::InvalidResponse);
    }
    if node.name == "error" {
        let supported = [
            "bad-format",
            "host-unknown",
            "host-gone",
            "improper-addressing",
            "internal-server-error",
            "invalid-from",
            "invalid-namespace",
            "invalid-xml",
            "not-authorized",
            "not-well-formed",
            "policy-violation",
            "resource-constraint",
            "see-other-host",
            "unsupported-version",
        ];
        let conditions = node
            .children
            .iter()
            .filter(|child| {
                child.uri == "urn:ietf:params:xml:ns:xmpp-streams"
                    && supported.contains(&child.name.as_str())
            })
            .map(|child| child.name.clone())
            .collect::<Vec<_>>();
        return Ok(Reply::Failure(if conditions.len() == 1 {
            conditions[0].clone()
        } else {
            "Unsupported stream-error condition; raw contents discarded".into()
        }));
    }
    if node.name != "features" || !node.text.trim().is_empty() || node.children.len() > 64 {
        return Err(Error::InvalidResponse);
    }
    let mut features = Features::default();
    let mut seen = BTreeSet::new();
    for feature in &node.children {
        if !seen.insert((feature.uri.clone(), feature.name.clone())) {
            return Err(Error::InvalidResponse);
        }
        match (feature.uri.as_str(), feature.name.as_str()) {
            (TLS, "starttls") => {
                if !feature.attributes.is_empty()
                    || !feature.text.trim().is_empty()
                    || feature.children.len() > 1
                {
                    return Err(Error::InvalidResponse);
                }
                if let Some(required) = feature.children.first() {
                    if required.uri != TLS
                        || required.name != "required"
                        || !required.attributes.is_empty()
                        || !required.children.is_empty()
                        || !required.text.trim().is_empty()
                    {
                        return Err(Error::InvalidResponse);
                    }
                    features.required = true;
                }
                features.starttls = true;
                features.labels.push(
                    if features.required {
                        "STARTTLS required"
                    } else {
                        "STARTTLS offered"
                    }
                    .into(),
                );
            }
            (SASL, "mechanisms") => {
                if !feature.attributes.is_empty()
                    || !feature.text.trim().is_empty()
                    || feature.children.is_empty()
                    || feature.children.len() > 32
                {
                    return Err(Error::InvalidResponse);
                }
                let mut unique = BTreeSet::new();
                for child in &feature.children {
                    let value = token(child, SASL, "mechanism")?;
                    if !value.bytes().all(|byte| {
                        byte.is_ascii_uppercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'-' | b'_')
                    }) || !unique.insert(value.clone())
                    {
                        return Err(Error::InvalidResponse);
                    }
                    features.mechanisms.push(value);
                }
            }
            (COMPRESS, "compression") => {
                if !feature.text.trim().is_empty() || feature.children.len() > 16 {
                    return Err(Error::InvalidResponse);
                }
                let mut unique = BTreeSet::new();
                for child in &feature.children {
                    let value = token(child, COMPRESS, "method")?;
                    if !unique.insert(value.clone()) {
                        return Err(Error::InvalidResponse);
                    }
                    features.compression.push(value);
                }
            }
            ("urn:ietf:params:xml:ns:xmpp-bind", "bind") => {
                features.labels.push("Resource binding".into())
            }
            ("urn:ietf:params:xml:ns:xmpp-session", "session") => {
                features.labels.push("Session feature".into())
            }
            ("http://jabber.org/features/iq-register", "register") => features
                .labels
                .push("In-band registration advertisement".into()),
            ("http://jabber.org/features/iq-auth", "auth") => features
                .labels
                .push("Legacy IQ authentication advertisement".into()),
            ("urn:xmpp:sm:3", "sm") => features.labels.push("Stream management v3".into()),
            ("http://jabber.org/protocol/caps", "c") => features
                .labels
                .push("Entity capability advertisement".into()),
            ("urn:xmpp:features:rosterver", "ver") => {
                features.labels.push("Roster versioning".into())
            }
            _ => features.unknown += 1,
        }
    }
    Ok(Reply::Features(features))
}
fn read_features(session: &mut Session<'_>) -> Result<Reply, Error> {
    let mut bytes = Vec::new();
    while bytes.len() < 16384 {
        bytes.push(session.exact(1)?[0]);
        if bytes.last() == Some(&b'>')
            && let Some(root) = document(&bytes)
            && !root.children.is_empty()
        {
            return decode(root);
        }
    }
    Err(Error::ByteLimit)
}
fn tls_reply(session: &mut Session<'_>) -> Result<bool, Error> {
    let mut bytes = Vec::new();
    while bytes.len() < 4096 {
        bytes.push(session.exact(1)?[0]);
        if bytes.last() == Some(&b'>')
            && let Some(root) = native_xml::parse(&bytes)
        {
            if root.uri != TLS {
                return Err(Error::InvalidResponse);
            }
            return match root.name.as_str() {
                "proceed"
                    if root.attributes.is_empty()
                        && root.children.is_empty()
                        && root.text.trim().is_empty() =>
                {
                    Ok(true)
                }
                "failure" => Ok(false),
                _ => Err(Error::InvalidResponse),
            };
        }
    }
    Err(Error::ByteLimit)
}
fn add(details: &mut BTreeMap<String, Vec<String>>, prefix: &str, features: Features) {
    details.insert(format!("{prefix} SASL1 mechanism advertisements"),if features.mechanisms.is_empty(){vec!["No supported SASL1 mechanism advertisement parsed; other authentication profiles remain unassessed".into()]}else{features.mechanisms});
    details.insert(
        format!("{prefix} compression advertisements"),
        features.compression,
    );
    details.insert(
        format!("{prefix} selected feature advertisements"),
        features.labels,
    );
    details.insert(
        format!("{prefix} unknown feature count"),
        vec![features.unknown.to_string()],
    );
}
fn open(host: &str, mode: Mode) -> Vec<u8> {
    let from = if matches!(mode, Mode::Server) {
        " from='cumo.invalid'"
    } else {
        ""
    };
    format!("<?xml version='1.0'?><stream:stream to='{host}'{from} version='1.0' xmlns='{}' xmlns:stream='{STREAM}'>",mode.namespace()).into_bytes()
}
pub fn run(
    endpoint: Endpoint<'_>,
    mode: Mode,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let host = crate::targets::valid_host(endpoint.host).map_err(|_| Error::InvalidResponse)?;
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let opening = open(&host, mode);
    session.send(&opening)?;
    let mut details = BTreeMap::from([(
        "Selected content namespace".into(),
        vec![mode.namespace().into()],
    )]);
    let mut observed = false;
    let mut stream_open = false;
    match read_features(&mut session)? {
        Reply::Failure(condition) => {
            details.insert("Initial stream error condition".into(), vec![condition]);
        }
        Reply::Features(features) => {
            observed = true;
            stream_open = true;
            let starttls = features.starttls;
            add(
                &mut details,
                if endpoint.tls { "TLS" } else { "Before TLS" },
                features,
            );
            if !endpoint.tls && starttls {
                stream_open = false;
                let upgraded: Result<(), Error> = (|| {
                    session.send(format!("<starttls xmlns='{TLS}'/>").as_bytes())?;
                    if !tls_reply(&mut session)? {
                        details.insert("STARTTLS assessment".into(),vec!["Explicit failure; no TLS handshake or plaintext continuation attempted".into()]);
                        return Ok(());
                    }
                    session.start_tls(&host)?;
                    session.send(&opening)?;
                    stream_open = true;
                    match read_features(&mut session)? {
                        Reply::Features(features) => {
                            add(&mut details, "After TLS", features);
                            details.insert("STARTTLS assessment".into(),vec!["Completed TLS on the original socket and restarted the selected stream; certificate trust and authentication remain unassessed".into()]);
                        }
                        Reply::Failure(condition) => {
                            stream_open = false;
                            details
                                .insert("After TLS stream error condition".into(), vec![condition]);
                        }
                    }
                    Ok(())
                })();
                if let Err(error) = upgraded {
                    details.insert("STARTTLS assessment".into(),vec![format!("Not assessed: {}; completed initial advertisements retained; no plaintext fallback or connection retry",error.reason())]);
                }
            } else {
                details.insert("Transport assessment".into(),vec![if endpoint.tls{"Selected existing implicit TLS transport; certificate trust/authentication not assessed"}else{"No supported STARTTLS feature advertised in this selected stream; this does not prove absent TLS or secure authentication policy"}.into()]);
            }
        }
    }
    if stream_open {
        let cleanup = match session.send(b"</stream:stream>") {
            Ok(()) => {
                "Closing stream element sent; transport closes without further stanzas".into()
            }
            Err(error) => format!(
                "Closing stream element not sent: {}; transport closes",
                error.reason()
            ),
        };
        details.insert("Cleanup".into(), vec![cleanup]);
    }
    Ok(ResultRow{id:"native-xmpp-info".into(),title:"XMPP selected stream feature advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned cancellable XMPP 1.0 stream for only the selected supplied host and client/server content namespace. Complete namespace-aware bounded XML stream/features or typed error framing is required. Selected SASL1 mechanisms, compression and features remain advertisements; unknown profiles are unassessed. Server from=cumo.invalid is diagnostic, not federation identity. Advertised STARTTLS uses the original socket and restarts the stream after TLS; no retry, alternate-domain probe, DNS/SRV discovery, returned-target request or plaintext fallback is performed. IDs, from addresses, capability fingerprints, raw errors, unknown feature bodies and server text are discarded. No SASL authentication, username/credential, compression negotiation, registration, binding/session, stanza, presence, message or roster request is sent. Metadata does not prove host/OS/vendor identity, effective authentication, domain-routing policy, certificate trust or vulnerability exposure".into(),recommendation:"Review intended XMPP metadata exposure, TLS and authentication policy; validate trusted domain/certificate identity and authorization independently".into()})
}
#[cfg(test)]
#[path = "native_xmpp_tests.rs"]
mod tests;
