// SPDX-License-Identifier: AGPL-3.0-only
//! ICAP OPTIONS metadata; no HTTP content submission or adaptation operations.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const PATHS: &[&str] = &["/", "/avscan", "/echo", "/srv_clamav", "/url_check"];
fn parse(lines: &[String]) -> Result<Vec<String>, Error> {
    let mut words = lines
        .first()
        .ok_or(Error::InvalidResponse)?
        .split_whitespace();
    if words.next() != Some("ICAP/1.0") {
        return Err(Error::InvalidResponse);
    }
    let code = words.next().ok_or(Error::InvalidResponse)?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    let code = code.parse::<u16>().map_err(|_| Error::InvalidResponse)?;
    if !(200..=599).contains(&code) {
        return Err(Error::InvalidResponse);
    }
    let mut fields = BTreeMap::<String, String>::new();
    for line in &lines[1..] {
        let (name, value) = line.split_once(':').ok_or(Error::InvalidResponse)?;
        if name.is_empty()
            || name.len() > 100
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.chars().any(|c| c.is_control() && c != '\t')
        {
            return Err(Error::InvalidResponse);
        }
        let name = name.to_ascii_lowercase();
        if [
            "istag",
            "service",
            "methods",
            "encapsulated",
            "opt-body-type",
            "preview",
            "max-connections",
            "options-ttl",
            "allow",
            "server",
        ]
        .contains(&name.as_str())
            && fields.insert(name, value.trim().into()).is_some()
        {
            return Err(Error::InvalidResponse);
        }
    }
    let raw = fields.get("istag").ok_or(Error::InvalidResponse)?;
    let quoted = raw
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .ok_or(Error::InvalidResponse)?;
    let mut tag = String::new();
    let mut escaped = false;
    for c in quoted.chars() {
        if escaped {
            tag.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' || !c.is_ascii_graphic() {
            return Err(Error::InvalidResponse);
        } else {
            tag.push(c);
        }
    }
    if escaped || tag.is_empty() || tag.len() > 32 || tag.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    let mut values = vec![
        format!("OPTIONS status: {code}"),
        format!("Service state tag: {tag}"),
    ];
    if code != 200 {
        return Ok(values);
    }
    let methods = fields.get("methods").ok_or(Error::InvalidResponse)?;
    let methods = methods.split(',').map(str::trim).collect::<Vec<_>>();
    if methods.is_empty()
        || methods.len() > 16
        || methods.iter().any(|method| {
            method.is_empty()
                || method.len() > 64
                || !method
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        })
    {
        return Err(Error::InvalidResponse);
    }
    let methods = methods.join(", ");
    if methods.len() > 400 {
        return Err(Error::ByteLimit);
    }
    values.push(format!("Method advertisements: {methods}"));
    let encapsulated = fields.get("encapsulated").ok_or(Error::InvalidResponse)?;
    let (kind, offset) = encapsulated.split_once('=').ok_or(Error::InvalidResponse)?;
    if offset.trim() != "0"
        || !matches!(kind.trim(), "null-body" | "opt-body")
        || (kind.trim() == "opt-body" && !fields.contains_key("opt-body-type"))
    {
        return Err(Error::InvalidResponse);
    }
    values.push(
        if kind.trim() == "opt-body" {
            "An optional OPTIONS body was advertised and discarded"
        } else {
            "No OPTIONS body was advertised"
        }
        .into(),
    );
    for name in [
        "service",
        "server",
        "opt-body-type",
        "allow",
        "preview",
        "max-connections",
        "options-ttl",
    ] {
        if let Some(value) = fields.get(name) {
            if value.len() > 400 {
                return Err(Error::ByteLimit);
            }
            if matches!(name, "preview" | "max-connections" | "options-ttl")
                && (value.is_empty()
                    || !value.bytes().all(|b| b.is_ascii_digit())
                    || value.parse::<u64>().is_err())
            {
                return Err(Error::InvalidResponse);
            }
            values.push(format!("{name}: {value}"));
        }
    }
    Ok(values)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let deadline = crate::native_wire::deadline(timeout);
    let mut remaining = 65536_usize;
    let mut confirmed = false;
    let mut details = BTreeMap::new();
    let target = crate::targets::Target::parse(endpoint.host)
        .ok()
        .filter(|target| target.scheme.is_none());
    let Some(target) = target else {
        return crate::native_wire::failed(
            "native-icap-info",
            "ICAP service metadata",
            Error::InvalidResponse,
        );
    };
    let authority = format!(
        "{}:{}",
        crate::targets::authority(&target.host),
        endpoint.address.port()
    );
    for path in PATHS {
        let result = (|| -> Result<Vec<String>, Error> {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            let request = format!(
                "OPTIONS icap://{authority}{path} ICAP/1.0\r\nHost: {authority}\r\nUser-Agent: Cumo/0.1\r\nEncapsulated: null-body=0\r\nConnection: close\r\n\r\n"
            );
            remaining = remaining
                .checked_sub(request.len())
                .ok_or(Error::ByteLimit)?;
            session.send(request.as_bytes())?;
            let mut lines = Vec::new();
            let mut size = 0;
            loop {
                let line = session.line()?;
                size += line.len() + 2;
                remaining = remaining
                    .checked_sub(line.len() + 2)
                    .ok_or(Error::ByteLimit)?;
                if size > 16384 || lines.len() > 128 {
                    return Err(Error::ByteLimit);
                }
                if line.is_empty() {
                    break;
                }
                lines.push(line);
            }
            parse(&lines)
        })();
        match result {
            Ok(values) => {
                confirmed = true;
                details.insert(format!("OPTIONS {path}"), values);
            }
            Err(error) => {
                details.insert(
                    format!("OPTIONS {path}"),
                    vec![format!("Not assessed: {}", error.reason())],
                );
            }
        }
    }
    ResultRow{id:"native-icap-info".into(),title:"ICAP service metadata".into(),status:if confirmed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"Only OPTIONS was sent to five fixed paths on the selected endpoint. Complete bounded response headers require ICAP framing and a valid service-state tag; successful replies additionally require method and encapsulation metadata. Per-path denials and incomplete checks remain explicit. Service text/tags are advertisements, not verified antivirus coverage or authorization. Response bodies were discarded; no REQMOD, RESPMOD, HTTP content or credentials were sent".into(),
        recommendation:"Review intentional ICAP management exposure and verify service configuration and effective adaptation policy independently".into()}
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    #[test]
    fn icap_options_requires_service_tag_and_complete_typed_capability_fields() {
        let good = [
            "ICAP/1.0 200 OK",
            "ISTag: \"fixture-1\"",
            "Methods: RESPMOD",
            "Service: Synthetic antivirus interface",
            "Encapsulated: null-body=0",
            "Max-Connections: 8",
            "WWW-Authenticate: Basic realm=PRIVATE",
        ]
        .map(str::to_owned);
        let values = parse(&good).unwrap();
        assert!(
            values
                .iter()
                .any(|value| value == "Method advertisements: RESPMOD")
        );
        assert!(!values.join(" ").contains("PRIVATE"));
        for name in ["ISTag:", "Methods:", "Encapsulated:"] {
            let mut missing = good.to_vec();
            missing.retain(|line| !line.starts_with(name));
            assert!(parse(&missing).is_err());
        }
        for bad in [
            "ISTag: \"duplicate\"",
            "Methods: INV ALID",
            "Preview: -1",
            "Encapsulated: req-hdr=0",
        ] {
            let mut invalid = good.to_vec();
            invalid.push(bad.into());
            assert!(parse(&invalid).is_err());
        }
        let mut invalid = good.to_vec();
        invalid[2] = "Methods: INVALID METHOD".into();
        assert!(parse(&invalid).is_err());
        invalid[2] = format!("Methods: {}", vec!["LONG_METHOD_NAME"; 16].join(","));
        assert!(parse(&invalid).is_ok());
        invalid[2] = format!("Methods: {}", vec!["X".repeat(64); 16].join(","));
        assert!(parse(&invalid).is_err());
        let denied = ["ICAP/1.0 403 Forbidden".into(), "ISTag: \"state\"".into()];
        assert_eq!(parse(&denied).unwrap().len(), 2);
    }
    #[test]
    fn native_icap_probes_only_fixed_options_paths_without_adapting_content() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for path in PATHS {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut socket = BufReader::new(socket);
                let mut request = String::new();
                loop {
                    let mut line = String::new();
                    assert!(socket.read_line(&mut line).unwrap() > 0);
                    request.push_str(&line);
                    assert!(request.len() < 4096);
                    if line == "\r\n" {
                        break;
                    }
                }
                assert!(request.starts_with(&format!(
                    "OPTIONS icap://localhost:{}{path} ICAP/1.0\r\n",
                    address.port()
                )));
                assert!(request.contains("Encapsulated: null-body=0\r\n"));
                assert!(!request.contains("Authorization:"));
                let reply = if *path == "/echo" {
                    "ICAP/1.0 404 Not found\r\nISTag: \"fixture\"\r\n\r\n"
                } else {
                    "ICAP/1.0 200 OK\r\nISTag: \"fixture\"\r\nMethods: REQMOD\r\nService: Synthetic ICAP\r\nEncapsulated: null-body=0\r\n\r\n"
                };
                socket.get_mut().write_all(reply.as_bytes()).unwrap();
                assert_eq!(socket.read(&mut [0]).unwrap(), 0);
            }
        });
        let mut rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "ICAP",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows.len(), 1);
        let row = rows.remove(0);
        assert_eq!(row.status, "observed");
        assert_eq!(row.details.len(), 5);
        assert!(row.details["OPTIONS /echo"][0].contains("404"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
    #[test]
    fn icap_cancelled_inventory_retains_per_path_limits_without_connecting() {
        let row = run(
            Endpoint {
                address: "127.0.0.1:9".parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_millis(1),
            &mut || false,
        );
        assert_eq!(row.status, "not_assessed");
        assert_eq!(row.details.len(), PATHS.len());
        assert!(
            row.details
                .values()
                .flatten()
                .all(|value| value.contains("cancelled"))
        );
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
