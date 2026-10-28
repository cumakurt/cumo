// SPDX-License-Identifier: AGPL-3.0-only
//! Complete Ignition StatusPing JSON and gwinfo key/value advertisements.
use crate::{
    native_metadata::{Identity, Inventory, json, row, text, version},
    native_wire::Error,
};
use std::collections::BTreeMap;
pub const PATHS: &[&str] = &[
    "/system/gwinfo",
    "/system/StatusPing",
    "/StatusPing",
    "/main/system/gwinfo",
];
pub fn parse(path: &str, body: &[u8]) -> Result<Inventory, Error> {
    if body.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let mut values = BTreeMap::new();
    if ["/system/StatusPing", "/StatusPing"].contains(&path) {
        let value = json(body)?;
        let object = value.as_object().ok_or(Error::InvalidResponse)?;
        for key in [
            "version",
            "state",
            "os",
            "runtimeVersion",
            "role",
            "peerAddress",
        ] {
            if let Some(value) = object.get(key) {
                values.insert(
                    key.to_owned(),
                    text(value.as_str().ok_or(Error::InvalidResponse)?)?,
                );
            }
        }
    } else if ["/system/gwinfo", "/main/system/gwinfo"].contains(&path) {
        let body = std::str::from_utf8(body)
            .map_err(|_| Error::InvalidResponse)?
            .trim();
        let mut seen = std::collections::BTreeSet::new();
        for (i, pair) in body.split(';').filter(|p| !p.trim().is_empty()).enumerate() {
            if i >= 64 {
                return Err(Error::ByteLimit);
            }
            let (key, value) = pair.split_once('=').ok_or(Error::InvalidResponse)?;
            let key = key.trim();
            if !seen.insert(key) {
                return Err(Error::InvalidResponse);
            }
            if let Some(normalized) = match key {
                "Version" => Some("version"),
                "ContextStatus" => Some("state"),
                "OS" => Some("os"),
                "RuntimeVersion" => Some("runtimeVersion"),
                "Role" => Some("role"),
                "PeerAddress" => Some("peerAddress"),
                _ => None,
            } {
                values.insert(normalized.into(), text(value.trim())?);
            }
        }
    } else {
        return Err(Error::InvalidResponse);
    }
    let version = version(values.get("version").ok_or(Error::InvalidResponse)?)?;
    let state = values.get("state").ok_or(Error::InvalidResponse)?;
    if ![
        "RUNNING", "STARTING", "STOPPING", "STOPPED", "FAULTED", "UNKNOWN",
    ]
    .contains(&state.to_ascii_uppercase().as_str())
    {
        return Err(Error::InvalidResponse);
    }
    let mut result = row(
        "native-ignition-info",
        "Ignition Gateway identity advertisements",
    );
    let identity = Identity {
        source: format!("ignition:{path}"),
        protocol: "Ignition HTTP".into(),
        product: "Inductive Automation Ignition".into(),
        version: Some(version),
        operating_system: values.get("os").cloned(),
        ..Default::default()
    };
    let fields = values
        .into_iter()
        .map(|(key, value)| (key, vec![value]))
        .collect();
    result.observed(identity, fields)?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn both_gateway_formats_require_identity_and_state() {
        for (path, body) in [
            (
                PATHS[0],
                b"Version=8.3.4;ContextStatus=RUNNING;OS=Linux;Private=SECRET".as_slice(),
            ),
            (
                PATHS[1],
                br#"{"version":"8.1.40","state":"RUNNING","os":"Linux","private":"SECRET"}"#,
            ),
        ] {
            let result = parse(path, body).unwrap();
            assert!(result.identity.unwrap().version.is_some());
            assert!(!format!("{:?}", result.row).contains("SECRET"));
        }
        assert!(parse(PATHS[0], b"Version=8.3.4;Version=7.9;ContextStatus=RUNNING").is_err());
        assert!(parse(PATHS[1], br#"{"version":"8.1.40"}"#).is_err());
    }
}
