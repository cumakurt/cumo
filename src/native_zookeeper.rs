// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed four-letter diagnostics; no znode access or state-changing commands.
use crate::{
    native_metadata::{Identity, Inventory, row, text, version},
    native_wire::{Endpoint, Error, Session},
};
use std::{collections::BTreeMap, time::Duration};
pub(crate) fn parse(command: &str, bytes: &[u8]) -> Result<Inventory, Error> {
    if bytes.len() > 16384 {
        return Err(Error::ByteLimit);
    }
    let body = std::str::from_utf8(bytes)
        .map_err(|_| Error::InvalidResponse)?
        .trim();
    let mut result = row(
        &format!("native-zookeeper-{command}"),
        &format!("ZooKeeper {command} metadata"),
    );
    if body == format!("{command} is not executed because it is not in the whitelist.") {
        result.row.details.insert(
            "Command outcome".into(),
            vec!["Command rejected by the advertised whitelist; identity unverified".into()],
        );
        return Ok(result);
    }
    let mut identity = Identity {
        source: format!("zookeeper-{command}"),
        protocol: "ZooKeeper".into(),
        product: "Apache ZooKeeper".into(),
        ..Default::default()
    };
    let mut fields = BTreeMap::new();
    match command {
        "ruok" if body == "imok" => {
            fields.insert(
                "Liveness response".into(),
                vec!["imok; no version or authorization conclusion".into()],
            );
        }
        "envi" => {
            let body = body
                .strip_prefix("Environment:\n")
                .or_else(|| body.strip_prefix("Environment:\r\n"))
                .ok_or(Error::InvalidResponse)?;
            let mut values = BTreeMap::new();
            for line in body.lines() {
                let (key, value) = line.split_once('=').ok_or(Error::InvalidResponse)?;
                if values.insert(key, value).is_some() {
                    return Err(Error::InvalidResponse);
                }
            }
            identity.version = Some(version(
                values
                    .get("zookeeper.version")
                    .ok_or(Error::InvalidResponse)?
                    .split(',')
                    .next()
                    .ok_or(Error::InvalidResponse)?,
            )?);
            identity.hostname = values.get("host.name").map(|s| text(s)).transpose()?;
            identity.operating_system = values.get("os.name").map(|s| text(s)).transpose()?;
            for key in [
                "zookeeper.version",
                "os.name",
                "os.arch",
                "os.version",
                "java.version",
            ] {
                if let Some(value) = values.get(key) {
                    fields.insert(key.into(), vec![text(value)?]);
                }
            }
        }
        "stat" => {
            let first = body
                .lines()
                .next()
                .and_then(|v| v.strip_prefix("Zookeeper version: "))
                .ok_or(Error::InvalidResponse)?;
            identity.version = Some(version(
                first.split(',').next().ok_or(Error::InvalidResponse)?,
            )?);
            let modes: Vec<_> = body
                .lines()
                .filter_map(|l| l.strip_prefix("Mode: "))
                .collect();
            if modes.len() != 1
                || !["leader", "follower", "standalone", "observer", "read-only"]
                    .contains(&modes[0])
            {
                return Err(Error::InvalidResponse);
            }
            fields.insert("Advertised server mode".into(), vec![modes[0].into()]);
        }
        _ => return Err(Error::InvalidResponse),
    }
    result.observed(identity, fields)?;
    Ok(result)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Inventory> {
    let deadline = crate::native_wire::deadline(timeout);
    ["ruok", "envi", "stat"]
        .into_iter()
        .map(|command| {
            (|| {
                let mut wire = Session::connect(endpoint, deadline, &mut *active)?;
                wire.send(command.as_bytes())?;
                parse(command, &wire.read_to_eof(16384)?)
            })()
            .unwrap_or_else(|error: Error| {
                let mut r = row(
                    &format!("native-zookeeper-{command}"),
                    &format!("ZooKeeper {command} metadata"),
                );
                r.row.evidence = error.reason().into();
                r
            })
        })
        .collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn identities_need_complete_command_specific_responses() {
        assert!(parse("ruok", b"prefix imok").is_err());
        assert!(
            parse("ruok", b"imok")
                .unwrap()
                .identity
                .unwrap()
                .version
                .is_none()
        );
        let result=parse("envi",b"Environment:\nzookeeper.version=3.9.3,build\nhost.name=fixture\nos.name=Linux\njava.class.path=SECRET\n").unwrap();
        assert_eq!(result.identity.unwrap().version.as_deref(), Some("3.9.3"));
        assert!(!format!("{:?}", result.row).contains("SECRET"));
        assert!(
            parse(
                "envi",
                b"Environment:\nzookeeper.version=3.9.3\nzookeeper.version=4.0"
            )
            .is_err()
        );
        assert_eq!(
            parse(
                "ruok",
                b"ruok is not executed because it is not in the whitelist."
            )
            .unwrap()
            .row
            .status,
            "not_assessed"
        );
    }
}
