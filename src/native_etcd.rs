// SPDX-License-Identifier: AGPL-3.0-only
//! etcd version endpoint; never requests the keys API.
use crate::{
    native_metadata::{Identity, Inventory, json, row, version},
    native_wire::Error,
};
use std::collections::BTreeMap;
pub fn parse(body: &[u8]) -> Result<Inventory, Error> {
    let value = json(body)?;
    let server = version(value["etcdserver"].as_str().ok_or(Error::InvalidResponse)?)?;
    let cluster = version(
        value["etcdcluster"]
            .as_str()
            .ok_or(Error::InvalidResponse)?,
    )?;
    let mut result = row(
        "native-etcd-version",
        "etcd server and cluster version advertisements",
    );
    result.observed(
        Identity {
            source: "etcd-version-api".into(),
            protocol: "etcd HTTP API".into(),
            product: "etcd".into(),
            version: Some(server.clone()),
            ..Default::default()
        },
        BTreeMap::from([(
            "Version advertisements".into(),
            vec![format!("Server: {server}"), format!("Cluster: {cluster}")],
        )]),
    )?;
    Ok(result)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn version_schema_cannot_be_replaced_by_generic_version_or_duplicate_keys() {
        assert_eq!(
            parse(br#"{"etcdserver":"3.5.17","etcdcluster":"3.5.0"}"#)
                .unwrap()
                .identity
                .unwrap()
                .version
                .as_deref(),
            Some("3.5.17")
        );
        for body in [
            br#"{"version":"3.5.17"}"#.as_slice(),
            br#"{"etcdserver":"3.5","etcdserver":"4.0","etcdcluster":"3.5"}"#,
            b"<html>login</html>",
        ] {
            assert!(parse(body).is_err());
        }
    }
}
