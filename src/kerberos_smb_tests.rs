// SPDX-License-Identifier: AGPL-3.0-only
//! Real Kerberos SMB session against the private Samba + KDC fixture.
//!
//! The fixture writes one JSON file describing its ephemeral ports, realm,
//! keytab, `krb5.conf` and credential cache. `CUMO_KRB_FIXTURE_CONFIG` points
//! at it so a manual run can reuse a fixture started with `--serve`.
use super::*;
use crate::kerberos::Context;
use std::{
    path::PathBuf,
    time::{Duration, Instant},
};

fn fixture_config() -> serde_json::Value {
    let path = std::env::var("CUMO_KRB_FIXTURE_CONFIG")
        .expect("CUMO_KRB_FIXTURE_CONFIG must name the Kerberos fixture description");
    serde_json::from_slice(&std::fs::read(path).expect("fixture description"))
        .expect("fixture json")
}

fn fixture_endpoint(config: &serde_json::Value) -> Endpoint<'static> {
    let host: &'static str = Box::leak(
        config["host"]
            .as_str()
            .expect("fixture host")
            .to_string()
            .into_boxed_str(),
    );
    let port = config["port"].as_u64().expect("fixture port") as u16;
    Endpoint {
        address: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        host,
        interface: "",
        tls: false,
    }
}

#[test]
#[ignore = "requires a private KDC, MIT kinit and Samba"]
fn private_samba_kerberos_session_is_signed_and_reads_shares() {
    let config = fixture_config();
    let host = config["host"].as_str().expect("fixture host");
    let cache = PathBuf::from(config["ccache"].as_str().expect("fixture ccache"));
    let conf = PathBuf::from(config["krb5_conf"].as_str().expect("fixture krb5.conf"));
    let realm = config["realm"].as_str().expect("fixture realm");
    assert!(!realm.is_empty());
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut active = || true;

    let mut context = Context::prepare_with(host, &cache, Some(&conf), deadline, &mut active)
        .expect("Kerberos context from the fixture cache");
    assert_eq!(context.realm, realm);
    assert!(context.client_principal().contains('@'));
    let endpoint = fixture_endpoint(&config);
    let mut smb = Smb::connect_kerberos(endpoint, &mut context, deadline, &mut active)
        .expect("Kerberos-authenticated SMB session");
    // The fixture raises `server max protocol` to SMB3_11 and the client now
    // offers 3.1.1 first, so Kerberos also runs over the derived-CMAC session.
    assert_eq!(smb.dialect(), 0x0311);

    // Share enumeration and traversal both run over the signed session.
    let info = smb
        .tree_connect_info(host, "Selected")
        .expect("tree connect over Kerberos");
    assert_eq!(info.type_label(), "disk");
    let directory = smb.open("", true).expect("open share root");
    let entries = smb.list(directory).expect("list share root");
    assert!(
        entries
            .iter()
            .any(|entry| entry.contains("metadata-only.txt")),
        "fixture content must be visible: {entries:?}"
    );
    smb.close(directory);
    smb.logout();
}
