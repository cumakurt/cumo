// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;
use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};

fn audit(names: &[&str]) -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        usernames: names.iter().map(|s| (*s).into()).collect(),
        passwords: vec!["unused".into()],
        ..Default::default()
    }
}

fn serve(replies: Vec<Vec<u8>>) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        for reply in replies {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut header = [0u8; 2];
            socket.read_exact(&mut header).unwrap();
            let length = usize::from(header[0]);
            assert_eq!(header[1], 0x06);
            let mut body = vec![0u8; length];
            socket.read_exact(&mut body).unwrap();
            socket.write_all(&reply).unwrap();
        }
    });
    (address, handle)
}

#[test]
fn validate_rejects_oversize_dictionary() {
    let names: Vec<_> = (0..9).map(|i| format!("user{i}")).collect();
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        usernames: names,
        ..Default::default()
    };
    assert!(validate_audit(&audit).is_err());
}

#[test]
fn length_51_is_valid_username_risk_indicator() {
    let (address, server) = serve(vec![vec![0x51; VALID_LEN], vec![0x35; INVALID_LEN]]);
    let rows = run(
        Endpoint {
            address,
            host: "winbox.example.test",
            interface: "",
            tls: false,
        },
        &audit(&["admin", "nobody"]),
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(
        rows[0].details.get("Valid username advertisements"),
        Some(&vec!["admin".into()])
    );
    assert_eq!(
        rows[0].details.get("Invalid username advertisements"),
        Some(&vec!["nobody".into()])
    );
}

#[test]
fn only_invalid_lengths_remain_observed() {
    let (address, server) = serve(vec![vec![0x35; INVALID_LEN]]);
    let rows = run(
        Endpoint {
            address,
            host: "winbox.example.test",
            interface: "",
            tls: false,
        },
        &audit(&["guest"]),
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert!(
        rows[0]
            .details
            .get("Valid username advertisements")
            .unwrap()
            .is_empty()
    );
}
