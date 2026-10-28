// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_ldap::tlv;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    time::Duration,
};

fn audit(user: &str, pass: &str) -> AuditConfig {
    AuditConfig {
        enabled: true,
        factory_defaults: false,
        dictionary_source: "custom".into(),
        max_attempts: 1,
        usernames: vec![user.into()],
        passwords: vec![pass.into()],
        ..Default::default()
    }
}

fn integer(value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
    let mut body = bytes[start..].to_vec();
    if body[0] & 128 != 0 {
        body.insert(0, 0);
    }
    tlv(2, &body)
}

fn ldap_message(id: u32, op_tag: u8, body: &[u8]) -> Vec<u8> {
    let mut message = integer(id);
    message.extend(tlv(op_tag, body));
    tlv(0x30, &message)
}

fn bind_ok(id: u32) -> Vec<u8> {
    ldap_message(id, 0x61, &[0x0a, 1, 0, 4, 0, 4, 0])
}

fn nmas_secret(id: u32) -> Vec<u8> {
    let mut body = vec![0x0a, 1, 0, 4, 0, 4, 0];
    body.extend(tlv(0x8a, NMAS_RESPONSE_OID.as_bytes()));
    body.extend(tlv(0x8b, b"super-secret-universal-password"));
    ldap_message(id, 0x78, &body)
}

fn nmas_denied(id: u32) -> Vec<u8> {
    ldap_message(id, 0x78, &[0x0a, 1, 1, 4, 0, 4, 0])
}

fn search_entry(id: u32, dn: &str, attr: &str, secret: &[u8]) -> Vec<u8> {
    let values = tlv(4, secret);
    let mut attribute = tlv(4, attr.as_bytes());
    attribute.extend(tlv(0x31, &values));
    let mut entry = tlv(4, dn.as_bytes());
    entry.extend(tlv(0x30, &tlv(0x30, &attribute)));
    ldap_message(id, 0x64, &entry)
}

fn search_done(id: u32) -> Vec<u8> {
    ldap_message(id, 0x65, &[0x0a, 1, 0, 4, 0, 4, 0])
}

fn serve(replies: Vec<Vec<u8>>) -> (SocketAddr, std::thread::JoinHandle<Vec<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut requests = Vec::new();
        for reply in replies {
            let mut header = [0u8; 2];
            socket.read_exact(&mut header).unwrap();
            assert_eq!(header[0], 0x30);
            let length = if header[1] < 128 {
                usize::from(header[1])
            } else {
                let octets = usize::from(header[1] & 127);
                let mut len_bytes = vec![0u8; octets];
                socket.read_exact(&mut len_bytes).unwrap();
                len_bytes
                    .iter()
                    .fold(0usize, |n, b| (n << 8) | usize::from(*b))
            };
            let mut body = vec![0u8; length];
            socket.read_exact(&mut body).unwrap();
            let mut packet = header.to_vec();
            if header[1] >= 128 {
                // length octets already consumed into body path above; rebuild not needed
            }
            packet.extend(body);
            requests.push(packet);
            socket.write_all(&reply).unwrap();
        }
        requests
    });
    (address, handle)
}

fn invoke(address: SocketAddr, account: &str, user: &str, pass: &str) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "ldap.example.test",
            interface: "",
            tls: false,
        },
        &audit(user, pass),
        account,
        Duration::from_secs(1),
        &mut || true,
    )
}

#[test]
fn validate_account_requires_cn_shaped_dn() {
    assert!(validate_account("CN=admin,O=cqure").is_ok());
    assert!(validate_account("").is_err());
    assert!(validate_account("admin").is_err());
}

#[test]
fn nmas_password_is_redacted_and_secret_never_exported() {
    let account = "CN=paka,OU=hr,O=cqure";
    let (address, server) = serve(vec![bind_ok(1), nmas_secret(2)]);
    let rows = invoke(address, account, "CN=admin,O=cqure", "bind-secret-value");
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(
        rows[0].details["Password attributes"]
            .iter()
            .any(|v| v.contains(REDACTED))
    );
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("super-secret-universal-password"));
    assert!(!encoded.contains("bind-secret-value"));
}

#[test]
fn attribute_read_redacts_password_values() {
    let account = "CN=paka,OU=hr,O=cqure";
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let account_owned = account.to_owned();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let read_one = |socket: &mut std::net::TcpStream| {
            let mut header = [0u8; 2];
            socket.read_exact(&mut header).unwrap();
            let length = if header[1] < 128 {
                usize::from(header[1])
            } else {
                let octets = usize::from(header[1] & 127);
                let mut len_bytes = vec![0u8; octets];
                socket.read_exact(&mut len_bytes).unwrap();
                len_bytes
                    .iter()
                    .fold(0usize, |n, b| (n << 8) | usize::from(*b))
            };
            let mut body = vec![0u8; length];
            socket.read_exact(&mut body).unwrap();
        };
        read_one(&mut socket);
        socket.write_all(&bind_ok(1)).unwrap();
        read_one(&mut socket);
        socket.write_all(&nmas_denied(2)).unwrap();
        read_one(&mut socket);
        socket
            .write_all(&search_entry(
                3,
                &account_owned,
                "userPassword",
                b"ClearTextPass",
            ))
            .unwrap();
        socket.write_all(&search_done(3)).unwrap();
    });
    let rows = invoke(address, account, "CN=admin,O=cqure", "bind-secret-value");
    server.join().unwrap();
    assert_eq!(rows[0].status, "risk_indicator");
    assert_eq!(
        rows[0].details["Password attributes"],
        vec![format!("userpassword={REDACTED}")]
    );
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("ClearTextPass"));
}

#[test]
fn denied_bind_stays_not_assessed() {
    let body = vec![0x0a, 1, 49, 4, 0, 4, 0];
    let (address, server) = serve(vec![ldap_message(1, 0x61, &body)]);
    let rows = invoke(
        address,
        "CN=paka,OU=hr,O=cqure",
        "CN=admin,O=cqure",
        "wrong",
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "not_assessed");
}
