// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn document(fields: Vec<Vec<u8>>) -> Vec<u8> {
    let mut bytes = vec![0; 4];
    for field in fields {
        bytes.extend(field);
    }
    bytes.push(0);
    let size = bytes.len() as i32;
    bytes[..4].copy_from_slice(&size.to_le_bytes());
    bytes
}
fn int(name: &str, value: i32) -> Vec<u8> {
    let mut bytes = vec![16];
    bytes.extend(name.as_bytes());
    bytes.push(0);
    bytes.extend(value.to_le_bytes());
    bytes
}
fn string(name: &str, value: &str) -> Vec<u8> {
    let mut bytes = vec![2];
    bytes.extend(name.as_bytes());
    bytes.push(0);
    bytes.extend(((value.len() + 1) as i32).to_le_bytes());
    bytes.extend(value.as_bytes());
    bytes.push(0);
    bytes
}
fn object(name: &str, kind: u8, value: Vec<u8>) -> Vec<u8> {
    let mut bytes = vec![kind];
    bytes.extend(name.as_bytes());
    bytes.push(0);
    bytes.extend(value);
    bytes
}
fn frame(id: u32, document: Vec<u8>, checksum: bool) -> Vec<u8> {
    let mut payload = u32::from(checksum).to_le_bytes().to_vec();
    payload.push(0);
    payload.extend(document);
    let mut bytes = ((payload.len() + 16 + if checksum { 4 } else { 0 }) as i32)
        .to_le_bytes()
        .to_vec();
    bytes.extend(9_i32.to_le_bytes());
    bytes.extend(id.to_le_bytes());
    bytes.extend(2013_i32.to_le_bytes());
    bytes.extend(payload);
    if checksum {
        let crc = crc32c(&[&bytes]);
        bytes.extend(crc.to_le_bytes());
    }
    bytes
}
#[test]
fn mongo_replies_require_matching_transactions_complete_bson_and_valid_checksums() {
    assert_eq!(crc32c(&[b"123456789"]), 0xe3069283);
    for checksum in [false, true] {
        let bytes = frame(
            42,
            document(vec![int("ok", 1), string("version", "8.0")]),
            checksum,
        );
        assert_eq!(
            reply(&bytes[..16], &bytes[16..], 42).unwrap()["version"],
            "8.0"
        );
        assert!(reply(&bytes[..16], &bytes[16..], 43).is_err());
        for end in 16..bytes.len() {
            assert!(reply(&bytes[..16], &bytes[16..end], 42).is_err());
        }
        let mut bad = bytes;
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(reply(&bad[..16], &bad[16..], 42).is_err());
    }
}
#[test]
fn catalog_denial_is_not_an_empty_catalog_and_duplicate_names_are_invalid() {
    let denied = serde_json::json!({"ok":0,"code":13,"errmsg":"PRIVATE"});
    let details = catalog(&denied).unwrap();
    assert!(!details.contains_key("Database names"));
    assert!(details["Catalog outcome"][0].contains("denied"));
    assert!(!serde_json::to_string(&details).unwrap().contains("PRIVATE"));
    assert!(catalog(&serde_json::json!({"ok":1,"databases":[{"name":"a"},{"name":"a"}]})).is_err());
    assert!(
        catalog(&serde_json::json!({"ok":1,"databases":[{"name":"a","sizeOnDisk":-1}]})).is_err()
    );
}
#[test]
fn native_mongo_only_sends_three_read_only_metadata_commands_and_retains_access_denials() {
    use std::io::Write;
    for denied in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            for (index, name) in ["buildInfo", "serverStatus", "listDatabases"]
                .into_iter()
                .enumerate()
            {
                let mut header = [0; 16];
                socket.read_exact(&mut header).unwrap();
                assert_eq!(header[12..], 2013_i32.to_le_bytes());
                assert_eq!(header[8..12], [0; 4]);
                let size = i32::from_le_bytes(header[..4].try_into().unwrap()) as usize;
                let mut body = vec![0; size - 16];
                socket.read_exact(&mut body).unwrap();
                assert_eq!(body[..5], [0; 5]);
                assert_eq!(body[9], 16);
                assert_eq!(&body[10..10 + name.len()], name.as_bytes());
                assert_eq!(body[10 + name.len()], 0);
                assert!(body.ends_with(b"\x02$db\0\x06\0\0\0admin\0\0"));
                let reply = if denied {
                    document(vec![
                        int("ok", 0),
                        int("code", 13),
                        string("errmsg", "PRIVATE_ERROR"),
                    ])
                } else {
                    match index {
                        0 => document(vec![
                            int("ok", 1),
                            string("version", "8.0.3"),
                            int("bits", 64),
                            string("privatePath", "PRIVATE_PATH"),
                        ]),
                        1 => document(vec![
                            int("ok", 1),
                            string("host", "node-a"),
                            int("uptime", 42),
                            object(
                                "connections",
                                3,
                                document(vec![int("current", 1), int("available", 1024)]),
                            ),
                        ]),
                        _ => {
                            assert!(
                                body.windows(20)
                                    .any(|bytes| bytes == b"authorizedDatabases\0")
                            );
                            document(vec![
                                int("ok", 1),
                                object(
                                    "databases",
                                    4,
                                    document(vec![object(
                                        "0",
                                        3,
                                        document(vec![
                                            string("name", "app"),
                                            int("sizeOnDisk", 1024),
                                        ]),
                                    )]),
                                ),
                                int("totalSize", 1024),
                            ])
                        }
                    }
                };
                let id = u32::from_le_bytes(header[4..8].try_into().unwrap());
                socket.write_all(&frame(id, reply, index == 1)).unwrap();
            }
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "MongoDB",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|row| row.status == "observed"));
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE_"));
        if denied {
            assert!(!rows[1].details.contains_key("Database names"));
        } else {
            assert_eq!(rows[1].details["Database names"], ["app"]);
            assert!(
                rows[0].details["Server metadata"].contains(&"connections.available = 1024".into())
            );
        }
    }
}
#[test]
fn cancelled_mongo_inventory_never_connects() {
    assert!(
        run(
            Endpoint {
                address: "127.0.0.1:1".parse().unwrap(),
                host: "localhost",
                interface: "",
                tls: false
            },
            Duration::from_secs(1),
            || false
        )
        .is_empty()
    );
}
