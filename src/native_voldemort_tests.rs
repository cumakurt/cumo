// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const CLUSTER: &str = "<cluster><name>fixture</name><server><id>0</id><host>outside.invalid</host><socket-port>6666</socket-port><admin-port>6667</admin-port><partitions>0, 1</partitions></server></cluster>";
const STORES: &str = "<stores><store><name>sample</name><persistence>bdb</persistence><routing>client</routing><owners>PRIVATE-owner</owners><description>PRIVATE-description</description><key-serializer><type>PRIVATE-serializer</type></key-serializer></store></stores>";
fn versioned(xml: &str) -> Vec<u8> {
    let mut bytes = vec![0, 0, 1];
    bytes.extend([0; 8]);
    bytes.extend(xml.as_bytes());
    bytes
}
fn response(xml: &str) -> Vec<u8> {
    let value = versioned(xml);
    let mut bytes = vec![0, 0, 0, 0, 0, 1];
    bytes.extend((value.len() as u32).to_be_bytes());
    bytes.extend(value);
    bytes
}
#[test]
fn metadata_exchange_uses_only_fixed_local_gets_and_never_contacts_advertised_nodes() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut hello = [0; 3];
        stream.read_exact(&mut hello).unwrap();
        assert_eq!(&hello, b"vp3");
        stream.write_all(b"ok").unwrap();
        for (key, xml) in [
            (b"cluster.xml".as_slice(), CLUSTER),
            (b"stores.xml", STORES),
        ] {
            let mut prefix = [0; 17];
            stream.read_exact(&mut prefix).unwrap();
            assert_eq!(&prefix[..13], b"\x01\0\x08metadata\0\0");
            assert_eq!(
                u32::from_be_bytes(prefix[13..17].try_into().unwrap()) as usize,
                key.len()
            );
            let mut tail = vec![0; key.len() + 1];
            stream.read_exact(&mut tail).unwrap();
            assert_eq!(&tail[..key.len()], key);
            assert_eq!(tail[key.len()], 0);
            for chunk in response(xml).chunks(3) {
                stream.write_all(chunk).unwrap();
            }
        }
        crate::native_transport_fixture::finish(stream);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Cluster name advertisement"], ["fixture"]);
    assert!(row.details["Node advertisements"][0].contains("outside.invalid"));
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}
#[test]
fn versioned_framing_and_xml_metadata_reject_truncation_conflicts_entities_and_oversized_values() {
    let bytes = versioned(CLUSTER);
    for length in 0..11 {
        assert!(value(&bytes[..length]).is_err());
    }
    for width in [0, 9, 255] {
        let mut changed = bytes.clone();
        changed[2] = width;
        assert!(value(&changed).is_err());
    }
    let mut clock = vec![0, 2, 1, 0, 1, 1, 0, 0, 1];
    clock.extend([0; 8]);
    clock.extend(CLUSTER.as_bytes());
    assert!(value(&clock).is_err());
    for document in [
        CLUSTER.replace("</cluster>", ""),
        CLUSTER.replace("<id>0</id>", "<id>0</id><id>1</id>"),
        CLUSTER.replace("outside.invalid", "outside.invalid/path"),
        CLUSTER.replace(
            "<socket-port>6666</socket-port>",
            "<socket-port>0</socket-port>",
        ),
        CLUSTER.replace("0, 1", "0, 0"),
        format!("<!DOCTYPE cluster [<!ENTITY x SYSTEM 'file:///PRIVATE'>]>{CLUSTER}"),
    ] {
        assert!(cluster(document.as_bytes()).is_err());
    }
    for document in [STORES.replace("client","unsupported"),STORES.replace("</store>","<name>duplicate</name></store>"),STORES.replace("</stores>","<store><name>sample</name><persistence>bdb</persistence><routing>client</routing></store></stores>")] {assert!(stores(document.as_bytes()).is_err());}
    assert!(
        !serde_json::to_string(&stores(STORES.as_bytes()).unwrap())
            .unwrap()
            .contains("PRIVATE")
    );
}
#[test]
fn explicit_metadata_denial_stops_without_reading_other_keys_or_saving_error_text() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        stream.read_exact(&mut [0; 3]).unwrap();
        stream.write_all(b"ok").unwrap();
        let mut expected = vec![0; request(Metadata::Cluster).len()];
        stream.read_exact(&mut expected).unwrap();
        assert_eq!(expected, request(Metadata::Cluster));
        stream.write_all(b"\0\x01\0\x07PRIVATE").unwrap();
        crate::native_transport_fixture::finish(stream);
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}

#[test]
fn failed_store_definition_read_retains_completed_cluster_metadata_through_factory() {
    use std::io::{Read, Write};
    let rows = crate::native_transport_fixture::run("VP3", |mut stream| {
        assert_eq!(
            crate::native_transport_fixture::bytes(&mut stream, 3),
            b"vp3"
        );
        stream.write_all(b"ok").unwrap();
        for (metadata, reply) in [
            (Metadata::Cluster, response(CLUSTER)),
            (Metadata::Stores, vec![0, 0, 0, 0, 0, 2]),
        ] {
            let mut bytes = vec![0; request(metadata).len()];
            stream.read_exact(&mut bytes).unwrap();
            assert_eq!(bytes, request(metadata));
            stream.write_all(&reply).unwrap();
        }
        crate::native_transport_fixture::finish(stream);
    });
    let row = &rows[0];
    assert_eq!(row.id, "native-voldemort-info");
    assert_eq!(row.status, "observed");
    assert!(row.details.contains_key("Cluster name advertisement"));
    assert!(!row.details.contains_key("Store definition advertisements"));
    assert!(row.details["Assessment coverage"][0].contains("incomplete"));
}

#[test]
fn partition_lists_use_their_own_budget_and_allow_unassigned_nodes() {
    let list = (0..1024)
        .map(|partition| partition.to_string())
        .collect::<Vec<_>>()
        .join(", ");
    assert!(list.len() > 256);
    let document = CLUSTER.replace("0, 1", &list);
    let details = cluster(document.as_bytes()).unwrap();
    assert!(details["Cluster inventory coverage"][0].contains("1024 unique partitions"));
    assert!(cluster(CLUSTER.replace("0, 1", "").as_bytes()).is_ok());
    let over = CLUSTER.replace("0, 1", &format!("{list}, 1024"));
    assert!(matches!(cluster(over.as_bytes()), Err(Error::ByteLimit)));
}
