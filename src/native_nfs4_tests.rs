// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    time::Duration,
};
fn reply(id: u32, tag: &str, directory: bool) -> Vec<u8> {
    let mut bytes = Vec::new();
    for value in [id, 1, 0, 0, 0, 0, 0] {
        number(&mut bytes, value);
    }
    opaque(&mut bytes, tag.as_bytes());
    for value in [2, 24, 0, if directory { 26 } else { 9 }, 0] {
        number(&mut bytes, value);
    }
    if directory {
        bytes.extend([0; 8]);
        number(&mut bytes, 1);
        bytes.extend(3u64.to_be_bytes());
        opaque(&mut bytes, b"public-folder");
        bitmap(&mut bytes, ENTRY);
        let mut attrs = Vec::new();
        number(&mut attrs, 2);
        attrs.extend(4096u64.to_be_bytes());
        opaque(&mut bytes, &attrs);
        number(&mut bytes, 0);
        number(&mut bytes, 0); // No next entry, server EOF false.
    } else {
        bitmap(&mut bytes, SPACE);
        let attrs = [50u64, 60, 100, 1000, 2000, 10000]
            .into_iter()
            .flat_map(u64::to_be_bytes)
            .collect::<Vec<_>>();
        opaque(&mut bytes, &attrs);
    }
    bytes
}
#[test]
fn compounds_require_fresh_xid_echoed_tag_requested_attributes_and_complete_results() {
    for directory in [false, true] {
        let bytes = reply(7, "cumo-test", directory);
        let Outcome::Observed(details) = parse(7, "cumo-test", directory, &bytes).unwrap() else {
            panic!()
        };
        if directory {
            assert!(details["Root first-page entries"][0].contains("public-folder"));
            assert!(details["Listing scope"][0].contains("false"));
        } else {
            assert_eq!(details["Total bytes"], ["10000"]);
            assert_eq!(details["Available file slots"], ["50"]);
        }
        for cut in 0..bytes.len() {
            assert!(parse(7, "cumo-test", directory, &bytes[..cut]).is_err());
        }
        assert!(parse(8, "cumo-test", directory, &bytes).is_err());
        assert!(parse(7, "stale-tag", directory, &bytes).is_err());
        assert!(parse(7, "cumo-test", !directory, &bytes).is_err());
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(parse(7, "cumo-test", directory, &extra).is_err());
    }
    let mut bytes = Vec::new();
    for value in [7, 1, 0, 0, 0, 0, 10016] {
        number(&mut bytes, value);
    }
    opaque(&mut bytes, b"cumo-test");
    for value in [1, 24, 10016] {
        number(&mut bytes, value);
    }
    assert_eq!(
        parse(7, "cumo-test", false, &bytes).unwrap(),
        Outcome::Denied(10016)
    );
    let mut unexpected = Vec::new();
    bitmap(&mut unexpected, &[36]);
    opaque(&mut unexpected, b"private-owner");
    assert!(
        attributes(
            &mut Xdr {
                bytes: &unexpected,
                at: 0
            },
            ENTRY
        )
        .is_err()
    );
}
#[test]
fn selected_live_nfs4_dispatch_uses_only_two_root_readonly_compounds_without_mount_or_session() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut previous = None;
        for directory in [false, true] {
            let mut header = [0; 4];
            socket.read_exact(&mut header).unwrap();
            let size = u32::from_be_bytes(header);
            assert_ne!(size & 0x8000_0000, 0);
            assert!(size & 0x7fff_ffff < 256);
            let mut packet = vec![0; (size & 0x7fff_ffff) as usize];
            socket.read_exact(&mut packet).unwrap();
            let mut xdr = Xdr {
                bytes: &packet,
                at: 0,
            };
            let id = xdr.number().unwrap();
            if let Some(previous) = previous {
                assert_eq!(id, previous);
            }
            previous = Some(id.wrapping_add(1));
            for value in [0, 2, 100003, 4, 1, 0, 0, 0, 0] {
                assert_eq!(xdr.number().unwrap(), value);
            }
            let tag = xdr.text(64).unwrap().to_owned();
            assert_eq!(tag, format!("cumo-{id:08x}"));
            assert_eq!(packet, request(id, &tag, directory)[4..]);
            // Independently verify operation numbers/count, initial READDIR
            // cookie/verifier and fixed count limits rather than only encoding.
            assert_eq!(xdr.number().unwrap(), 0);
            assert_eq!(xdr.number().unwrap(), 2);
            assert_eq!(xdr.number().unwrap(), 24);
            assert_eq!(xdr.number().unwrap(), if directory { 26 } else { 9 });
            if directory {
                for _ in 0..4 {
                    assert_eq!(xdr.number().unwrap(), 0);
                }
                assert_eq!(xdr.number().unwrap(), 4096);
                assert_eq!(xdr.number().unwrap(), 8192);
            }
            let response = reply(id, &tag, directory);
            socket
                .write_all(&((response.len() as u32) | 0x8000_0000).to_be_bytes())
                .unwrap();
            socket.write_all(&response).unwrap();
        }
        assert_eq!(socket.read(&mut [0; 64]).unwrap(), 0);
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "NFSv4",
        Duration::from_secs(1),
        || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "observed"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("NFSv4")
    );
}
#[test]
fn cancellation_does_not_connect_or_claim_empty_space_or_directory() {
    let rows = run(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        std::time::Instant::now() + Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
}
