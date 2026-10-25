// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
#[test]
fn openflow_reads_fragmented_hello_and_skips_unknown_padded_elements_without_flow_operations() {
    let rows = fixture("OpenFlow", |mut socket| {
        assert_eq!(
            bytes(&mut socket, 16),
            [6, 0, 0, 16, 0, 0, 0, 1, 0, 1, 0, 8, 0, 0, 0, 126]
        );
        // The independently chosen peer transaction and nonzero padding are legal.
        for part in [
            b"\x06\0\0\x18\x12\x34\x56\x78".as_slice(),
            b"\0\x63\0\x05\x42\xff\xff\xff",
            b"\0\x01\0\x08\0\0\0\x52",
        ] {
            socket.write_all(part).unwrap();
        }
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Supported wire version advertisements"],
        ["1.0", "1.3.x", "1.5.x"]
    );
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("OpenFlow")
    );
}
#[test]
fn openflow_legacy_is_explicitly_incomplete_and_invalid_bitmaps_never_yield_success() {
    assert!(decode(1, b"opaque").unwrap()["Version assessment"][0].contains("unknown"));
    for body in [
        b"\0\x01\0\x08\0\0\0\0".as_slice(),
        b"\0\x01\0\x08\0\0\0\x03",
        b"\0\x01\0\x08\0\0\0\x10",
        b"\0\x01\0\x07\0\0\0\0",
        b"\0\x01\0\x08\0\0\0\x40\0\x01\0\x08\0\0\0\x40",
        b"\0\x63\0\x05\0",
    ] {
        assert!(decode(6, body).is_err());
    }
    let rows = fixture("OpenFlow", |mut socket| {
        bytes(&mut socket, 16);
        socket.write_all(b"\x06\x01\0\x08\0\0\0\x01").unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
}
