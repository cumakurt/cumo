// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn exchange(response: &'static [u8]) -> Vec<ResultRow> {
    fixture("Niagara Fox", move |mut socket| {
        assert_eq!(
            bytes(&mut socket, 52),
            b"fox a 1 -1 fox hello\n{\nfox.version=s:1.0\nid=i:1\n};;\n"
        );
        socket.write_all(response).unwrap();
        finish(socket);
    })
}
#[test]
fn fox_hello_collects_only_selected_typed_advertisements_without_control_commands() {
    let rows=exchange(b"fox a 0 -1 fox hello\n{\nfox.version=s:1.0\nid=i:7\nhostName=s:node.invalid\napp.name=s:station\napp.version=s:4.1\nos.name=s:Example OS\ntimeZone=s:Europe/Istanbul;extra\nvmUuid=s:PRIVATE_UUID\nhostId=s:PRIVATE_ID\n};;\n");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["timezone"], ["Europe/Istanbul"]);
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("Niagara Fox")
    );
}
#[test]
fn fox_rejects_unterminated_duplicate_mistyped_or_fatal_hello_fields() {
    for response in [
        b"fox a 0 -1 fox hello\n{\nfox.version=s:1.0\n".as_slice(),
        b"fox a 0 -1 fox hello\n{\nfox.version=s:1.0\nFOX.VERSION=s:2\n};;\n",
        b"fox a 0 -1 fox hello\n{\nfox.version=i:1\n};;\n",
        b"fox a 0 -1 fox hello\n{\nfox.version=s:1.0\nfatal=s:PRIVATE_ERROR\n};;\n",
        b"fox a 0 -1 other hello\n{\nfox.version=s:1.0\n};;\n",
    ] {
        let rows = exchange(response);
        assert_eq!(rows[0].status, "not_assessed");
        assert!(rows[0].details.is_empty());
    }
}
