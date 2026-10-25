// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, int, run as fixture};
use std::io::Write;
fn expect(socket: &mut std::net::TcpStream, option: u32) -> Vec<u8> {
    assert_eq!(bytes(socket, 8), OPTIONS.to_be_bytes());
    assert_eq!(int(socket), option);
    let size = int(socket) as usize;
    bytes(socket, size)
}
fn response(socket: &mut std::net::TcpStream, option: u32, kind: u32, body: &[u8]) {
    socket.write_all(&REPLIES.to_be_bytes()).unwrap();
    socket.write_all(&option.to_be_bytes()).unwrap();
    socket.write_all(&kind.to_be_bytes()).unwrap();
    socket
        .write_all(&(body.len() as u32).to_be_bytes())
        .unwrap();
    socket.write_all(body).unwrap();
}
fn start(socket: &mut std::net::TcpStream) {
    socket.write_all(b"NBDMAGICIHAVEOPT\0\x03").unwrap();
    assert_eq!(int(socket), 3);
    assert!(expect(socket, 3).is_empty());
}
fn properties(socket: &mut std::net::TcpStream, name: &str) {
    let body = expect(socket, 6);
    assert_eq!(&body[..4], &(name.len() as u32).to_be_bytes());
    assert_eq!(&body[4..4 + name.len()], name.as_bytes());
    assert_eq!(&body[4 + name.len()..], &[0, 1, 0, 0]);
    let mut export = vec![0, 0];
    export.extend(4096u64.to_be_bytes());
    export.extend(3u16.to_be_bytes());
    response(socket, 6, 3, &export);
    response(socket, 6, 1, &[]);
}
fn abort(socket: &mut std::net::TcpStream) {
    assert!(expect(socket, 2).is_empty());
    response(socket, 2, 1, &[]);
}
#[test]
fn nbd_fixed_newstyle_lists_and_queries_metadata_then_aborts_without_block_transmission() {
    let rows = fixture("NBD", |mut socket| {
        start(&mut socket);
        let mut name = 4u32.to_be_bytes().to_vec();
        name.extend(b"disk");
        name.extend(b"PRIVATE_DESCRIPTION");
        response(&mut socket, 3, 2, &name);
        response(&mut socket, 3, 1, &[]);
        properties(&mut socket, "");
        properties(&mut socket, "disk");
        abort(&mut socket);
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Export name advertisements"], ["disk"]);
    assert!(rows[0].details["Export metadata"][0].contains("4096"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("NBD")
    );
}
#[test]
fn nbd_unsupported_list_is_not_an_empty_catalog_and_does_not_enter_export_mode() {
    let rows = fixture("NBD", |mut socket| {
        start(&mut socket);
        response(&mut socket, 3, 0x80000001, b"PRIVATE_ERROR");
        properties(&mut socket, "");
        abort(&mut socket);
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert!(!rows[0].details.contains_key("Listed export count"));
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    let rows = fixture("NBD", |mut socket| {
        start(&mut socket);
        response(&mut socket, 3, 0x80000005, b"TLS required");
        abort(&mut socket);
        finish(socket);
    });
    assert!(!rows[0].details.contains_key("Export metadata"));
}
#[test]
fn nbd_oldstyle_is_passive_and_wrong_magic_or_options_never_become_block_metadata() {
    let rows = fixture("NBD", |mut socket| {
        socket.write_all(b"NBDMAGIC").unwrap();
        socket
            .write_all(&0x0000420281861253u64.to_be_bytes())
            .unwrap();
        socket.write_all(&8192u64.to_be_bytes()).unwrap();
        socket.write_all(&3u32.to_be_bytes()).unwrap();
        socket.write_all(&[0; 124]).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Default export"][0].contains("8192"));
    let rows = fixture("NBD", |mut socket| {
        start(&mut socket);
        response(&mut socket, 6, 1, &[]);
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    let rows = fixture("NBD", |mut socket| {
        start(&mut socket);
        let mut name = 4u32.to_be_bytes().to_vec();
        name.extend(b"disk");
        response(&mut socket, 3, 2, &name);
        response(&mut socket, 3, 2, &name);
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
}
