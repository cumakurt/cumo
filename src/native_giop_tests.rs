// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::{io::Write, net::TcpStream};

// Independent CDR fixture writer emits nonzero padding and either byte order.
struct Wire {
    bytes: Vec<u8>,
    little: bool,
}
impl Wire {
    fn new(little: bool) -> Self {
        Self {
            bytes: Vec::new(),
            little,
        }
    }
    fn pad(&mut self, width: usize) {
        while !self.bytes.len().is_multiple_of(width) {
            self.bytes.push(0xa5);
        }
    }
    fn word(&mut self, value: u32) {
        self.pad(4);
        self.bytes.extend(if self.little {
            value.to_le_bytes()
        } else {
            value.to_be_bytes()
        });
    }
    fn blob(&mut self, value: &[u8]) {
        self.word(value.len() as u32);
        self.bytes.extend(value);
    }
    fn text(&mut self, value: &[u8]) {
        self.word((value.len() + 1) as u32);
        self.bytes.extend(value);
        self.bytes.push(0);
    }
    fn binding(&mut self, id: &[u8], kind: &[u8], context: bool) {
        self.word(1);
        self.text(id);
        self.text(kind);
        self.word(u32::from(context));
    }
    fn nil(&mut self) {
        self.text(b"");
        self.word(0);
    }
    fn send(&self, socket: &mut TcpStream) {
        socket
            .write_all(&[b'G', b'I', b'O', b'P', 1, 0, u8::from(self.little), 1])
            .unwrap();
        let size = self.bytes.len() as u32;
        socket
            .write_all(&if self.little {
                size.to_le_bytes()
            } else {
                size.to_be_bytes()
            })
            .unwrap();
        socket.write_all(&self.bytes).unwrap();
    }
}
fn list_call(socket: &mut TcpStream) -> u32 {
    let call = bytes(socket, 60);
    assert_eq!(&call[..16], b"GIOP\x01\0\0\0\0\0\0\x30\0\0\0\0");
    assert_eq!(
        &call[20..],
        b"\x01\0\0\0\0\0\0\x0bNameService\0\0\0\0\x05list\0\0\0\0\0\0\0\0\0\0\0\x20"
    );
    u32::from_be_bytes(call[16..20].try_into().unwrap())
}
fn response(little: bool, id: u32, count: u32) -> Wire {
    let mut wire = Wire::new(little);
    wire.word(0);
    wire.word(id);
    wire.word(0);
    wire.word(count);
    wire
}
fn profile(host: &str, port: u16, minor: u8) -> Vec<u8> {
    let mut wire = Wire::new(true);
    wire.bytes.extend([1, 1, minor]);
    wire.text(host.as_bytes());
    wire.pad(2);
    wire.bytes.extend(port.to_le_bytes());
    wire.blob(b"ITR");
    wire.bytes
}
fn with_iterator(wire: &mut Wire, host: &str, port: u16, minor: u8, type_id: &[u8]) {
    wire.text(type_id);
    wire.word(1);
    wire.word(0);
    wire.blob(&profile(host, port, minor));
}
#[test]
fn giop_correlated_single_page_handles_both_orders_and_nonzero_cdr_padding() {
    for little in [false, true] {
        let rows = fixture("IIOP", move |mut socket| {
            let id = list_call(&mut socket);
            let mut wire = response(little, id, 2);
            wire.binding(b"public.name/with.dot", b"service-kind", false);
            wire.binding(b"nested", b"", true);
            wire.nil();
            wire.send(&mut socket);
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            rows[0].details["Advertised binding names/kinds"],
            [
                "[\"public.name/with.dot\",\"service-kind\"] (object)",
                "[\"nested\",\"\"] (context)"
            ]
        );
        assert!(rows[0].details["Iterator/cleanup assessment"][0].contains("Nil iterator"));
        assert_eq!(
            crate::native_inventory::confirmed_transport(&rows),
            Some("tcp")
        );
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("GIOP")
        );
    }
}
#[test]
fn giop_same_peer_iterator_cleanup_uses_one_correlated_destroy_without_traversal() {
    for cleanup in [0, 1, 2] {
        let rows = fixture("CORBA", move |mut socket| {
            let port = socket.local_addr().unwrap().port();
            let id = list_call(&mut socket);
            let mut wire = response(false, id, 1);
            wire.binding(b"public", b"", false);
            with_iterator(
                &mut wire,
                "localhost",
                port,
                0,
                b"IDL:omg.org/CosNaming/BindingIterator:1.0",
            );
            wire.send(&mut socket);
            let destroy = bytes(&mut socket, 48);
            assert_eq!(&destroy[..16], b"GIOP\x01\0\0\0\0\0\0\x24\0\0\0\0");
            let cleanup_id = u32::from_be_bytes(destroy[16..20].try_into().unwrap());
            assert_eq!(cleanup_id, id.wrapping_add(1));
            assert_eq!(
                &destroy[20..],
                b"\x01\0\0\0\0\0\0\x03ITR\0\0\0\0\x08destroy\0\0\0\0\0"
            );
            let mut reply = Wire::new(true);
            reply.word(0);
            reply.word(if cleanup == 1 {
                cleanup_id.wrapping_add(1)
            } else {
                cleanup_id
            });
            reply.word(if cleanup == 2 { 2 } else { 0 });
            reply.send(&mut socket);
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        let assessment = &rows[0].details["Iterator/cleanup assessment"][0];
        assert!(assessment.contains(if cleanup == 0 {
            "iterator destroyed"
        } else {
            "cleanup not assessed"
        }));
        assert!(assessment.contains("Partial inventory"));
        assert!(!serde_json::to_string(&rows).unwrap().contains("ITR"));
    }
}
#[test]
fn giop_ior_hosts_keys_versions_and_types_never_expand_targets_or_erase_list() {
    for mode in 0..6 {
        let rows = fixture("GIOP", move |mut socket| {
            let port = socket.local_addr().unwrap().port();
            let id = list_call(&mut socket);
            let mut wire = response(true, id, 1);
            wire.binding(b"retained", b"", false);
            match mode {
                0 => with_iterator(
                    &mut wire,
                    "private-other.invalid",
                    port,
                    0,
                    b"IDL:omg.org/CosNaming/BindingIterator:1.0",
                ),
                1 => with_iterator(
                    &mut wire,
                    "localhost",
                    port.wrapping_add(1),
                    0,
                    b"IDL:omg.org/CosNaming/BindingIterator:1.0",
                ),
                2 => with_iterator(
                    &mut wire,
                    "localhost",
                    port,
                    1,
                    b"IDL:omg.org/CosNaming/BindingIterator:1.0",
                ),
                3 => with_iterator(
                    &mut wire,
                    "localhost",
                    port,
                    0,
                    b"IDL:private/NamingContext:1.0",
                ),
                4 => {
                    wire.text(b"");
                    wire.word(17);
                }
                _ => {
                    wire.nil();
                    wire.bytes.push(1);
                }
            }
            wire.send(&mut socket);
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert!(rows[0].details["Iterator/cleanup assessment"][0].contains("Partial inventory"));
        let json = serde_json::to_string(&rows).unwrap();
        assert!(json.contains("retained"));
        assert!(!json.contains("private-other"));
        assert!(!json.contains("IDL:private"));
        assert!(!json.contains("ITR"));
    }
}
#[test]
fn giop_empty_names_display_limits_and_private_metadata_do_not_become_clean_findings() {
    for count in [0, 32] {
        let rows = fixture("GIOP", move |mut socket| {
            let id = list_call(&mut socket);
            let mut wire = response(false, id, count);
            for index in 0..count {
                match index {
                    0 => wire.binding(b"https://private.invalid/a", b"", false),
                    1 => wire.binding(b"private@example.invalid", b"", false),
                    2 => wire.binding(b"private\ncontrol", b"", false),
                    3 => wire.binding(b"\xffprivate", b"", false),
                    4 => wire.binding(&[b'"'; 256], &[b'\\'; 256], false),
                    _ => wire.binding(format!("public-{index}").as_bytes(), b"", index % 2 == 0),
                }
            }
            wire.nil();
            wire.send(&mut socket);
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            rows[0].details["Advertised binding names/kinds"].len(),
            if count == 0 { 0 } else { 11 }
        );
        let json = serde_json::to_string(&rows).unwrap();
        assert!(!json.contains("private.invalid"));
        assert!(!json.contains("private@"));
        assert!(!json.contains("control\\n"));
        assert_eq!(rows[0].severity, "info");
    }
}
#[test]
fn giop_rejects_wrong_ids_lengths_binding_shapes_and_forward_or_exception_returns() {
    for mode in 0..10 {
        let rows = fixture("GIOP", move |mut socket| {
            let id = list_call(&mut socket);
            let mut wire = response(false, if mode == 0 { id.wrapping_add(1) } else { id }, 0);
            match mode {
                0 => wire.nil(),
                1 => {
                    wire.bytes[12..16].copy_from_slice(&33u32.to_be_bytes());
                }
                2 => {
                    wire.bytes[12..16].copy_from_slice(&1u32.to_be_bytes());
                    wire.word(2);
                }
                3 => {
                    wire.bytes[12..16].copy_from_slice(&1u32.to_be_bytes());
                    wire.word(1);
                    wire.blob(b"missing-nul");
                }
                4 => {
                    wire.bytes[12..16].copy_from_slice(&1u32.to_be_bytes());
                    wire.binding(b"name", b"", false);
                    let size = wire.bytes.len();
                    wire.bytes[size - 4..].copy_from_slice(&2u32.to_be_bytes());
                    wire.nil();
                }
                5..=7 => {
                    wire.bytes[8..12].copy_from_slice(&(mode - 4u32).to_be_bytes());
                    wire.bytes.extend(b"PRIVATE_EXCEPTION_OR_FORWARD");
                }
                8 => {
                    socket.write_all(b"GIOP\x01\x01\0\x01\0\0\0\x10").unwrap();
                    finish(socket);
                    return;
                }
                _ => {
                    socket.write_all(b"GIOP\x01\0\0\x01\0\0\x40\x01").unwrap();
                    finish(socket);
                    return;
                }
            }
            wire.send(&mut socket);
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed", "mode {mode}");
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
    }
}
#[test]
fn giop_cancelled_and_nonunicast_never_connect() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(matches!(
        run(endpoint, Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    let endpoint = Endpoint {
        address: "224.0.0.1:2809".parse().unwrap(),
        ..endpoint
    };
    assert!(matches!(
        run(endpoint, Duration::from_secs(1), &mut || true),
        Err(Error::InvalidResponse)
    ));
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
