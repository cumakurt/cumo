// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const REPLY: &str = "<methodResponse><params><param><value><array><data><value><string>system.listMethods</string></value><value><string>example.read</string></value></data></array></value></param></params></methodResponse>";
#[test]
fn xmlrpc_requires_exact_complete_introspection_structure_and_never_retains_fault_text() {
    let row = assess("/RPC2", 200, REPLY.as_bytes());
    assert_eq!(row.status, "observed");
    assert_eq!(
        row.details["Advertised method names"],
        ["system.listMethods", "example.read"]
    );
    assert!(crate::protocol_checks::validate(&[row]));
    assert_eq!(
        assess(
            "/RPC2",
            200,
            REPLY
                .replace("<string>", "")
                .replace("</string>", "")
                .as_bytes()
        )
        .status,
        "observed"
    );
    for body in [
        REPLY.replace("example.read", "system.listMethods"),
        REPLY.replace("system.listMethods", "other.method"),
        REPLY.replace("<methodResponse>", "<methodResponse xmlns='wrong'>"),
        REPLY.replace("<array>", "<array><extra/>"),
        format!("<!DOCTYPE methodResponse [<!ENTITY leak SYSTEM 'file:///ignored'>]>{REPLY}"),
    ] {
        assert_eq!(assess("/RPC2", 200, body.as_bytes()).status, "not_assessed");
    }
    let fault=b"<methodResponse><fault><value><struct><member><name>faultCode</name><value><int>-32601</int></value></member><member><name>faultString</name><value><string>PRIVATE</string></value></member></struct></value></fault></methodResponse>";
    let row = assess("/RPC2", 200, fault);
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.details["Introspection fault code"], ["-32601"]);
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}
#[test]
fn xmlrpc_wire_uses_only_fixed_introspection_on_the_selected_pinned_url() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::time::Duration;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "OPTIONS", "POST"] {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                socket.read_line(&mut line).unwrap();
                assert!(!line.is_empty());
                lines.push(line.clone());
                if line == "\r\n" {
                    break;
                }
            }
            assert_eq!(lines[0], format!("{method} /RPC2 HTTP/1.1\r\n"));
            assert!(!lines.iter().any(
                |line| line.to_ascii_lowercase().starts_with("authorization:")
                    || line.to_ascii_lowercase().starts_with("cookie:")
            ));
            let body = if method == "POST" {
                assert!(
                    lines
                        .iter()
                        .any(|line| line == "Content-Type: text/xml\r\n")
                );
                assert!(!lines.iter().any(|line| line.starts_with("SOAPAction:")));
                let size = lines
                    .iter()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .unwrap()
                    .trim()
                    .parse::<usize>()
                    .unwrap();
                let mut bytes = vec![0; size];
                socket.read_exact(&mut bytes).unwrap();
                let root = native_xml::parse(&bytes).unwrap();
                assert_eq!(root.name, "methodCall");
                assert_eq!(root.children.len(), 2);
                assert_eq!(
                    root.child("", "methodName").unwrap().scalar(),
                    Some("system.listMethods")
                );
                assert!(root.child("", "params").unwrap().children.is_empty());
                REPLY
            } else {
                ""
            };
            socket.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).unwrap();
            crate::native_transport_fixture::finish(socket.into_inner());
        }
    });
    let rows = crate::native_http::run(
        address,
        &format!("http://selected.invalid:{}/RPC2", address.port()),
        "http",
        "",
        Duration::from_millis(500),
        true,
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(
        rows.iter()
            .find(|row| row.id == "native-xmlrpc-methods")
            .unwrap()
            .status,
        "observed"
    );
}
