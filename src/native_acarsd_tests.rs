// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::Write,
    net::{SocketAddr, TcpListener},
    time::Duration,
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn fixture(greeting: Vec<u8>) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let _ = socket.write_all(&greeting);
        crate::native_transport_fixture::finish(socket);
    });
    let rows = run(endpoint(address), Duration::from_millis(500), &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn assert_not_assessed(rows: &[ResultRow]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details.contains_key("Assessment"));
    assert!(rows[0].details["Assessment"][0].len() <= 512);
    assert!(rows[0].evidence.len() <= 1024);
}

const XML_GREETING: &[u8] = b"g\0\0\0\x1b\0\0\0\0\0\0\0acarsd\t1.65\tAPI-2005-Oct-18)\0\0\0\x06\x05\0\0\0\0\0\0<?xml version=\"1.0\"?><acarsd><Version>1.65</Version><APIVersion>API-2005-Oct-18</APIVersion><NeedAuth>0</NeedAuth><AdminMail>admin@secret.example</AdminMail><Hostname>private-host</Hostname><Port>1234</Port><ServerUUID>uuid-secret</ServerUUID><ClientsConnected>1</ClientsConnected><Frequency>131.7250 &amp; 131.45</Frequency><License>Demo</License></acarsd>";

#[test]
fn complete_public_greeting_is_observed_and_private_identifiers_are_discarded() {
    let rows = fixture(XML_GREETING.to_vec());
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert_eq!(
        rows[0].details["Advertised version"],
        ["1.65 (unverified greeting advertisement)"]
    );
    assert_eq!(
        rows[0].details["Advertised API version"],
        ["API-2005-Oct-18 (unverified greeting advertisement)"]
    );
    assert_eq!(rows[0].details["Authorization required"], ["no"]);
    assert_eq!(
        rows[0].details["Advertised connected clients"],
        ["1 (reported by the daemon; not verified)"]
    );
    assert_eq!(
        rows[0].details["Advertised frequency"],
        ["131.7250 & 131.45 (unverified advertisement)"]
    );
    assert_eq!(
        rows[0].details["Advertised license"],
        ["Demo (unverified advertisement)"]
    );
    let saved = serde_json::to_string(&rows).unwrap();
    for private in [
        "admin@secret.example",
        "private-host",
        "uuid-secret",
        "AdminMail",
        "Hostname",
        "ServerUUID",
        "<Version>",
    ] {
        assert!(
            !saved.contains(private),
            "private source text persisted: {private}"
        );
    }
    assert!(rows[0].evidence.contains("unverified"));
    assert!(rows[0].evidence.contains("unicast"));
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn authorization_required_tab_greeting_retains_only_version_api_and_policy() {
    let rows = fixture(
        b"g\0\0\0\x1b\0\0\0\0\0\0\0acarsd\t1.70\tAPI-2006-Jan-02)\0\0\0Authorization needed. If your client doesnt support this\0"
            .to_vec(),
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Advertised version"],
        ["1.70 (unverified greeting advertisement)"]
    );
    assert_eq!(
        rows[0].details["Advertised API version"],
        ["API-2006-Jan-02 (unverified greeting advertisement)"]
    );
    assert_eq!(rows[0].details["Authorization required"], ["yes"]);
    assert!(!rows[0].details.contains_key("Advertised frequency"));
    let saved = serde_json::to_string(&rows).unwrap();
    assert!(!saved.contains("Authorization needed"));
}

#[test]
fn ampersand_separated_key_value_greeting_is_parsed_without_admin_mail() {
    let rows = fixture(
        b"acarsd Version=1.65&APIVersion=API-2005-Oct-18&NeedAuth=1&AdminMail=ops@secret.example&ClientsConnected=3&Frequency=131.725&License=Demo\0"
            .to_vec(),
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Advertised version"],
        ["1.65 (unverified greeting advertisement)"]
    );
    assert_eq!(rows[0].details["Authorization required"], ["yes"]);
    assert_eq!(
        rows[0].details["Advertised connected clients"],
        ["3 (reported by the daemon; not verified)"]
    );
    assert_eq!(
        rows[0].details["Advertised frequency"],
        ["131.725 (unverified advertisement)"]
    );
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("ops@secret.example")
    );
}

#[test]
fn missing_marker_truncation_and_malformed_framing_are_not_assessed() {
    for greeting in [
        Vec::new(),
        b"HTTP/1.0 200 OK\r\n\r\n".to_vec(),
        b"acarsd".to_vec(),
        b"acarsd\t1.65\0".to_vec(),
        b"acarsd <Version>\x01</Version>".to_vec(),
        b"acarsd <Version>1.65</Version><Version>2.00</Version>".to_vec(),
        b"acarsd <Frequency>INVALID!</Frequency>".to_vec(),
        b"acarsd <NeedAuth>maybe</NeedAuth>".to_vec(),
        b"acarsd <ClientsConnected>99999999999</ClientsConnected>".to_vec(),
    ] {
        let rows = fixture(greeting);
        assert_not_assessed(&rows);
        assert!(!rows[0].details.contains_key("Advertised version"));
    }
}

#[test]
fn oversized_greeting_is_rejected_without_partial_retention() {
    let mut greeting = b"acarsd <Version>1.65</Version>".to_vec();
    greeting.resize(MAX_GREETING + 1024, b'x');
    let rows = fixture(greeting);
    assert_not_assessed(&rows);
    assert_eq!(rows[0].details["Assessment"], [Error::ByteLimit.reason()]);
}

#[test]
fn cancellation_does_not_open_a_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    assert!(run(endpoint(address), Duration::from_secs(1), &mut || false).is_empty());
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn non_unicast_endpoint_is_rejected_before_transport() {
    let rows = run(
        Endpoint {
            address: "239.1.2.3:2202".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_not_assessed(&rows);
    assert!(rows[0].details["Assessment"][0].contains("Non-unicast"));
}

#[test]
fn inventory_dispatch_reaches_acarsd_for_the_protocol_alias() {
    let rows = crate::native_transport_fixture::run("acarsd", |mut socket| {
        let _ = socket.write_all(XML_GREETING);
        crate::native_transport_fixture::finish(socket);
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-acarsd-info");
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("acarsd")
    );
}
