// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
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

/// Builds one reference reply: a 20-byte header whose signed big-endian body
/// length sits at offset 14, followed by the declared body.
fn frame(body: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 20];
    header[0] = 0x21;
    header[1] = 0x02;
    header[14..16].copy_from_slice(&(body.len() as i16).to_be_bytes());
    let mut response = header.to_vec();
    response.extend_from_slice(body);
    response
}

fn fixture(index: Vec<u8>, list: Vec<u8>) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for (position, response) in [index, list].into_iter().enumerate() {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0u8; 21];
            socket.read_exact(&mut request).unwrap();
            let expected = if position == 0 {
                INDEX_QUERY
            } else {
                LIST_QUERY
            };
            assert_eq!(request, expected);
            let _ = socket.write_all(&response);
            crate::native_transport_fixture::finish(socket);
        }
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

const INDEX_BODY: &[u8] =
    b"\x00advtool.dll 6.49.7\nsecure.dll 6.49.7\x00dhcp.dll 6.49.7\nsystem.dll 6.49.7\x00";
const LIST_BODY: &[u8] = b"name: \"advtool.jg\", unique: \"u-1\", version: \"6.49.7\"\nname: \"secure.jg\", unique: \"u-2\", version: \"6.49.7\"\n";

#[test]
fn complete_index_and_list_replies_expose_advertised_versions_without_credentials() {
    let rows = fixture(frame(INDEX_BODY), frame(LIST_BODY));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert_eq!(rows[0].details["Advertised RouterOS version"], ["6.49.7"]);
    assert_eq!(
        rows[0].details["Module index records"],
        [
            "advtool.dll = 6.49.7",
            "secure.dll = 6.49.7",
            "dhcp.dll = 6.49.7",
            "system.dll = 6.49.7"
        ]
    );
    assert_eq!(
        rows[0].details["Package list records"],
        ["advtool.jg = 6.49.7", "secure.jg = 6.49.7"]
    );
    assert!(rows[0].details["Query assessment"][0].starts_with("index: complete"));
    assert!(rows[0].evidence.contains("unverified"));
    assert!(rows[0].evidence.contains("unicast"));
    assert!(rows[0].evidence.contains("no login"));
}

#[test]
fn reference_chunk_header_removal_accepts_the_trailing_extra_bytes() {
    let mut body = b"advtool.dll 6.49.7".to_vec();
    body.extend_from_slice(&[0x05, 0xff]);
    let mut response = frame(&body);
    // The reference implementation reads two additional bytes per removed pair.
    response.extend_from_slice(b"\x00\x00");
    let rows = fixture(response, frame(LIST_BODY));
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised RouterOS version"], ["6.49.7"]);
}

#[test]
fn truncated_negative_oversized_and_malformed_replies_are_not_assessed() {
    let mut negative = [0u8; 20];
    negative[14..16].copy_from_slice(&(-1i16).to_be_bytes());
    let mut oversized = [0u8; 20];
    oversized[14..16].copy_from_slice(&(MAX_BODY as i16 + 1).to_be_bytes());

    let no_records = frame(b"HTTP/1.0 200 OK\r\n\r\n");
    let malformed_index = frame(b"advtool.dll ....");
    let cases: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (negative.to_vec(), negative.to_vec()),
        (oversized.to_vec(), oversized.to_vec()),
        (no_records.clone(), no_records.clone()),
        (
            malformed_index.clone(),
            frame(b"name: \"advtool.jg\", unique: \"u\", vers"),
        ),
        (
            malformed_index.clone(),
            frame(b"name: \"advtool.jg\", version: \"6.49.7\""),
        ),
        (
            malformed_index,
            frame(b"name: \"advtool.jg\", unique: \"u\", version: \"PRIVATE!\""),
        ),
    ];
    for (index, list) in cases {
        let rows = fixture(index, list);
        assert_not_assessed(&rows);
        assert!(!rows[0].details.contains_key("Advertised RouterOS version"));
    }
}

#[test]
fn private_reply_text_is_never_persisted() {
    let index = b"\x00advtool.dll 6.49.7\nprivate-host.internal 10.0.0.7\n\x00";
    let list = b"name: \"advtool.jg\", unique: \"private-uuid\", version: \"6.49.7\"\n";
    let rows = fixture(frame(index), frame(list));
    assert_eq!(rows[0].status, "observed");
    let saved = serde_json::to_string(&rows).unwrap();
    for private in ["private-host.internal", "10.0.0.7", "private-uuid"] {
        assert!(
            !saved.contains(private),
            "private source text persisted: {private}"
        );
    }
    assert!(!rows[0].evidence.contains("private-host.internal"));
}

#[test]
fn cancellation_before_transport_opens_no_connection() {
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
fn non_unicast_and_tls_endpoints_are_rejected_before_transport() {
    let multicast = run(
        Endpoint {
            address: "239.1.2.3:8291".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_not_assessed(&multicast);
    assert!(multicast[0].details["Assessment"][0].contains("Non-unicast"));

    let tls = run(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: true,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    assert_not_assessed(&tls);
    assert!(tls[0].details["Assessment"][0].contains("TLS"));
}
