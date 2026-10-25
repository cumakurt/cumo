// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
fn encoded(value: &str) -> Vec<u8> {
    let mut bytes = (value.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(value.as_bytes());
    bytes
}
fn body() -> Vec<u8> {
    let mut bytes = encoded("PRIVATE\nVM description");
    bytes.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 8]);
    bytes.extend(encoded("21.0.1"));
    bytes.extend(encoded("Example VM"));
    bytes
}
fn reply(body: &[u8], id: u32, error: u16) -> Vec<u8> {
    let mut bytes = ((body.len() + 11) as u32).to_be_bytes().to_vec();
    bytes.extend(id.to_be_bytes());
    bytes.push(0x80);
    bytes.extend(error.to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}
fn handshake(socket: &mut std::net::TcpStream) {
    assert_eq!(bytes(socket, 14), b"JDWP-Handshake");
    socket.write_all(b"JDWP-Handshake").unwrap();
    assert_eq!(bytes(socket, 11), [0, 0, 0, 11, 0, 0, 0, 1, 0, 1, 1]);
}
#[test]
fn jdwp_version_correlates_after_an_async_event_and_sends_no_vm_state_or_injection_commands() {
    let rows = fixture("JDWP", |mut socket| {
        handshake(&mut socket);
        socket
            .write_all(&[0, 0, 0, 16, 0, 0, 0, 9, 0, 64, 100, 0, 0, 0, 0, 1])
            .unwrap();
        socket.write_all(&reply(&body(), 1, 0)).unwrap();
        assert_eq!(bytes(&mut socket, 11), [0, 0, 0, 11, 0, 0, 0, 2, 0, 1, 17]);
        let mut flags = [0; 32];
        flags[7] = 1;
        flags[21] = 1;
        socket.write_all(&reply(&flags, 2, 0)).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[1].status, "observed");
    assert_eq!(
        rows[1].details["Advertised supported capabilities"],
        ["redefine-classes"]
    );
    assert!(rows[1].details["Uninterpreted trailing capability flags"][0].contains("1 set"));
    assert_eq!(rows[0].details["VM version advertisement"], ["21.0.1"]);
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("JDWP")
    );
}
#[test]
fn jdwp_rejects_wrong_ids_trailing_or_truncated_strings_and_preserves_numeric_denial() {
    let rows = fixture("JDWP", |mut socket| {
        handshake(&mut socket);
        socket.write_all(&reply(&body(), 2, 0)).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    let rows = fixture("JDWP", |mut socket| {
        handshake(&mut socket);
        socket.write_all(&reply(&[], 1, 112)).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].details["Version command error code"], ["112"]);
    let mut extra = body();
    extra.push(0);
    assert!(decode(&extra).is_err());
    for length in 0..body().len() {
        assert!(decode(&body()[..length]).is_err());
    }
}

#[test]
fn jdwp_capability_failures_preserve_version_and_never_execute_advertised_actions() {
    for (payload, id, error) in [
        (vec![0; 31], 2, 0),
        (vec![2; 32], 2, 0),
        (vec![0; 33], 2, 0),
        (vec![0; 32], 3, 0),
        (Vec::new(), 2, 99),
    ] {
        let rows = fixture("JDWP", move |mut socket| {
            handshake(&mut socket);
            socket.write_all(&reply(&body(), 1, 0)).unwrap();
            assert_eq!(bytes(&mut socket, 11), [0, 0, 0, 11, 0, 0, 0, 2, 0, 1, 17]);
            socket.write_all(&reply(&payload, id, error)).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[1].id, "native-jdwp-capabilities");
        assert_eq!(rows[1].status, "not_assessed");
        if error != 0 {
            assert_eq!(rows[1].details["Capabilities command error code"], ["99"]);
        }
    }
}
#[test]
#[ignore = "requires local Java source launcher with JDWP and loopback sockets"]
fn real_java_debug_endpoint_returns_capabilities_without_application_inspection() {
    use std::io::{BufRead, BufReader};
    use std::process::{Command, Stdio};
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/JdwpMetadataFixture.java");
    let mut running = Running(
        Command::new("java")
            .arg("-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:0")
            .arg(source)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(running.0.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    let port = line
        .trim()
        .strip_prefix("Listening for transport dt_socket at address: ")
        .unwrap()
        .parse::<u16>()
        .unwrap();
    line.clear();
    output.read_line(&mut line).unwrap();
    assert_eq!(line.trim(), "APPLICATION_READY");
    let rows = crate::native_inventory::run(
        Endpoint {
            address: format!("127.0.0.1:{port}").parse().unwrap(),
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        "JDWP",
        Duration::from_secs(1),
        || true,
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[1].id, "native-jdwp-capabilities");
    assert_eq!(rows[1].status, "observed");
    assert!(
        rows[1].details["Advertised supported capabilities"].contains(&"redefine-classes".into())
    );
    assert!(crate::protocol_checks::validate(&rows));
    running.0.stdin.take().unwrap().write_all(b"\n").unwrap();
    assert!(running.0.wait().unwrap().success());
}

#[test]
fn jdwp_pre14_versions_do_not_receive_capabilities_new() {
    for minor in [0u32, 1, 2, 3] {
        let rows = fixture("JDWP", move |mut socket| {
            handshake(&mut socket);
            let mut version = encoded("fixture");
            version.extend(1u32.to_be_bytes());
            version.extend(minor.to_be_bytes());
            version.extend(encoded("legacy"));
            version.extend(encoded("Example VM"));
            socket.write_all(&reply(&version, 1, 0)).unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[1].status, "not_assessed");
        assert!(rows[1].details["Applicability"][0].contains("not sent"));
    }
}
