// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish};
use std::io::Write;
#[test]
fn monitoring_agent_uses_only_two_fixed_commands_and_discards_unique_identifiers() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for (command,reply) in [(b"ver\n".as_slice(),b"up.time agent 7.8.1 linux\n".as_slice()),(b"sysinfo\n",b"SYSNAME=node.invalid\nOSVER=\"Example OS\"\nARCH=\"example\"\nNUMCPUS=2\nCPU0=\"example CPU\"\nNET0=eth0=192.0.2.1\nHOSTID=PRIVATE\nVMUUID=PRIVATE\n")] {
            let (mut socket,_)=listener.accept().unwrap();socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();assert_eq!(bytes(&mut socket,command.len()),command);socket.write_all(reply).unwrap();finish(socket);
        }
    });
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "uptime-agent",
        Duration::from_secs(2),
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(rows[0].details["Agent version advertisement"], ["7.8.1"]);
    assert_eq!(rows[0].details["Advertised NUMCPUS"], ["2"]);
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("Uptime agent")
    );
}
#[test]
fn monitoring_agent_rejects_duplicate_fields_malformed_banners_and_untyped_counts() {
    for bad in [
        b"other agent 1.2.3\n".as_slice(),
        b"up.time agent 1.bad linux\n",
        b"up.time agent 1.2.3\nextra\n",
    ] {
        assert!(banner(bad).is_err());
    }
    for bad in [
        b"SYSNAME=a\nSYSNAME=b\nOSVER=c\n".as_slice(),
        b"SYSNAME=a\nOSVER=c\nNUMCPUS=-1\n",
        b"SYSNAME=a\nOSVER=\"unclosed\n",
        b"SYSNAME=a\nOSVER=c\nTOKEN=bad\0value\n",
        b"SYSNAME=a\n",
    ] {
        assert!(system(bad).is_err());
    }
}
