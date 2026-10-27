// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn response(body: &str) -> Vec<u8> {
    let mut bytes = vec![5];
    bytes.extend((body.len() as u16).to_le_bytes());
    bytes.extend(body.as_bytes());
    bytes
}
const FIRST: &str = "ServerName;PRIVATE-SERVER;InstanceName;APP;IsClustered;No;Version;16.0.1000.1;tcp;1433;np;private-pipe;;";
#[test]
fn complete_resolution_records_validate_lengths_duplicates_transports_and_privacy() {
    let bytes = response(FIRST);
    let found = instances(&bytes).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].name, "APP");
    assert_eq!(found[0].port, Some(1433));
    assert_eq!(found[0].server, "PRIVATE-SERVER");
    assert_eq!(found[0].pipe.as_deref(), Some("private-pipe"));
    for cut in 0..bytes.len() {
        assert!(instances(&bytes[..cut]).is_err());
    }
    for body in [
        FIRST.replace("1433", "65536"),
        FIRST.replace("tcp;1433", "tcp;1433;tcp;1434"),
        FIRST.replace("No", "Maybe"),
        FIRST.replace("InstanceName", "UnknownName"),
        FIRST.repeat(2),
        FIRST.replace("APP", "A\nPP"),
        FIRST.replace(";;", ";"),
        FIRST.replace("16.0.1000.1", "installed product"),
    ] {
        assert!(instances(&response(&body)).is_err(), "{body}");
    }
    let vines = FIRST.replace(";tcp;1433", ";bv;i;g;i2;g2;org;tcp;1433");
    assert_eq!(instances(&response(&vines)).unwrap()[0].port, Some(1433));
    assert_eq!(dac_request("APP").unwrap(), b"\x0f\x01APP\0");
    for name in [
        "",
        "bad\0name",
        "bad;name",
        "é",
        "012345678901234567890123456789012",
    ] {
        assert!(dac_request(name).is_err());
    }
    assert_eq!(dac_port(&[5, 6, 0, 1, 0x32, 0xdf]).unwrap(), 57138);
    assert_eq!(dac_port(&[5, 6, 0, 1, 0, 0]).unwrap(), 0);
    for bytes in [
        vec![5, 3, 0, 1, 1, 2],
        vec![5, 6, 0, 2, 1, 2],
        vec![5, 6, 0, 1, 1],
        vec![5, 6, 0, 1, 1, 2, 0],
    ] {
        assert!(dac_port(&bytes).is_err());
    }
}
#[test]
fn private_wire_peer_receives_only_one_discovery_and_fresh_instance_scoped_dac_queries() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0; 1024];
        let (size, peer) = socket.recv_from(&mut buffer).unwrap();
        assert_eq!(&buffer[..size], &[3]);
        let mut ports = BTreeSet::from([peer.port()]);
        let body = (0..6)
            .map(|i| FIRST.replace("APP", &format!("APP{i}")))
            .collect::<String>();
        socket.send_to(&response(&body), peer).unwrap();
        for index in 0..4 {
            let (size, peer) = socket.recv_from(&mut buffer).unwrap();
            assert_eq!(&buffer[..size], format!("\x0f\x01APP{index}\0").as_bytes());
            assert!(ports.insert(peer.port()));
            // Malformed second DAC response must not erase enumeration or stop
            // the independent third instance's bounded metadata query.
            socket
                .send_to(
                    if index == 1 {
                        &[5, 3, 0, 1, 1, 2]
                    } else {
                        &[5, 6, 0, 1, 0x32, 0xdf]
                    },
                    peer,
                )
                .unwrap();
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(50)))
            .unwrap();
        assert!(socket.recv_from(&mut buffer).is_err());
    });
    let result = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(result.status, "responded");
    assert!(
        result
            .records
            .iter()
            .any(|r| r.name == "instance_count" && r.value == "6")
    );
    assert!(
        result
            .records
            .iter()
            .any(|r| r.name == "instance_2_dac" && r.value.starts_with("Not assessed"))
    );
    assert!(
        result
            .records
            .iter()
            .any(|r| r.name == "instance_3_dac" && r.value.contains("57138"))
    );
    assert!(format!("{result:?}").contains("PRIVATE-SERVER"));
    assert!(format!("{result:?}").contains("private-pipe"));
}
#[test]
fn cancellation_precedes_udp_setup_and_never_claims_discovery() {
    let result = probe_on(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(result.status, "unknown");
    assert!(!result.records.iter().any(|r| r.value == "observed"));
}

#[test]
fn release_mapping_preserves_exact_service_pack_builds_without_guessing_unknown_updates() {
    for (version, expected) in [
        ("17.0.1.1", "SQL Server 2025"),
        ("16.0.1000.1", "SQL Server 2022"),
        ("10.50.1.0", "SQL Server 2008 R2"),
        ("13.0.6300.2", "SP3 base build"),
        ("13.0.5026.0", "SP2 base build"),
        ("13.0.4001.0", "SP1 base build"),
    ] {
        assert!(release(version).contains(expected));
    }
    assert!(release("13.0.6300.99").contains("level not established"));
    assert!(release("99.0.1.0").contains("Unmapped"));
    for invalid in ["16..1000.1", "...", "16.0.99999.1", "16.0"] {
        assert!(instances(&response(&FIRST.replace("16.0.1000.1", invalid))).is_err());
    }
}
