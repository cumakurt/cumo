// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn fixture(cookie: [u8; 8], version: u8, nat_t: bool) -> Vec<u8> {
    let vendor = [
        0x88, 0x2f, 0xe5, 0x6d, 0x6f, 0xd2, 0x0d, 0xbc, 0x22, 0x51, 0x61, 0x3b, 0x2e, 0xbe, 0x5b,
        0xeb,
    ];
    let mut body = if version == 0x10 {
        // Independently specified AES256/SHA256/RSA/MODP2048 SA selection.
        vec![
            13, 0, 0, 48, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 36, 1, 1, 0, 1, 0, 0, 0, 28, 1, 1, 0, 0,
            128, 1, 0, 7, 128, 2, 0, 4, 128, 3, 0, 3, 128, 4, 0, 14, 128, 14, 1, 0,
        ]
    } else {
        let mut value = vec![
            34, 0, 0, 48, 0, 0, 0, 44, 1, 1, 0, 4, 3, 0, 0, 12, 1, 0, 0, 12, 128, 14, 0, 128, 3, 0,
            0, 8, 2, 0, 0, 5, 3, 0, 0, 8, 3, 0, 0, 12, 0, 0, 0, 8, 4, 0, 0, 14,
        ];
        value.extend([40, 0, 1, 8, 0, 14, 0, 0]);
        value.extend([0x73; 256]);
        value.extend([43, 0, 0, 36]);
        value.extend([0x51; 32]);
        value
    };
    body.extend([0, 0, 0, 20]);
    body.extend(vendor);
    let mut packet = if nat_t { vec![0; 4] } else { vec![] };
    packet.extend(cookie);
    packet.extend([9; 8]);
    packet.extend([
        if version == 0x10 { 1 } else { 33 },
        version,
        if version == 0x10 { 2 } else { 34 },
        if version == 0x10 { 0 } else { 32 },
    ]);
    packet.extend([0; 4]);
    packet.extend(((body.len() + 28) as u32).to_be_bytes());
    packet.extend(body);
    packet
}
#[test]
fn independent_both_version_sa_vendor_fixtures_are_strictly_correlated_and_bounded() {
    for version in [0x10, 0x20] {
        for natt in [false, true] {
            let cookie = [1, 2, 3, 4, 5, 6, 7, 8];
            let packet = fixture(cookie, version, natt);
            let records = parse(&packet, cookie, version, natt).unwrap();
            assert!(
                records
                    .iter()
                    .any(|record| record.name == "vendor_id_advertisement"
                        && record.value.contains("strongSwan"))
            );
            assert!(
                records
                    .iter()
                    .any(|record| record.name.starts_with(if version == 0x10 {
                        "IKEv1_selected"
                    } else {
                        "IKEv2_selected"
                    }))
            );
            for size in 0..packet.len() {
                assert!(parse(&packet[..size], cookie, version, natt).is_err());
            }
            assert!(parse(&packet, [0x93; 8], version, natt).is_err());
            for offset in [0, 16, 17, 18, 19, 20, 24] {
                let mut invalid = packet.clone();
                invalid[offset + if natt { 4 } else { 0 }] ^= 1;
                assert!(
                    parse(&invalid, cookie, version, natt).is_err(),
                    "version{version} offset{offset}"
                );
            }
            let mut zero = packet.clone();
            let start = if natt { 12 } else { 8 };
            zero[start..start + 8].fill(0);
            assert!(parse(&zero, cookie, version, natt).is_err());
        }
    }
}
#[test]
fn vendor_advertisements_never_dump_unknown_ids_or_upgrade_into_verified_product_identity() {
    let value = vendor(b"PRIVATE_RANDOM_COOKIE_VALUE").unwrap();
    assert!(!value.value.contains("PRIVATE"));
    assert!(value.value.contains("Unknown vendor ID"));
    assert!(
        vendor(b"strongSwan 5.9.14")
            .unwrap()
            .value
            .contains("version 5.9.14")
    );
    assert!(
        !vendor(b"strongSwan 5.9\nPRIVATE")
            .unwrap()
            .value
            .contains("PRIVATE")
    );
    assert!(vendor(&[0; 513]).is_err());
}
#[test]
fn loopback_fixture_observes_both_versions_real_fresh_ke_and_expanded_v1_profiles_without_authentication()
 {
    let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = server.local_addr().unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let peer = std::thread::spawn(move || {
        let mut bytes = [0; 8192];
        let (size, source) = server.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..4], &[0; 4]);
        let request = &bytes[4..size];
        assert_eq!(&request[16..20], &[33, 32, 34, 8]);
        let second: [u8; 8] = request[..8].try_into().unwrap();
        assert!(
            request
                .windows(8)
                .any(|value| value == [40, 0, 1, 8, 0, 14, 0, 0])
        );
        assert!(
            !request[request.len() - 32..]
                .windows(8)
                .all(|part| part == second)
        );
        let (size, same) = server.recv_from(&mut bytes).unwrap();
        assert_eq!(same, source);
        let request = &bytes[4..size];
        assert_eq!(&request[16..20], &[1, 16, 2, 0]);
        assert_eq!(request[47], 72);
        let first: [u8; 8] = request[..8].try_into().unwrap();
        assert_ne!(first, second);
        server.send_to(&fixture(first, 0x10, true), source).unwrap();
        server
            .send_to(&fixture(second, 0x20, true), source)
            .unwrap();
        server
            .set_read_timeout(Some(Duration::from_millis(70)))
            .unwrap();
        assert!(server.recv_from(&mut bytes).is_err());
    });
    let observation = probe_profile_on(
        Endpoint {
            address,
            host: "unused",
            interface: "",
            tls: false,
        },
        true,
        Duration::from_secs(1),
        &mut || true,
    );
    peer.join().unwrap();
    assert_eq!(observation.status, "responded");
    let versions = observation
        .records
        .iter()
        .filter(|record| record.name == "protocol_version")
        .map(|record| record.value.as_str())
        .collect::<BTreeSet<_>>();
    assert_eq!(versions, BTreeSet::from(["IKEv1", "IKEv2"]));
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation],
            ..Default::default()
        })
        .is_ok()
    );
}
#[test]
fn cancellation_or_non_unicast_sends_no_packet() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "unused",
        interface: "",
        tls: false,
    };
    assert_eq!(
        probe_on(endpoint, Duration::from_secs(1), &mut || false).status,
        "unknown"
    );
    assert_eq!(
        probe_on(
            Endpoint {
                address: "224.0.0.1:500".parse().unwrap(),
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || panic!("must reject")
        )
        .status,
        "unknown"
    );
    assert!(socket.recv_from(&mut [0; 32]).is_err());
}
