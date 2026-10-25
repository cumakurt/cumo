// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn reply(device: Device, sequence: u16, text: &[u8]) -> Vec<u8> {
    let mut bytes = b"BJNP".to_vec();
    bytes.extend([device.code() | 128, 0x30, 0, 0]);
    bytes.extend(sequence.to_be_bytes());
    bytes.extend([0, 0]);
    bytes.extend(((text.len() + 2) as u32).to_be_bytes());
    bytes.extend(((text.len() + 2) as u16).to_be_bytes());
    bytes.extend(text);
    bytes
}
#[test]
fn printer_and_scanner_queries_are_correlated_identity_only_and_private_fields_are_discarded() {
    use std::net::UdpSocket;
    for device in [Device::Printer, Device::Scanner] {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 4096];
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..4], b"BJNP");
            assert_eq!(&bytes[4..8], &[device.code(), 0x30, 0, 0]);
            assert_eq!(&bytes[10..12], &[0, 0]);
            assert_eq!(
                size,
                if matches!(device, Device::Scanner) {
                    20
                } else {
                    16
                }
            );
            assert_eq!(
                u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize,
                size - 16
            );
            assert!(bytes[16..size].iter().all(|b| *b == 0));
            let sequence = u16::from_be_bytes([bytes[8], bytes[9]]);
            let text=b"MFG:Fixture;MDL:Model;DES:Fixture device;VER:1.2;CMD:BJL,MultiPass 2.1;SER:PRIVATE-serial;OWNER:PRIVATE-owner;LOC:PRIVATE-location;\0";
            socket
                .send_to(&reply(device, sequence.wrapping_add(1), text), peer)
                .unwrap();
            socket
                .send_to(&reply(device, sequence, text), peer)
                .unwrap();
            socket
                .set_read_timeout(Some(Duration::from_millis(100)))
                .unwrap();
            assert!(socket.recv_from(&mut bytes).is_err());
        });
        let observation = probe_on(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            device,
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(observation.status, "responded");
        assert!(
            observation
                .records
                .iter()
                .any(|r| r.name == "model_advertisement" && r.value == "Model")
        );
        assert!(
            !serde_json::to_string(&observation)
                .unwrap()
                .contains("PRIVATE")
        );
        assert!(
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            })
            .is_ok()
        );
    }
}
#[test]
fn identity_rejects_short_wrong_profile_ambiguous_and_incomplete_attributes() {
    let valid = reply(Device::Printer, 41, b"MFG:Fixture;MDL:Model;VER:1.2;");
    for length in 0..valid.len() {
        assert!(parse(&valid[..length], Device::Printer, 41).is_err());
    }
    for index in [0, 4, 5, 6, 8, 10, 12, 16] {
        let mut bytes = valid.clone();
        bytes[index] ^= 1;
        assert!(parse(&bytes, Device::Printer, 41).is_err());
    }
    for text in [
        b"MFG:Fixture;MDL:Model".as_slice(),
        b"MFG:Fixture;MODEL:A;MDL:B;",
        b"MFG:Fixture;MDL:;",
        b"MFG:Fixture;MDL:Bad\0value;",
        b"DES:Not identity;",
        b"MFG:Fixture;MDL:Model;BROKEN;",
    ] {
        assert!(parse(&reply(Device::Printer, 41, text), Device::Printer, 41).is_err());
    }
    assert!(
        parse(
            &reply(
                Device::Scanner,
                41,
                b"MANUFACTURER:Fixture;MODEL:Model;COMMAND SET:MultiPass 2.1;"
            ),
            Device::Scanner,
            41
        )
        .is_ok()
    );
}
#[test]
fn cancellation_non_unicast_and_tls_profiles_never_send_a_plaintext_packet() {
    for address in [
        "239.1.2.3:8611",
        "[ff02::1]:8612",
        "255.255.255.255:8611",
        "0.0.0.0:8612",
    ] {
        assert_eq!(
            probe_on(
                Endpoint {
                    address: address.parse().unwrap(),
                    host: "unused",
                    interface: "",
                    tls: false
                },
                Device::Printer,
                Duration::from_secs(1),
                &mut || panic!("must reject before transport setup")
            )
            .status,
            "unknown"
        );
    }
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: socket.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert_eq!(
        probe_on(
            endpoint,
            Device::Printer,
            Duration::from_secs(1),
            &mut || false
        )
        .status,
        "unknown"
    );
    assert_eq!(
        probe_on(
            Endpoint {
                tls: true,
                ..endpoint
            },
            Device::Scanner,
            Duration::from_secs(1),
            &mut || true
        )
        .status,
        "unknown"
    );
    assert!(socket.recv_from(&mut [0; 32]).is_err());
}
