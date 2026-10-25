// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn accepted() -> Vec<u8> {
    let mut setup = vec![0; 32];
    setup[..4].copy_from_slice(&1234u32.to_le_bytes());
    setup[16..18].copy_from_slice(&7u16.to_le_bytes());
    setup[18..20].copy_from_slice(&65535u16.to_le_bytes());
    setup[20] = 1;
    setup[21] = 1;
    setup[24] = 32;
    setup[25] = 32;
    setup[26] = 8;
    setup[27] = 255;
    setup.extend(b"Fixture\0");
    setup.extend([24, 32, 32, 0, 0, 0, 0, 0]);
    let mut root = vec![0; 40];
    root[36] = 2;
    root[38] = 24;
    root[39] = 1;
    setup.extend(root);
    setup.extend([24, 0, 1, 0, 0, 0, 0, 0]);
    let mut visual = vec![0; 24];
    visual[4] = 4;
    visual[5] = 8;
    setup.extend(visual);
    let mut bytes = vec![1, 0, 11, 0, 0, 0];
    bytes.extend(((setup.len() / 4) as u16).to_le_bytes());
    bytes.extend(setup);
    bytes
}
#[test]
fn x11_requires_complete_setup_including_nested_screens_before_access_claim() {
    let bytes = accepted();
    let result = interpret(&bytes[..8], &bytes[8..]).unwrap();
    assert_eq!(result.status, "risk_indicator");
    assert!(result.details["Server advertisements"].contains(&"vendor: Fixture".into()));
    assert!(crate::protocol_checks::validate(&[result]));
    for end in 0..bytes.len() {
        if end < 8 {
            assert!(interpret(&bytes[..end], &[]).is_err());
        } else {
            assert!(interpret(&bytes[..8], &bytes[8..end]).is_err());
        }
    }
    for (at, value) in [
        (0, 3),
        (2, 12),
        (28, 17),
        (29, 33),
        (30, 2),
        (32, 7),
        (34, 0),
        (49, 8),
        (92, 3),
        (94, 0),
        (95, 33),
        (108, 6),
    ] {
        let mut invalid = bytes.clone();
        invalid[at] = value;
        assert!(
            interpret(&invalid[..8], &invalid[8..]).is_err(),
            "accepted mutation {at}"
        );
    }
    let mut invalid = bytes.clone();
    invalid.extend([0; 4]);
    assert!(interpret(&invalid[..8], &invalid[8..]).is_err());
}
#[test]
fn rejection_and_authentication_requests_are_explicit_and_discard_server_text() {
    let result = interpret(&[0, 7, 11, 0, 0, 0, 2, 0], b"secret!\0").unwrap();
    assert_eq!(result.status, "observed");
    assert!(!serde_json::to_string(&result).unwrap().contains("secret!"));
    assert!(interpret(&[0, 7, 11, 0, 0, 0, 1, 0], b"abcd").is_err());
    let result = interpret(&[2, 255, 255, 255, 255, 255, 2, 0], b"secret!!").unwrap();
    assert_eq!(result.status, "observed");
    assert!(!serde_json::to_string(&result).unwrap().contains("secret!!"));
    assert!(interpret(&[1, 0, 11, 0, 0, 0, 0, 0], &[]).is_err());
}
#[test]
fn x11_network_probe_sends_only_setup_without_authorization_or_core_requests() {
    for bytes in [
        accepted(),
        vec![0, 0, 11, 0, 0, 0, 0, 0],
        vec![1, 0, 11, 0, 0, 0, 0, 0],
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let malformed = bytes.len() == 8 && bytes[0] == 1;
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0; 12];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request, REQUEST);
            socket.write_all(&bytes).unwrap();
            let mut next = [0; 4];
            assert_eq!(socket.read(&mut next).unwrap(), 0);
        });
        let result = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "X11",
            Duration::from_millis(250),
            || true,
        );
        server.join().unwrap();
        assert_eq!(result.len(), 1);
        assert_eq!(result[0].id, "native-x11-access");
        if malformed {
            assert_eq!(result[0].status, "not_assessed");
        }
        assert!(crate::protocol_checks::validate(&result));
    }
}
#[test]
fn cancelled_x11_does_not_open_a_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(
        run(
            Endpoint {
                address: listener.local_addr().unwrap(),
                host: "localhost",
                interface: "",
                tls: false
            },
            Duration::from_millis(1),
            &mut || false
        )
        .is_err()
    );
    assert!(listener.accept().is_err());
}

#[test]
fn latin1_vendor_expansion_stays_within_persisted_detail_limits() {
    let bytes = accepted();
    let mut body = bytes[8..].to_vec();
    body.splice(32..40, vec![0xe9; 256]);
    body[16..18].copy_from_slice(&256u16.to_le_bytes());
    let mut prefix = bytes[..8].to_vec();
    prefix[6..8].copy_from_slice(&((body.len() / 4) as u16).to_le_bytes());
    let result = interpret(&prefix, &body).unwrap();
    assert!(result.details["Server advertisements"][0].ends_with("[truncated]"));
    assert!(crate::protocol_checks::validate(&[result]));
}
