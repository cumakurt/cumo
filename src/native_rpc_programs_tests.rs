// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}
fn opaque(value: &[u8], out: &mut Vec<u8>) {
    out.extend((value.len() as u32).to_be_bytes());
    out.extend(value);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
}
fn success(id: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = words(&[id, 1, 0, 0, 0, 0]);
    bytes.extend(body);
    bytes
}
fn user_v3() -> Vec<u8> {
    let mut bytes = words(&[1]);
    opaque(b"reader", &mut bytes);
    opaque(b"pts/1", &mut bytes);
    opaque(b"private-remote-host", &mut bytes);
    bytes.extend(words(&[7, 1234567, 4]));
    bytes
}
#[test]
fn identification_uses_only_null_and_stops_at_first_confirmed_program() {
    let mut calls = Vec::new();
    let (profiles, rusers) = identify(
        |id, p, v, procedure| {
            calls.push((p, v, procedure));
            assert_eq!(procedure, 0);
            Ok(if p == 100002 {
                success(id, &[])
            } else {
                words(&[id, 1, 0, 0, 0, 1])
            })
        },
        19,
    )
    .unwrap();
    assert_eq!(calls, [(100000, 4, 0), (100002, 3, 0)]);
    assert_eq!(rusers, Some(3));
    assert_eq!(profiles.len(), 1);
    assert!(profiles[0].contains("100002"));
    let mut calls = Vec::new();
    let (_, rusers) = identify(
        |id, p, v, procedure| {
            calls.push((p, v, procedure));
            Ok(if p == 100000 {
                words(&[id, 1, 0, 0, 0, 1])
            } else if v == 3 {
                words(&[id, 1, 0, 0, 0, 2, 2, 2])
            } else {
                success(id, &[])
            })
        },
        19,
    )
    .unwrap();
    assert_eq!(calls, [(100000, 4, 0), (100002, 3, 0), (100002, 2, 0)]);
    assert_eq!(rusers, Some(2));
    let mut calls = 0;
    let (profiles, rusers) = identify(
        |id, _, _, _| {
            calls += 1;
            Ok(words(&[id, 1, 1, 1, 5]))
        },
        19,
    )
    .unwrap();
    assert_eq!(calls, 1);
    assert!(rusers.is_none());
    assert!(profiles[0].contains("rejected"));
}
#[test]
fn complete_envelopes_require_matching_nonce_null_verifier_and_canonical_status_payload() {
    let valid = success(19, &[]);
    assert_eq!(envelope(19, &valid).unwrap(), Reply::Success(&[]));
    for end in 0..valid.len() {
        assert!(envelope(19, &valid[..end]).is_err());
    }
    assert!(envelope(20, &valid).is_err());
    for invalid in [
        words(&[19, 0, 0, 0, 0, 0]),
        words(&[19, 1, 0, 1, 0, 0]),
        words(&[19, 1, 0, 0, 0, 2, 3, 2]),
        words(&[19, 1, 0, 0, 0, 1, 0]),
        words(&[19, 1, 2]),
    ] {
        assert!(envelope(19, &invalid).is_err());
    }
}
#[test]
fn rusers_xdr_versions_bound_projection_discard_remote_host_and_require_complete_frames() {
    let valid = user_v3();
    let rows = names(3, &valid).unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].contains("reader"));
    assert!(!rows[0].contains("private-remote-host"));
    assert!(!rows[0].contains("1234567"));
    for end in 0..valid.len() {
        assert!(names(3, &valid[..end]).is_err(), "cut {end}");
    }
    let mut legacy = words(&[1]);
    opaque(b"tty1\0\0\0\0", &mut legacy);
    opaque(b"reader\0\0", &mut legacy);
    opaque(&[0; 16], &mut legacy);
    legacy.extend(words(&[999, 2]));
    let rows = names(2, &legacy).unwrap();
    assert!(rows[0].contains("reader"));
    assert!(rows[0].contains("null"));
    assert!(names(3, &words(&[101])).is_err());
    assert!(names(1, &valid).is_err());
    let mut trailing = valid.clone();
    trailing.extend([0; 4]);
    assert!(names(3, &trailing).is_err());
    assert!(super::legacy(b"x\0hidden").is_err());
    let mut invalid_padding = valid.clone();
    invalid_padding[14] = 1;
    assert!(names(3, &invalid_padding).is_err());
}
#[test]
fn actual_inventory_dispatch_pins_calls_and_retains_names_only_after_null_success() {
    let rows = crate::native_transport_fixture::run("ONC RPC", |mut socket| {
        for (program, version, procedure) in [(100000, 4, 0), (100002, 3, 0), (100002, 3, 2)] {
            let mut marker = [0; 4];
            socket.read_exact(&mut marker).unwrap();
            assert_eq!(u32::from_be_bytes(marker), 0x80000028);
            let mut request = [0; 40];
            socket.read_exact(&mut request).unwrap();
            let id = u32::from_be_bytes(request[..4].try_into().unwrap());
            assert_eq!(
                &request[4..],
                words(&[0, 2, program, version, procedure, 0, 0, 0, 0])
            );
            let reply = if program == 100000 {
                words(&[id, 1, 0, 0, 0, 1])
            } else if procedure == 0 {
                success(id, &[])
            } else {
                success(id, &user_v3())
            };
            // Fragment at an arbitrary XDR byte to exercise record reassembly.
            socket.write_all(&7u32.to_be_bytes()).unwrap();
            socket.write_all(&reply[..7]).unwrap();
            socket
                .write_all(&((reply.len() as u32 - 7) | 0x80000000).to_be_bytes())
                .unwrap();
            socket.write_all(&reply[7..]).unwrap();
        }
        crate::native_transport_fixture::finish(socket);
    });
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "observed"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("ONC RPC")
    );
    assert!(
        rows[1]
            .details
            .values()
            .flatten()
            .any(|v| v.contains("reader"))
    );
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("private-remote-host")
    );
}
#[test]
fn cancelled_identification_preserves_unknown_and_sends_no_rpc_request() {
    let rows = run(
        Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(crate::protocol_checks::validate(&rows));
}
