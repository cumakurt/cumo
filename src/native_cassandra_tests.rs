// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, frame, int, run as fixture};
fn response(method: &str, sequence: u32, value: &str, exception: bool) -> Vec<u8> {
    let mut body = if exception {
        0x80010003u32
    } else {
        0x80010002u32
    }
    .to_be_bytes()
    .to_vec();
    body.extend((method.len() as u32).to_be_bytes());
    body.extend(method.as_bytes());
    body.extend(sequence.to_be_bytes());
    if exception {
        body.extend([11, 0, 1]);
        body.extend(7u32.to_be_bytes());
        body.extend(b"PRIVATE");
        body.extend([8, 0, 2]);
        body.extend(6u32.to_be_bytes());
    } else {
        body.extend([11, 0, 0]);
        body.extend((value.len() as u32).to_be_bytes());
        body.extend(value.as_bytes());
    }
    body.push(0);
    body
}
#[test]
fn cassandra_describe_calls_are_correlated_and_never_send_login_or_queries() {
    let rows = fixture("Cassandra Thrift", |mut socket| {
        for (index, (method, _)) in METHODS.iter().enumerate() {
            let size = int(&mut socket) as usize;
            let wire = bytes(&mut socket, size);
            assert_eq!(&wire[..4], &0x80010001u32.to_be_bytes());
            assert_eq!(
                u32::from_be_bytes(wire[4..8].try_into().unwrap()) as usize,
                method.len()
            );
            assert_eq!(&wire[8..8 + method.len()], method.as_bytes());
            assert_eq!(
                &wire[8 + method.len()..12 + method.len()],
                &(index as u32 + 1).to_be_bytes()
            );
            assert_eq!(wire.last(), Some(&0));
            frame(
                &mut socket,
                &response(method, index as u32 + 1, "Advertised", index == 2),
            );
        }
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["Thrift API version advertisement"],
        ["Advertised"]
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("Cassandra Thrift")
    );
}
#[test]
fn cassandra_reply_bounds_methods_fields_and_sequences_are_strict() {
    let valid = response("describe_version", 4, "1.2.0", false);
    for size in 0..valid.len() {
        assert!(parse(&valid[..size], "describe_version", 4).is_err());
    }
    assert!(parse(&valid, "describe_cluster_name", 4).is_err());
    assert!(parse(&valid, "describe_version", 5).is_err());
    let mut wrong = valid.clone();
    wrong.push(0);
    assert!(parse(&wrong, "describe_version", 4).is_err());
    assert!(
        parse(
            &response("describe_version", 4, "bad\0value", false),
            "describe_version",
            4
        )
        .is_err()
    );
}
#[test]
fn cassandra_stops_after_framing_failure_and_retains_only_completed_fields() {
    let rows = fixture("Cassandra Thrift", |mut socket| {
        for (index, (method, _)) in METHODS[..2].iter().enumerate() {
            let size = int(&mut socket) as usize;
            let _ = bytes(&mut socket, size);
            frame(
                &mut socket,
                &response(method, if index == 0 { 1 } else { 999 }, "cluster", false),
            );
        }
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Cluster name advertisement"], ["cluster"]);
    assert!(
        !rows[0]
            .details
            .contains_key("Thrift API version advertisement")
    );
    assert!(rows[0].details["Describe assessment"][0].contains("remaining calls not sent"));
}
