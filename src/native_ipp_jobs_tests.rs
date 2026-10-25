// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn scope() -> Scope<'static> {
    Scope {
        host: "selected.invalid",
        port: 631,
        secure: false,
    }
}
fn attr(bytes: &mut Vec<u8>, tag: u8, name: &str, value: &[u8]) {
    bytes.push(tag);
    bytes.extend((name.len() as u16).to_be_bytes());
    bytes.extend(name.as_bytes());
    bytes.extend((value.len() as u16).to_be_bytes());
    bytes.extend(value);
}
fn response(id: u32, states: &[(u32, Option<&str>)], status: u16) -> Vec<u8> {
    let mut bytes = vec![1, 1];
    bytes.extend(status.to_be_bytes());
    bytes.extend(id.to_be_bytes());
    bytes.push(1);
    attr(&mut bytes, 0x47, "attributes-charset", b"utf-8");
    attr(&mut bytes, 0x48, "attributes-natural-language", b"en");
    attr(&mut bytes, 0x41, "status-message", b"PRIVATE error detail");
    for (state, uri) in states {
        bytes.push(2);
        attr(&mut bytes, 0x23, "job-state", &state.to_be_bytes());
        if let Some(uri) = uri {
            attr(&mut bytes, 0x45, "job-printer-uri", uri.as_bytes());
        }
        attr(&mut bytes, 0x42, "job-name", b"PRIVATE document");
        attr(
            &mut bytes,
            0x42,
            "job-originating-user-name",
            b"PRIVATE user",
        );
        attr(&mut bytes, 0x21, "job-id", &12345u32.to_be_bytes());
    }
    bytes.push(3);
    bytes
}
#[test]
fn get_jobs_request_is_bounded_state_only_with_typed_same_server_root_and_no_identity() {
    for secure in [false, true] {
        let query = request(&Scope { secure, ..scope() }).unwrap();
        assert_eq!(&query.body[..4], &[1, 1, 0, 10]);
        assert_eq!(&query.body[4..8], &query.id.to_be_bytes());
        assert!(query.id > 0 && query.id <= i32::MAX as u32);
        assert_eq!(query.body.last(), Some(&3));
        let body = String::from_utf8_lossy(&query.body);
        assert!(body.contains(if secure {
            "ipps://selected.invalid:631/"
        } else {
            "ipp://selected.invalid:631/"
        }));
        for expected in [
            "job-state",
            "job-printer-uri",
            "which-jobs",
            "not-completed",
            "limit",
            "my-jobs",
        ] {
            assert!(body.contains(expected));
        }
        for forbidden in [
            "requesting-user-name",
            "job-id",
            "job-name",
            "job-originating-user-name",
            "document",
            "auth-info",
            "time-at-creation",
        ] {
            assert!(!body.contains(forbidden));
        }
    }
    assert!(
        request(&Scope {
            host: "bad\r\nname",
            ..scope()
        })
        .is_err()
    );
    assert!(request(&Scope { port: 0, ..scope() }).is_err());
}
#[test]
fn typed_states_and_local_queue_summaries_discard_all_job_identities_and_foreign_uris() {
    let body = response(
        19,
        &[
            (
                3,
                Some("ipp://selected.invalid/printers/Office?token=PRIVATE"),
            ),
            (5, Some("ipp://selected.invalid:631/printers/Office")),
            (9, Some("http://192.0.2.44/PRIVATE")),
            (4, None),
        ],
        0,
    );
    let result = assess(200, Some("application/ipp"), &body, Some(19), scope());
    assert_eq!(result.status, "observed");
    assert_eq!(result.details["Validated job-state group count"], ["4"]);
    assert_eq!(result.details["Unscoped job-state group count"], ["2"]);
    assert_eq!(
        result.details["Finished-state groups despite selection filter"],
        ["1"]
    );
    assert_eq!(
        result.details["Selected-server queue state advertisements"],
        ["/printers/Office: pending=1, processing=1"]
    );
    let json = serde_json::to_string(&result).unwrap();
    assert!(!json.contains("PRIVATE"));
    assert!(!json.contains("12345"));
    assert!(crate::protocol_checks::validate(&[result]));
    assert_eq!(
        queue(b"ipp://selected.invalid/printers/Office", &scope()).as_deref(),
        Some("/printers/Office")
    );
    for uri in [
        "ipp://selected.invalid:632/printers/Office",
        "ipp://other.invalid/printers/Office",
        "ipp://selected.invalid/printers/../Office",
        "ipp://selected.invalid/printers/%2e%2e",
        "ipp://selected.invalid/printers/a/b",
        "http://user:PRIVATE@selected.invalid:631/printers/a",
    ] {
        assert!(queue(uri.as_bytes(), &scope()).is_none());
    }
    let empty = assess(
        200,
        Some("application/ipp"),
        &response(19, &[], 0),
        Some(19),
        scope(),
    );
    assert_eq!(empty.status, "observed");
    assert_eq!(empty.details["Validated job-state group count"], ["0"]);
}
#[test]
fn denial_wrong_ids_group_kinds_and_truncation_never_infer_an_empty_queue() {
    let valid = response(19, &[(3, None)], 0);
    for end in 0..valid.len() {
        assert!(inventory(&valid[..end], 19, &scope()).is_err());
    }
    let denied = assess(
        200,
        Some("application/ipp"),
        &response(19, &[], 0x0403),
        Some(19),
        scope(),
    );
    assert_eq!(denied.status, "not_assessed");
    assert_eq!(denied.details["IPP response status"], ["0x0403"]);
    assert!(
        !denied
            .details
            .contains_key("Validated job-state group count")
    );
    for (status, mime, id) in [
        (403, Some("application/ipp"), Some(19)),
        (200, Some("text/html"), Some(19)),
        (200, Some("application/ipp"), Some(20)),
        (200, Some("application/ipp"), None),
    ] {
        assert_eq!(
            assess(status, mime, &valid, id, scope()).status,
            "not_assessed"
        );
    }
    let mut wrong = valid.clone();
    let at = wrong
        .windows(12)
        .position(|bytes| bytes == b"\x02\x23\0\x09job-stat")
        .unwrap();
    wrong[at] = 4;
    assert!(inventory(&wrong, 19, &scope()).is_err());
    assert_eq!(
        assess(
            200,
            Some("application/ipp"),
            &response(19, &[(99, None)], 0),
            Some(19),
            scope()
        )
        .status,
        "not_assessed"
    );
    assert!(inventory(&response(19, &vec![(3, None); 33], 0), 19, &scope()).is_err());
}
#[test]
fn a_later_unsupported_state_keeps_validated_groups_and_marks_incomplete_coverage() {
    let result = assess(
        200,
        Some("application/ipp"),
        &response(19, &[(3, None), (5, None), (99, None)], 0),
        Some(19),
        scope(),
    );
    assert_eq!(result.status, "observed");
    assert_eq!(result.details["Validated job-state group count"], ["2"]);
    assert!(result.details["Coverage"][0].starts_with("Incomplete"));
    assert!(
        result
            .details
            .contains_key("Remaining job-group assessment")
    );
    assert!(crate::protocol_checks::validate(&[result]));
}
