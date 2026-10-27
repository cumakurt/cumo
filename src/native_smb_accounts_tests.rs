// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn page_fixture() -> Vec<u8> {
    // Independent NDR32 SAMPR_ENUMERATION_BUFFER: one nonterminated Unicode name.
    let mut b = words(&[7, 0x20000, 1, 0x20004, 1, 500]);
    b.extend([4, 0, 4, 0]);
    b.extend(words(&[0x20008, 2, 0, 2]));
    b.extend([b'U', 0, b'1', 0]);
    b.extend(words(&[1, 0]));
    b
}
#[test]
fn independently_encoded_samr_page() {
    let p = parse_page(&page_fixture()).unwrap();
    assert_eq!(p.resume, 7);
    assert!(!p.more);
    assert_eq!(p.entries[0].rid, 500);
    assert_eq!(p.entries[0].name, "U1");
}
#[test]
fn samr_page_rejects_inconsistent_counts_pointers_and_text() {
    let original = page_fixture();
    for (at, value) in [
        (8, 65u32),
        (16, 2),
        (28, 0),
        (32, 1),
        (36, 1),
        (40, 3),
        (48, 2),
        (52, 0xc0000022),
    ] {
        let mut b = original.clone();
        b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(parse_page(&b).is_err(), "offset {at}");
    }
    for end in 0..original.len() {
        assert!(parse_page(&original[..end]).is_err());
    }
    let mut extra = original;
    extra.push(0);
    assert!(parse_page(&extra).is_err());
}
#[test]
fn empty_and_more_pages_are_distinct() {
    let p = parse_page(&words(&[0, 0, 0, 0])).unwrap();
    assert!(p.entries.is_empty());
    assert!(!p.more);
    let p = parse_page(&words(&[1, 0, 0, 0x105])).unwrap();
    assert!(p.more);
}
#[test]
fn independent_sid_and_handle_validation() {
    let mut sid = words(&[0x20000, 2]);
    sid.extend([1, 2, 0, 0, 0, 0, 0, 5]);
    sid.extend(words(&[21, 42, 0]));
    let (wire, text) = parse_sid(&sid).unwrap();
    assert_eq!(text, "S-1-5-21-42");
    assert_eq!(wire, &sid[4..24]);
    sid[9] = 3;
    assert!(parse_sid(&sid).is_err());
    let mut handle = vec![1u8; 20];
    handle.extend(words(&[0]));
    assert_eq!(parse_handle(&handle).unwrap(), [1; 20]);
    handle[20] = 1;
    assert!(parse_handle(&handle).is_err());
    assert!(parse_handle(&[0; 24]).is_err());
}
#[test]
fn lookup_request_is_counted_unicode_without_terminator() {
    let b = lookup_stub(&[1; 20], "éA").unwrap();
    assert_eq!(&b[20..24], &[4, 0, 4, 0]);
    assert_eq!(&b[28..40], &words(&[2, 0, 2]));
    assert_eq!(&b[40..], &[0xe9, 0, b'A', 0]);
    assert!(lookup_stub(&[1; 20], &"x".repeat(257)).is_err());
}
#[test]
fn cancellation_returns_no_account_advertisements() {
    let endpoint = Endpoint {
        address: std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let audit = AuditConfig {
        enabled: true,
        usernames: vec!["placeholder".into()],
        passwords: vec![String::new()],
        ..Default::default()
    };
    let mut calls = 0;
    let rows = run(endpoint, &audit, &IDS, Duration::from_secs(1), &mut || {
        calls += 1;
        false
    });
    assert_eq!(calls, 1);
    assert_eq!(rows.len(), 3);
    assert!(
        rows.iter()
            .all(|r| r.status == "not_assessed" && r.details.is_empty())
    );
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires Linux Samba and root or subordinate uid/gid mappings"]
fn private_signed_samba_account_inventory() {
    let (_fixture, config) = crate::native_smb_fixture::Fixture::start();
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec![config["username"].as_str().unwrap().into()],
        passwords: vec![config["password"].as_str().unwrap().into()],
        domain: config["domain"].as_str().unwrap().into(),
        ..Default::default()
    };
    let endpoint = Endpoint {
        address: std::net::SocketAddr::from((
            [127, 0, 0, 1],
            config["port"].as_u64().unwrap() as u16,
        )),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let rows = run(endpoint, &audit, &IDS, Duration::from_secs(5), &mut || true);
    assert_eq!(rows.len(), 3);
    for row in &rows {
        assert_eq!(row.status, "observed", "{}: {}", row.id, row.evidence);
    }
    assert!(
        rows[0]
            .details
            .values()
            .flatten()
            .any(|v| v.contains("S-1-5-"))
    );
    assert!(
        rows[1]
            .details
            .values()
            .flatten()
            .any(|v| v.contains(&format!("\\{} | RID=", audit.usernames[0])))
    );
    assert!(rows[2].details.keys().any(|k| k.ends_with("local aliases")));
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains(&audit.passwords[0])
    );
}
#[test]
fn pagination_enforces_progress_and_reports_caps() {
    let mut requests = 0;
    let list = enumerate_pages(&[1; 20], 13, 64, &mut |op, stub| {
        assert_eq!(op, 13);
        assert_eq!(stub.len(), 32);
        assert_eq!(
            u32::from_le_bytes(stub[20..24].try_into().unwrap()),
            requests
        );
        requests += 1;
        let mut b = page_fixture();
        b[..4].copy_from_slice(&requests.to_le_bytes());
        b[52..].copy_from_slice(&0x105u32.to_le_bytes());
        Ok(b)
    })
    .unwrap();
    assert_eq!(requests, 4);
    assert_eq!(list.entries.len(), 4);
    assert!(!list.complete);
    let mut b = page_fixture();
    b[..4].fill(0);
    b[52..].copy_from_slice(&0x105u32.to_le_bytes());
    assert!(enumerate_pages(&[1; 20], 6, 8, &mut |_, _| Ok(b.clone())).is_err());
    let list = enumerate_pages(&[1; 20], 6, 0, &mut |_, _| Ok(page_fixture())).unwrap();
    assert!(list.entries.is_empty());
    assert!(!list.complete);
}

#[test]
fn later_page_failure_preserves_validated_entries_with_incomplete_coverage() {
    let mut calls = 0;
    let list = enumerate_pages(&[1; 20], 13, 64, &mut |_, _| {
        calls += 1;
        if calls > 1 {
            return Err(Error::Deadline);
        }
        let mut page = page_fixture();
        page[52..].copy_from_slice(&0x105u32.to_le_bytes());
        Ok(page)
    })
    .unwrap();
    assert_eq!(list.entries.len(), 1);
    assert!(!list.complete && list.interrupted);
}
