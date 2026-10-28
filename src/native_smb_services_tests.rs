// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn page_fixture() -> Vec<u8> {
    // Independently encoded ENUM_SERVICE_STATUSW: two relative UTF16 pointers
    // and seven SERVICE_STATUS words, in a fixed conformant output buffer.
    let mut buffer = vec![0u8; OFFERED];
    buffer[..36].copy_from_slice(&words(&[36, 44, 0x10, 4, 1, 0, 0, 0, 0]));
    buffer[36..44].copy_from_slice(&[b'S', 0, b'v', 0, b'c', 0, 0, 0]);
    buffer[44..52].copy_from_slice(&[b'L', 0, b'a', 0, b'b', 0, 0, 0]);
    let mut response = words(&[OFFERED as u32]);
    response.extend(buffer);
    response.extend(words(&[0, 1, 0x20000, 0, 0]));
    response
}
#[test]
fn independent_scmr_status_page_and_read_only_request() {
    let page = parse_page(&page_fixture()).unwrap();
    assert_eq!(
        page.entries,
        ["Svc; display=Lab; type=0x00000010; state=running"]
    );
    assert!(!page.more);
    let request = enum_request(&[7; 20]);
    assert_eq!(&request[..20], &[7; 20]);
    assert_eq!(&request[20..], &words(&[0x30, 3, 4096, 0x20000, 0]));
}
#[test]
fn scmr_rejects_bounds_status_offsets_utf16_and_inconsistent_resume() {
    let original = page_fixture();
    for (at, value) in [
        (0, 8192u32),
        (4, 2),
        (8, 4096),
        (12, 0x200),
        (16, 8),
        (4100, 0x40001),
        (4104, 65),
        (4108, 0),
        (4116, 5),
        (4116, 234),
    ] {
        let mut b = original.clone();
        b[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(parse_page(&b).is_err(), "offset {at}");
    }
    for end in 0..original.len() {
        assert!(parse_page(&original[..end]).is_err());
    }
    let mut b = original.clone();
    b.push(0);
    assert!(parse_page(&b).is_err());
    let mut b = original;
    b[40..42].copy_from_slice(&0xd800u16.to_le_bytes());
    assert!(parse_page(&b).is_err());
    assert!(relative_string(&[65; 600], 2, 0).is_err());
    assert!(relative_string(&[0, 0, 10, 0, 0, 0], 2, 0).is_err());
}
#[test]
fn scmr_empty_page_and_incomplete_page_are_explicit() {
    let mut empty = words(&[4096]);
    empty.extend([0; OFFERED]);
    empty.extend(words(&[0, 0, 0x20000, 0, 0]));
    assert!(parse_page(&empty).unwrap().entries.is_empty());
    let mut partial = page_fixture();
    partial[4100..4104].copy_from_slice(&5000u32.to_le_bytes());
    partial[4112..4116].copy_from_slice(&1u32.to_le_bytes());
    partial[4116..4120].copy_from_slice(&234u32.to_le_bytes());
    assert!(parse_page(&partial).unwrap().more);
}
#[test]
fn scmr_context_handles_require_success_and_close_invalidation() {
    let mut b = vec![7; 20];
    b.extend(words(&[0]));
    assert_eq!(handle(&b).unwrap(), [7; 20]);
    assert!(handle(&[0; 24]).is_err());
    assert!(close(&b).is_err());
    b.fill(0);
    close(&b).unwrap();
    for end in 0..b.len() {
        assert!(close(&b[..end]).is_err());
    }
    b[20] = 5;
    assert!(close(&b).is_err());
}
fn endpoint(port: u16) -> Endpoint<'static> {
    Endpoint {
        address: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    }
}
#[test]
fn scmr_cancellation_and_invalid_credential_scope_make_no_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = endpoint(listener.local_addr().unwrap().port());
    let mut audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["placeholder".into()],
        passwords: vec![String::new()],
        ..Default::default()
    };
    let rows = run(endpoint, &audit, Duration::from_secs(1), &mut || false);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details.is_empty());
    audit.usernames.push("second".into());
    let rows = run(endpoint, &audit, Duration::from_secs(1), &mut || true);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires private Linux Samba and root or subordinate uid/gid mappings"]
fn private_signed_samba_service_inventory() {
    let (_fixture, config) = crate::native_smb_fixture::Fixture::start_with_role(true);
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec![config["username"].as_str().unwrap().into()],
        passwords: vec![config["password"].as_str().unwrap().into()],
        domain: config["domain"].as_str().unwrap().into(),
        ..Default::default()
    };
    let endpoint = endpoint(config["port"].as_u64().unwrap() as u16);
    let rows = run(endpoint, &audit, Duration::from_secs(5), &mut || true);
    assert_eq!(rows[0].status, "observed", "{}", rows[0].evidence);
    let values = &rows[0].details["Returned service status advertisements"];
    assert!(
        values.iter().any(|value| value.starts_with("Spooler;")),
        "{values:?}"
    );
    assert!(!format!("{rows:?}").contains(config["password"].as_str().unwrap()));
}

#[test]
fn scmr_valid_page_survives_unconfirmed_cleanup() {
    for cleanup in [Ok(()), Err(Error::Deadline), Err(Error::InvalidResponse)] {
        let confirmed = cleanup.is_ok();
        let (page, closed) = retain_page(parse_page(&page_fixture()), cleanup).unwrap();
        assert_eq!(closed, confirmed);
        assert_eq!(page.entries.len(), 1);
    }
    assert!(retain_page(Err(Error::InvalidResponse), Ok(())).is_err());
}
#[test]
fn scmr_projection_bounds_unicode_and_redaction_expansion_with_notice() {
    let audit = AuditConfig {
        passwords: vec!["x".into()],
        ..Default::default()
    };
    let values = project(
        vec!["界".repeat(256), "x".repeat(256), "Svc".into()],
        &audit,
    );
    assert!(!values[1].contains('x'));
    let mut rows = vec![ResultRow {
        id: "native-smb-enum-services".into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Returned service status advertisements".into(), values)]),
        ..Default::default()
    }];
    crate::protocol_checks::bound(&mut rows);
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(
        rows[0].details["Returned service status advertisements"],
        ["Svc"]
    );
    assert!(rows[0].details.contains_key("Storage projection limit"));
}
#[test]
fn scmr_accepts_documented_user_service_flags_and_requires_one_win32_base() {
    // Windows SDK winnt.h defines user service=0x40, instance=0x80,
    // interactive=0x100 and package=0x200 in addition to the Win32 base.
    for kind in [0x10u32, 0x20, 0x50, 0x60, 0xd0, 0xe0, 0x110, 0x210] {
        let mut page = page_fixture();
        page[12..16].copy_from_slice(&kind.to_le_bytes());
        assert!(parse_page(&page).is_ok(), "type {kind:x}");
    }
    for kind in [0u32, 1, 0x30, 0x90, 0x200, 0x410] {
        let mut page = page_fixture();
        page[12..16].copy_from_slice(&kind.to_le_bytes());
        assert!(parse_page(&page).is_err(), "type {kind:x}");
    }
}
