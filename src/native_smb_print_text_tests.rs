// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::auth::AuditConfig;
use std::time::Duration;

#[test]
fn open_and_write_requests_carry_fixed_probe_only() {
    let open = open_printer_request(r"\\selected\");
    assert!(open.windows(2).any(|w| w == [b'\\', 0]));
    let write = write_printer_request(&[7; 20]);
    assert!(write.windows(PROBE.len()).any(|w| w == PROBE));
    assert!(!String::from_utf8_lossy(&write).contains("/etc/passwd"));
}

#[test]
fn handle_job_and_write_parsers_require_success() {
    let mut handle = vec![7; 20];
    handle.extend(words(&[0]));
    assert_eq!(parse_handle(&handle).unwrap(), [7; 20]);
    assert!(parse_handle(&[0; 24]).is_err());

    let mut job = words(&[9, 0]);
    assert_eq!(parse_job_id(&job).unwrap(), 9);
    job = words(&[0, 0]);
    assert!(parse_job_id(&job).is_err());

    let mut write = words(&[PROBE.len() as u32, 0]);
    assert_eq!(parse_write(&write).unwrap(), PROBE.len() as u32);
    write = words(&[1, 5]);
    assert!(parse_write(&write).is_err());

    let mut closed = vec![0; 20];
    closed.extend(words(&[0]));
    parse_close(&closed).unwrap();
}

#[test]
fn missing_audit_scope_makes_no_connection() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    let audit = AuditConfig {
        enabled: true,
        factory_defaults: false,
        usernames: vec!["a".into(), "b".into()],
        passwords: vec!["x".into()],
        ..Default::default()
    };
    let rows = run(endpoint, &audit, Duration::from_secs(1), &mut || true);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
