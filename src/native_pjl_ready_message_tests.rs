// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;

fn parse_rdymsg_command(command: &str) -> Option<String> {
    let rest = command.strip_prefix("@PJL RDYMSG DISPLAY = \"")?;
    let rest = rest.strip_suffix("\r\n")?;
    let end = rest.rfind('"')?;
    let raw = &rest[..end];
    Some(
        raw.replace("\\\\", "\u{0000}") // placeholder
            .replace("\\\"", "\"")
            .replace('\u{0000}', "\\"),
    )
}

fn status_body(display: &str) -> Vec<u8> {
    format!("@PJL INFO STATUS\r\nDISPLAY=\"{display}\"\r\n").into_bytes()
}

fn fixture(
    initial: &str,
    mutation: &str,
    restore_ok: bool,
    active: bool,
) -> (Vec<ResultRow>, Vec<String>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let initial = initial.to_owned();
    let mutation = mutation.to_owned();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut input = BufReader::new(socket.try_clone().unwrap());
        let mut seen = Vec::new();
        let mut display = initial;
        let mut rdymsg_count = 0usize;
        loop {
            let mut command = String::new();
            if input.read_line(&mut command).unwrap() == 0 {
                break;
            }
            seen.push(command.clone());
            if command == "@PJL INFO STATUS\r\n" {
                socket.write_all(&status_body(&display)).unwrap();
            } else if let Some(msg) = parse_rdymsg_command(&command) {
                rdymsg_count += 1;
                display = msg;
                if !restore_ok && rdymsg_count == 2 {
                    display = "stuck-probe".into();
                }
            } else {
                socket.write_all(b"@PJL ERROR\r\n").unwrap();
            }
            if !active {
                break;
            }
        }
        crate::native_transport_fixture::finish(socket);
        seen
    });
    let rows = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        &mutation,
        Duration::from_secs(2),
        &mut || active,
    );
    let seen = server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    (rows, seen)
}

#[test]
fn parse_display_from_info_status_lines() {
    let body = "@PJL INFO STATUS\r\nCODE=10001\r\nDISPLAY=\"READY\"\r\n";
    assert_eq!(parse_display(body).as_deref(), Some("READY"));
}

#[test]
fn empty_message_is_observe_only() {
    let (rows, seen) = fixture("READY", "", true, true);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["DISPLAY advertisement"],
        vec!["READY".to_string()]
    );
    assert_eq!(seen.iter().filter(|c| c.contains("RDYMSG")).count(), 0);
    assert_eq!(seen.iter().filter(|c| c.contains("INFO STATUS")).count(), 1);
}

#[test]
fn mutation_sets_reads_and_restores() {
    let (rows, seen) = fixture("READY", "probe text", true, true);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Prior DISPLAY"], vec!["READY".to_string()]);
    assert_eq!(
        rows[0].details["After RDYMSG"],
        vec!["probe text".to_string()]
    );
    assert!(rows[0].details["Restore outcome"][0].contains("read back after restore"));
    assert_eq!(seen.iter().filter(|c| c.contains("RDYMSG")).count(), 2);
    assert_eq!(seen.iter().filter(|c| c.contains("INFO STATUS")).count(), 3);
}

#[test]
fn failed_restore_is_noted_without_permanent_claim() {
    let (rows, _) = fixture("READY", "probe text", false, true);
    assert_eq!(rows[0].status, "observed");
    assert!(
        rows[0].details["Restore outcome"][0].contains("differed")
            || rows[0].details["Restore outcome"][0].contains("may remain")
    );
    assert!(!rows[0].evidence.to_ascii_lowercase().contains("permanent"));
}

#[test]
fn cancel_sends_no_commands() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        listener.set_nonblocking(true).unwrap();
        std::thread::sleep(Duration::from_millis(50));
    });
    assert!(
        run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "",
            Duration::from_secs(1),
            &mut || false,
        )
        .is_empty()
    );
    server.join().unwrap();
}

#[test]
fn invalid_message_is_rejected_without_network() {
    let rows = run(
        Endpoint {
            address: "127.0.0.1:9".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        "bad\"quote",
        Duration::from_millis(200),
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("quotes"));
}

#[test]
fn validate_message_accepts_printable_ascii() {
    assert!(validate_message("").is_ok());
    assert!(validate_message("probe ok 1").is_ok());
    assert!(validate_message("").is_ok());
    assert!(validate_message("\\").is_err());
    assert!(validate_message("\"").is_err());
    assert!(validate_message("\n").is_err());
    assert!(validate_message(&"x".repeat(65)).is_err());
}

#[test]
fn selected_matches_jetdirect_port_and_name() {
    assert!(selected(9100, ""));
    assert!(selected(8080, "jetdirect"));
    assert!(!selected(8080, "http"));
}
