// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{finish, run as fixture};
use std::io::{BufRead, BufReader, Write};
#[test]
fn irc_temporary_registration_correlates_metadata_and_quits_without_authentication_or_join() {
    let rows = fixture("IRC", |socket| {
        let mut socket = BufReader::new(socket);
        let mut line = String::new();
        socket.read_line(&mut line).unwrap();
        let nick = line.strip_prefix("NICK ").unwrap().trim().to_owned();
        assert_eq!(nick.len(), 9);
        assert!(nick.starts_with('c'));
        line.clear();
        socket.read_line(&mut line).unwrap();
        assert_eq!(line, "USER cumo 0 * :CUMO inventory\r\n");
        socket.get_mut().write_all(b"PING :fixture\r\n").unwrap();
        line.clear();
        socket.read_line(&mut line).unwrap();
        assert_eq!(line, "PONG :fixture\r\n");
        socket
            .get_mut()
            .write_all(format!(":server.invalid 001 {nick} :PRIVATE welcome\r\n").as_bytes())
            .unwrap();
        for command in ["LUSERS\r\n", "VERSION\r\n", "STATS u\r\n"] {
            line.clear();
            socket.read_line(&mut line).unwrap();
            assert_eq!(line, command);
        }
        let replies = [
            format!("351 {nick} example-1.2 server.invalid :PRIVATE"),
            format!("251 {nick} :There are 10 users and 2 invisible on 3 servers"),
            format!("252 {nick} 2 :operators"),
            format!("254 {nick} 7 :channels"),
            format!("255 {nick} :I have 3 clients and 1 servers"),
            format!("242 {nick} :Server Up 2 days, 01:02:03"),
            format!("219 {nick} u :End"),
        ];
        for reply in replies {
            socket
                .get_mut()
                .write_all(format!(":server.invalid {reply}\r\n").as_bytes())
                .unwrap();
        }
        line.clear();
        socket.read_line(&mut line).unwrap();
        assert_eq!(line, "QUIT :Inventory complete\r\n");
        finish(socket.into_inner());
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised uptime seconds"], ["176523"]);
    assert_eq!(
        rows[0].details["Advertised network totals"],
        ["users=12; servers=3"]
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("IRC")
    );
}
#[test]
fn irc_parser_rejects_control_injection_overlong_lines_and_invalid_uptime() {
    for bad in [
        "PING :token\r\nJOIN #room",
        ":server.invalid",
        ":srv 35x nick :text",
        "@tag=value :srv 001 nick :text",
        "",
    ] {
        assert!(message(bad).is_err());
    }
    assert!(message(&format!("PING :{}", "a".repeat(511))).is_err());
    assert!(message(&format!("CMD {}", "a ".repeat(16))).is_err());
    for bad in [
        "Server Up 1 days, 24:00:00",
        "Server Up 1 days, 00:60:00",
        "Server Up 18446744073709551615 days, 00:00:00",
    ] {
        assert!(uptime(bad).is_err());
    }
    let mut details = BTreeMap::new();
    summary(
        &message(":srv 251 nick :PRIVATE localized text").unwrap(),
        &mut details,
    )
    .unwrap();
    assert!(details.contains_key("Network count assessment"));
    assert!(!serde_json::to_string(&details).unwrap().contains("PRIVATE"));
}
