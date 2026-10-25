// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use crate::native_transport_fixture::{bytes, finish, run as fixture};
use std::io::Write;
const HEADER: &str =
    "Login    Name                 Tty  Idle  Login Time   Office     Office Phone\r\n";
fn table_row(login: &str, tty: &str, idle: &str) -> String {
    format!(
        "{login:<9}{:<21}{tty:<5}{idle:<6}PRIVATE-TIME PRIVATE-OFFICE PRIVATE-PHONE\r\n",
        "PRIVATE-FULL-NAME"
    )
}
#[test]
fn finger_null_query_retains_only_bounded_login_advertisements_without_named_or_forwarded_request()
{
    let rows = fixture("Finger", |mut socket| {
        assert_eq!(bytes(&mut socket, 2), b"\r\n");
        let mut response = HEADER.as_bytes().to_vec();
        for i in 0..20 {
            response.extend(table_row(&format!("user-{i}"), "pts/0", "1:11").as_bytes());
        }
        socket.write_all(&response).unwrap();
        finish(socket);
    });
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Validated user-list row count"], ["20"]);
    assert_eq!(
        rows[0].details["Distinct advertised login-name count"],
        ["20"]
    );
    assert_eq!(rows[0].details["Advertised login names"].len(), 16);
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("Finger")
    );
    let repeated = format!(
        "{HEADER}{}{}",
        table_row("alice*", "pts/0", "1:11"),
        table_row("alice", "pts/1", "")
    );
    let row = decode(repeated.as_bytes()).unwrap();
    assert_eq!(row.details["Validated user-list row count"], ["2"]);
    assert_eq!(row.details["Distinct advertised login-name count"], ["1"]);
    assert_eq!(row.details["Advertised login names"], ["alice"]);
}
#[test]
fn finger_denied_empty_unknown_and_malformed_profiles_do_not_invent_users_or_secure_policy() {
    for text in [
        "No one logged on.\r\n",
        "No users logged in\n",
        "Finger online user list denied.\r\n",
    ] {
        let row = decode(text.as_bytes()).unwrap();
        assert_eq!(row.status, "not_assessed");
        assert!(!row.details.contains_key("Validated user-list row count"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
    for text in [
        "",
        "Login name: PRIVATE\r\nPlan: PRIVATE\r\n",
        "HTTP/1.1 200 OK\r\n\r\n",
        "Login Name Idle Time\nuser PRIVATE\n",
    ] {
        assert!(decode(text.as_bytes()).is_err());
    }
    for text in [
        format!("{HEADER}PRIVATE@example.invalid PRIVATE-REAL-NAME\r\n"),
        format!("{HEADER}user PRIVATE\x1b[31m\r\n"),
        format!("{HEADER}user\r\n"),
        format!("{HEADER}user \r\n"),
    ] {
        assert!(decode(text.as_bytes()).is_err());
    }
    let valid_empty = decode(HEADER.as_bytes()).unwrap();
    assert_eq!(valid_empty.status, "observed");
    assert_eq!(valid_empty.details["Validated user-list row count"], ["0"]);
    assert!(crate::protocol_checks::validate(&[valid_empty]));
    for count in [128, 129] {
        let body = format!("{HEADER}{}", table_row("user", "pts/0", "").repeat(count));
        let result = decode(body.as_bytes());
        assert_eq!(result.is_ok(), count == 128);
    }
    let mut non_utf8 = table_row("user", "pts/0", "").into_bytes();
    non_utf8[9] = 0xff;
    non_utf8[10] = 0xfe;
    let mut response = HEADER.as_bytes().to_vec();
    response.extend(non_utf8);
    let non_utf8 = response;
    let row = decode(&non_utf8).unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Advertised login names"], ["user"]);
}
#[test]
fn finger_footer_prose_or_misaligned_terminal_and_idle_columns_cannot_create_login_names() {
    for tail in [
        "Last login was yesterday from PRIVATE\r\n".into(),
        table_row("fake", "words", "text"),
        table_row("fake", "none", "1:11"),
        table_row("fake", "pts/0", "PRIVATE"),
    ] {
        let body = format!("{HEADER}{}{tail}", table_row("user", "pts/0", ""));
        assert!(decode(body.as_bytes()).is_err());
    }
    let tabbed =
        b"Login\tName\t\t\tTTY\tIdle\tWhen\r\nalice\tPRIVATE\t\t\tpts/0\t1:11\tPRIVATE-TIME\r\n";
    let row = decode(tabbed).unwrap();
    assert_eq!(row.details["Advertised login names"], ["alice"]);
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}
#[test]
fn finger_cancelled_and_nonunicast_never_open_a_transport() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert!(matches!(
        run(endpoint, Duration::from_secs(1), &mut || false),
        Err(Error::Cancelled)
    ));
    assert!(matches!(
        run(
            Endpoint {
                address: "224.0.0.1:79".parse().unwrap(),
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || true
        ),
        Err(Error::InvalidResponse)
    ));
    assert!(listener.accept().is_err());
}
