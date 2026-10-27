// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Write},
    net::TcpListener,
};
fn fixture(reply: &'static str) -> Result<ResultRow, Error> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut reader = BufReader::new(socket);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let nick = line.strip_prefix("NICK ").unwrap().trim().to_owned();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "USER cumo 0 * :CUMO inventory\r\n");
        reader
            .get_mut()
            .write_all(format!(":server.invalid 001 {nick} :PRIVATE\r\n").as_bytes())
            .unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "LIST #rxbot,#ordinary\r\n");
        reader
            .get_mut()
            .write_all(reply.replace("CLIENT", &nick).as_bytes())
            .unwrap();
        reader
            .get_mut()
            .shutdown(std::net::Shutdown::Write)
            .unwrap();
        line.clear();
        reader.read_line(&mut line).unwrap();
        assert_eq!(line, "QUIT :Inventory complete\r\n");
    });
    let result = run(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        Duration::from_millis(300),
        &["#rxbot".into(), "#ordinary".into()],
        true,
        &mut || true,
    );
    server.join().unwrap();
    result
}
#[test]
fn selected_list_preserves_only_counts_and_name_indicators() {
    let row = fixture(":server.invalid 322 CLIENT #RxBot 3 :PRIVATE topic\r\n:server.invalid 323 CLIENT :PRIVATE end\r\n").unwrap();
    assert_eq!(row.status, "observed");
    assert!(
        row.details["#RxBot"]
            .iter()
            .any(|value| value.contains("does not establish"))
    );
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}
#[test]
fn list_requires_exact_selected_names_recipient_source_counts_and_complete_end() {
    for reply in [
        ":server.invalid 322 CLIENT #unrequested 2 :topic\r\n",
        ":server.invalid 322 other #rxbot 2 :topic\r\n",
        ":different.invalid 323 CLIENT :end\r\n",
        ":server.invalid 322 CLIENT #rxbot NaN :topic\r\n",
        ":server.invalid 263 CLIENT :retry\r\n",
    ] {
        assert!(fixture(reply).is_err());
    }
}
#[test]
fn opt_in_validation_and_cancellation_precede_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "selected.invalid",
        interface: "",
        tls: false,
    };
    assert!(
        run(
            endpoint,
            Duration::from_millis(10),
            &["#room".into()],
            false,
            &mut || true
        )
        .is_err()
    );
    for name in ["#*", "#a,#b", "#x\r\nJOIN #y", "#", "room", "#a?b"] {
        assert!(
            run(
                endpoint,
                Duration::from_millis(10),
                &[name.into()],
                true,
                &mut || true
            )
            .is_err()
        );
    }
    assert_eq!(
        run(
            endpoint,
            Duration::from_millis(10),
            &["#room".into()],
            true,
            &mut || false
        )
        .unwrap_err(),
        Error::Cancelled
    );
    assert!(listener.accept().is_err());
}
#[test]
fn configuration_validation_allows_disabled_scope_and_rejects_duplicates_and_limits() {
    assert!(validate(&[]).is_ok());
    assert!(validate(&["#room".into(), "&local".into()]).is_ok());
    assert!(validate(&["#room".into(), "#ROOM".into()]).is_err());
    let names: Vec<_> = (0..9).map(|index| format!("#room{index}")).collect();
    assert!(validate(&names).is_err());
    for name in ["#*", "#a,#b", "#x\r\nJOIN #y", "#", "room", "#a?b"] {
        assert!(validate(&[name.into()]).is_err());
    }
}

#[test]
fn validated_channels_survive_missing_end_or_later_invalid_reply() {
    for reply in [
        ":server.invalid 322 CLIENT #rxbot 2 :PRIVATE\r\n",
        ":server.invalid 322 CLIENT #rxbot 2 :PRIVATE\r\n:server.invalid 322 CLIENT #rxbot 3 :PRIVATE\r\n",
    ] {
        let row = fixture(reply).unwrap();
        assert_eq!(row.status, "observed");
        assert!(row.details["Coverage"][0].contains("Incomplete LIST exchange"));
        assert!(row.details.contains_key("#rxbot"));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
}
