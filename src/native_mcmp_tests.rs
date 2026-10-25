// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{BufRead, BufReader, Write};
const DUMP: &str = "balancer: [1] Name: PRIVATE-cluster Sticky: 1 [JSESSIONID]/[jsessionid] remove: 0 force: 0 Timeout: 0 maxAttempts: 1\nnode: [1:1],Balancer: PRIVATE-cluster,JVMRoute: PRIVATE-route,Host: PRIVATE.invalid,Port: 8009,Type: ajp,flushpackets: 0\nhost: 1 [PRIVATE.invalid] vhost: 1 node: 1\ncontext: 1 [/PRIVATE] vhost: 1 node: 1 status: 1\n";
#[test]
fn no_parameter_proxy_ping_requires_complete_typed_unique_response_and_configuration_stays_private()
{
    assert!(advertised("Apache mod_cluster/1.3.20.Final"));
    assert!(!advertised("Apache mod_cluster/fake"));
    assert!(!advertised("not_mod_cluster/1.3"));
    let mut row = ping(
        200,
        Some("text/plain; charset=UTF-8"),
        b"Type=PING-RSP&State=OK&id=1700000000\n",
    );
    assert!(permits_dump(&row));
    dump(&mut row, 200, Some("text/plain"), DUMP.as_bytes());
    for label in ["Balancer", "Node", "Host alias", "Context"] {
        assert_eq!(row.details[&format!("Recognized {label} row count")], ["1"]);
    }
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&[row]));
    for body in [
        b"Type=PING-RSP&State=OK&State=NOTOK".as_slice(),
        b"Type=PING-RSP&State=OK&id=PRIVATE",
        b"Type=PING-RSP&State=OK&JVMRoute=PRIVATE",
        b"Type=PING-RSP&State=maybe",
        b"Type=PING-RSP&State=OK\nPRIVATE",
        b"<html>Type=PING-RSP&State=OK</html>",
    ] {
        let row = ping(200, Some("text/plain"), body);
        assert_eq!(row.status, "not_assessed");
        assert!(!permits_dump(&row));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
    for (status, mime) in [
        (401, Some("text/plain")),
        (200, Some("text/html")),
        (200, None),
    ] {
        assert!(!permits_dump(&ping(
            status,
            mime,
            b"Type=PING-RSP&State=OK"
        )));
    }
    let row = ping(200, Some("text/plain"), b"Type=PING-RSP&State=NOTOK");
    assert_eq!(row.status, "observed");
    assert!(!permits_dump(&row));
    for invalid in [
        DUMP.replace("Port: 8009", "Port: 0"),
        DUMP.replace("Type: ajp", "Type: PRIVATE"),
        DUMP.replace(
            "Host: PRIVATE.invalid",
            "Host: PRIVATE.invalid,Host: PRIVATE2",
        ),
        format!("{DUMP}{DUMP}"),
        DUMP.repeat(33),
        "node: incomplete\n".into(),
        DUMP.replace("node: 1 status: 1", "node: 1 status: broken"),
    ] {
        assert!(counts(invalid.as_bytes()).is_none());
    }
    assert_eq!(counts(b"\n"), Some([0; 4]));
}
#[test]
fn incomplete_dump_retains_successful_ping_without_a_false_empty_configuration() {
    let mut row = ping(200, Some("text/plain"), b"Type=PING-RSP&State=OK");
    dump(&mut row, 403, Some("text/plain"), b"PRIVATE error");
    assert_eq!(row.status, "observed");
    assert!(row.details["Configuration summary assessment"][0].starts_with("Not assessed:"));
    assert!(!row.details.contains_key("Recognized Node row count"));
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}
#[test]
fn http_scope_and_ping_gate_only_fixed_readonly_methods_without_backend_parameters_or_authentication()
 {
    for mode in 0..6 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let path = if mode == 3 { "/selected" } else { "/" };
        let worker = std::thread::spawn(move || {
            let methods = if mode == 3 {
                vec!["HEAD", "OPTIONS"]
            } else if mode == 1 {
                vec!["HEAD", "PING", "OPTIONS", "POST"]
            } else if mode == 4 {
                vec!["HEAD", "OPTIONS", "POST"]
            } else {
                vec!["HEAD", "PING", "DUMP", "OPTIONS", "POST"]
            };
            for method in methods {
                let (stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(std::time::Duration::from_secs(2)))
                    .unwrap();
                let mut stream = BufReader::new(stream);
                let mut line = String::new();
                stream.read_line(&mut line).unwrap();
                assert_eq!(line, format!("{method} {path} HTTP/1.1\r\n"));
                let mut length = 0;
                loop {
                    line.clear();
                    stream.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    assert!(!line.starts_with("Authorization:"));
                    if let Some(value) = line.strip_prefix("Content-Length: ") {
                        length = value.trim().parse::<usize>().unwrap();
                    }
                }
                if length > 0 {
                    let mut body = vec![0; length];
                    std::io::Read::read_exact(&mut stream, &mut body).unwrap();
                    assert_eq!(method, "POST");
                    assert!(!body.windows(8).any(|w| w == b"JVMRoute"));
                }
                let (status, body) = match method {
                    "PING" => (
                        200,
                        if mode == 1 {
                            "Type=PING-RSP&State=NOTOK"
                        } else {
                            "Type=PING-RSP&State=OK&id=1234"
                        },
                    ),
                    "DUMP" => {
                        if mode == 2 {
                            (403, "PRIVATE denied")
                        } else {
                            (200, DUMP)
                        }
                    }
                    _ => (200, ""),
                };
                let server = if mode == 4 {
                    "Apache"
                } else {
                    "Apache mod_cluster/1.3.20.Final"
                };
                let wire = format!(
                    "HTTP/1.1 {status} Test\r\nServer: {server}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len() + usize::from(mode == 5 && method == "DUMP")
                );
                stream.get_mut().write_all(wire.as_bytes()).unwrap();
            }
            listener.set_nonblocking(true).unwrap();
            assert!(listener.accept().is_err());
        });
        let rows = crate::native_http::run(
            address,
            &format!("http://selected.invalid{path}"),
            "http",
            "",
            std::time::Duration::from_secs(1),
            false,
            || true,
        );
        worker.join().unwrap();
        assert!(crate::protocol_checks::validate(&rows));
        let row = rows.iter().find(|row| row.id == "native-http-mcmp");
        if mode == 3 || mode == 4 {
            assert!(row.is_none());
        } else {
            let row = row.unwrap();
            assert_eq!(row.status, "observed");
            if mode == 0 {
                assert_eq!(row.details["Recognized Node row count"], ["1"]);
            } else {
                assert!(!row.details.contains_key("Recognized Node row count"));
            }
            assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
        }
    }
}
