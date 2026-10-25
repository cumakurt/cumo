// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    time::Duration,
};
const APPS_REPLY: &str = "<?xml version=\"1.0\"?><!DOCTYPE NFuseProtocol SYSTEM \"NFuse.dtd\"><NFuseProtocol version=\"5.0\"><ResponseAppData><AppDataSet><Scope traverse=\"onelevel\"/><AppData><FName>Editor</FName><Details><Private>SECRET</Private></Details></AppData></AppDataSet></ResponseAppData></NFuseProtocol>";
const SERVERS_REPLY: &str = "<NFuseProtocol version=\"1.1\"><ResponseServerData><ServerName>BROKER01</ServerName></ResponseServerData></NFuseProtocol>";
#[test]
fn bounded_exact_xml_profiles_discard_details_and_never_resolve_external_declarations() {
    for (apps, body, name) in [
        (true, APPS_REPLY, "Editor"),
        (false, SERVERS_REPLY, "BROKER01"),
    ] {
        let row = assess(apps, 200, Some("text/xml"), body.as_bytes());
        assert_eq!(row.status, "observed");
        assert_eq!(row.details["Returned name advertisements"], [name]);
        assert!(!serde_json::to_string(&row).unwrap().contains("SECRET"));
        assert!(crate::protocol_checks::validate(&[row]));
        for end in 0..body.len() {
            assert_eq!(
                assess(apps, 200, Some("text/xml"), &body.as_bytes()[..end]).status,
                "not_assessed"
            );
        }
    }
    for body in [
        APPS_REPLY
            .replace("<!DOCTYPE NFuseProtocol SYSTEM \"NFuse.dtd\">", "")
            .replace(
                "<ResponseAppData>",
                "<!DOCTYPE NFuseProtocol SYSTEM \"NFuse.dtd\"><ResponseAppData>",
            ),
        APPS_REPLY.replace(
            "SYSTEM \"NFuse.dtd\"",
            "SYSTEM \"http://192.0.2.5/private\"",
        ),
        APPS_REPLY.replace(
            "<!DOCTYPE NFuseProtocol SYSTEM \"NFuse.dtd\">",
            "<!DOCTYPE NFuseProtocol [<!ENTITY x SYSTEM 'file:///private'>]>",
        ),
        APPS_REPLY.replace(
            "<FName>Editor</FName>",
            "<FName>Editor</FName><FName>Other</FName>",
        ),
        APPS_REPLY.replace("<ResponseAppData>", "<ResponseAppData xmlns='foreign'>"),
    ] {
        assert_eq!(
            assess(true, 200, Some("text/xml"), body.as_bytes()).status,
            "not_assessed"
        );
    }
}
#[test]
fn only_explicit_selected_broker_receives_two_fixed_metadata_posts() {
    for permitted in [true, false] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let methods = if permitted {
                vec!["HEAD", "OPTIONS", "POST", "POST"]
            } else {
                vec!["HEAD", "OPTIONS"]
            };
            let mut post = 0;
            for method in methods {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut socket);
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                assert_eq!(
                    line.trim_end(),
                    format!("{method} /scripts/wpnbr.dll HTTP/1.1")
                );
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    assert!(!line.to_ascii_lowercase().starts_with("authorization:"));
                    if let Some(n) = line.strip_prefix("Content-Length: ") {
                        length = n.trim().parse().unwrap();
                    }
                }
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let payload = if method == "POST" {
                    assert_eq!(
                        body,
                        if post == 0 {
                            APPS.as_bytes()
                        } else {
                            SERVERS.as_bytes()
                        }
                    );
                    let payload = if post == 0 { APPS_REPLY } else { SERVERS_REPLY };
                    post += 1;
                    payload
                } else {
                    ""
                };
                let code = if permitted { 200 } else { 401 };
                socket.write_all(format!("HTTP/1.1 {code} Fixture\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",payload.len()).as_bytes()).unwrap();
            }
        });
        let rows = crate::native_http::run(
            address,
            "http://selected.invalid/scripts/wpnbr.dll",
            "http",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        server.join().unwrap();
        assert!(crate::protocol_checks::validate(&rows));
        for id in ["native-citrix-apps-xml", "native-citrix-servers-xml"] {
            let row = rows.iter().find(|r| r.id == id);
            if permitted {
                assert_eq!(row.unwrap().status, "observed");
            } else {
                assert!(row.is_none());
            }
        }
    }
}
