// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const XML: &str = "<config-auth client=\"vpn\" type=\"auth-request\"><version who=\"sg\">9.12(4)</version><version who=\"vpn\">PRIVATE-client</version><opaque is-for=\"sg\"><tunnel-group>Remote</tunnel-group><group-alias>Employees</group-alias><config-hash>PRIVATE</config-hash><host-scan-ticket>PRIVATE</host-scan-ticket><host-scan-base-uri>http://192.0.2.44/PRIVATE</host-scan-base-uri></opaque><auth id=\"main\"><message>PRIVATE banner</message><form action=\"http://192.0.2.44/PRIVATE\" method=\"post\"><input type=\"text\" name=\"PRIVATE\" value=\"PRIVATE\"/><input type=\"password\" name=\"PRIVATE\"/><input type=\"hidden\" name=\"PRIVATE\" value=\"PRIVATE\"/><select name=\"PRIVATE\"><option value=\"PRIVATE\">PRIVATE</option></select></form></auth><session-token>PRIVATE</session-token></config-auth>";
#[test]
fn server_attribution_form_counts_and_selected_groups_never_retain_tokens_fields_or_form_targets() {
    for declaration in [
        "",
        "<!DOCTYPE config-auth SYSTEM \"config-auth.dtd\">",
        "<!DOCTYPE config-auth SYSTEM 'config-auth.dtd'>",
    ] {
        let input = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{declaration}\n{XML}");
        let result = assess(200, Some("text/xml; charset=UTF-8"), input.as_bytes());
        assert_eq!(result.status, "observed");
        assert_eq!(result.details["Server version advertisement"], ["9.12(4)"]);
        assert_eq!(result.details["Form count"], ["1"]);
        assert_eq!(result.details["Tunnel group advertisement"], ["Remote"]);
        assert!(result.details["Widget type advertisements"].contains(&"password: 1".into()));
        assert!(!serde_json::to_string(&result).unwrap().contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(&[result]));
    }
    let missing_version = XML.replace("<version who=\"sg\">9.12(4)</version>", "");
    let result = assess(200, Some("application/xml"), missing_version.as_bytes());
    assert_eq!(result.status, "observed");
    assert!(result.details.contains_key("Server version assessment"));
    let complete = b"<config-auth client='vpn' type='complete'><version who='sg'>9.1(2)</version><auth id='success'/><session-token>PRIVATE</session-token></config-auth>";
    let result = assess(200, Some("text/xml"), complete);
    assert_eq!(result.status, "observed");
    assert!(
        result.details["Initial-response phase advertisement"][0]
            .contains("no authenticated session")
    );
}
#[test]
fn unsupported_xml_echoes_duplicates_doctypes_and_http_profiles_never_produce_version_or_empty_form_claims()
 {
    for end in 0..XML.len() {
        assert!(decode(&XML.as_bytes()[..end]).is_err());
    }
    for input in [
        XML.replace("type=\"auth-request\"", "type=\"init\""),
        XML.replace("client=\"vpn\"", "client=\"other\""),
        XML.replace("<config-auth ", "<config-auth xmlns=\"urn:wrong\" "),
        XML.replace(
            "</config-auth>",
            "<version who='sg'>9.2(1)</version></config-auth>",
        ),
        XML.replace("</opaque>", "<group-alias>Duplicate</group-alias></opaque>"),
        XML.replace("</form>", "<input><nested/></input></form>"),
        format!("<!DOCTYPE config-auth SYSTEM 'http://192.0.2.44/PRIVATE'>{XML}"),
        format!(
            "<!DOCTYPE config-auth SYSTEM 'config-auth.dtd' [<!ENTITY x SYSTEM 'file:///PRIVATE'>]>{XML}"
        ),
        format!(
            "<!DOCTYPE config-auth SYSTEM 'config-auth.dtd'><!DOCTYPE config-auth SYSTEM 'config-auth.dtd'>{XML}"
        ),
        BODY.into(),
    ] {
        assert_eq!(
            assess(200, Some("text/xml"), input.as_bytes()).status,
            "not_assessed"
        );
    }
    for (status, mime) in [
        (302, Some("text/xml")),
        (401, Some("text/xml")),
        (200, Some("text/html")),
        (200, None),
    ] {
        assert_eq!(assess(status, mime, XML.as_bytes()).status, "not_assessed");
    }
    assert!(advertised(Some("Cisco ASA/9.12"), &[]));
    assert!(advertised(
        None,
        &["webvpncontext=PRIVATE; Secure; HttpOnly".into()]
    ));
    for cookie in ["notwebvpn=PRIVATE", "webvpn-spoof=PRIVATE"] {
        assert!(!advertised(None, &[cookie.into()]));
    }
    assert!(!advertised(Some("NotCisco ASA"), &[]));
}
#[test]
fn plaintext_and_cancelled_http_batches_never_send_a_vpn_init() {
    use std::{
        io::{BufRead, BufReader, Write},
        time::Duration,
    };
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        for method in ["HEAD", "OPTIONS"] {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut input = BufReader::new(socket);
            let mut line = String::new();
            input.read_line(&mut line).unwrap();
            assert_eq!(line, format!("{method} /vpn HTTP/1.1\r\n"));
            loop {
                line.clear();
                assert!(input.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
            }
            input.into_inner().write_all(b"HTTP/1.1 200 OK\r\nServer: Cisco ASA\r\nSet-Cookie: webvpncontext=PRIVATE; Secure; HttpOnly\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let rows = crate::native_http::run(
        address,
        "http://selected.invalid/vpn",
        "http",
        "",
        Duration::from_secs(1),
        false,
        || true,
    );
    worker.join().unwrap();
    assert!(!rows.iter().any(|row| row.id == "native-http-vpn-init"));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(
        crate::native_http::run(
            listener.local_addr().unwrap(),
            "https://selected.invalid/vpn",
            "https",
            "",
            Duration::from_secs(1),
            false,
            || false
        )
        .is_empty()
    );
    assert!(listener.accept().is_err());
}
#[test]
#[ignore = "requires OpenSSL, cumo-dev and local TLS sockets"]
fn vpn_init_real_tls_keeps_selected_scope_and_stops_before_auth_reply_or_connect() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
        time::Duration,
    };
    struct Directory(std::path::PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let directory =
        Directory(std::env::temp_dir().join(crate::operations::id("cumo-vpn-init-tls")));
    std::fs::create_dir(&directory.0).unwrap();
    let cert = directory.0.join("cert.pem");
    let key = directory.0.join("key.pem");
    assert!(
        Command::new("openssl")
            .args([
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:prime256v1",
                "-nodes",
                "-days",
                "1",
                "-subj",
                "/CN=localhost",
                "-out"
            ])
            .arg(&cert)
            .arg("-keyout")
            .arg(&key)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success()
    );
    let cumo_fixture_mode = "vpn-init";
    let mut running = Running(
        crate::test_peer::command(cumo_fixture_mode)
            .arg(&cert)
            .arg(&key)
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(running.0.stdout.take().unwrap());
    let mut port = String::new();
    output.read_line(&mut port).unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    for mode in 0..5 {
        let rows = crate::native_http::run(
            address,
            "https://selected.invalid/vpn?token=PRIVATE",
            "https",
            "",
            Duration::from_secs(1),
            false,
            || true,
        );
        assert!(crate::protocol_checks::validate(&rows));
        let finding = rows.iter().find(|row| row.id == "native-http-vpn-init");
        if mode < 2 || mode == 4 {
            let row = finding.unwrap();
            assert_eq!(
                row.status,
                if mode == 0 || mode == 4 {
                    "observed"
                } else {
                    "not_assessed"
                }
            );
            assert_eq!(row.details["Request"], ["POST /vpn (query omitted)"]);
            assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
        } else {
            assert!(finding.is_none());
        }
        let advisory_rows = rows
            .iter()
            .filter(|row| row.id.starts_with("native-http-asa-cve2014-"))
            .collect::<Vec<_>>();
        assert_eq!(advisory_rows.len(), if mode == 0 { 4 } else { 0 });
        assert!(advisory_rows.iter().all(|row| {
            row.status == "not_assessed"
                && row.details["Release relation"][0]
                    .contains("outside the reviewed historical table")
        }));
    }
    assert!(running.0.wait().unwrap().success());
}
