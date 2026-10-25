// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    time::Duration,
};
const HNAP_XML: &str = "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/'><s:Body><GetDeviceSettingsResponse xmlns='http://purenetworks.com/HNAP1/'><GetDeviceSettingsResult>OK</GetDeviceSettingsResult><ModelName>M1</ModelName><VendorName>Vendor</VendorName><FirmwareVersion>1.2</FirmwareVersion><SOAPActions><string>https://outside.invalid/SetDeviceSettings</string></SOAPActions><Secret>PRIVATE</Secret></GetDeviceSettingsResponse></s:Body></s:Envelope>";
const QNAP_XML: &str = "<QDocRoot version='1.0'><internalModelName><![CDATA[TS-Synthetic]]></internalModelName><firmware><version>5.1</version><build>1001</build></firmware><forceSSL>1</forceSSL><stunnelPort>443</stunnelPort><qtoken>PRIVATE</qtoken><authSid>PRIVATE</authSid></QDocRoot>";
const ILO_XML: &str = "<RIMP><HSI><SPN>Server model</SPN><SBSN>PRIVATE</SBSN><UUID>PRIVATE</UUID><NICS><NIC><DESCRIPTION>Management</DESCRIPTION><MACADDR>00:11:22:33:44:55</MACADDR><IPADDR>10.1.2.3</IPADDR></NIC></NICS></HSI><MP><PN>iLO Synthetic</PN><FWRI>2.2</FWRI><SN>PRIVATE</SN></MP></RIMP>";
fn fixtures() -> [(&'static str, &'static str); 3] {
    [
        ("/HNAP1", HNAP_XML),
        ("/cgi-bin/authLogin.cgi", QNAP_XML),
        ("/xmldata?item=all", ILO_XML),
    ]
}
#[test]
fn device_profiles_require_expected_structure_and_discard_identifiers_and_session_tokens() {
    for (path, body) in fixtures() {
        let row = assess(path, 200, body.as_bytes()).unwrap();
        assert_eq!(row.status, "observed", "{path}");
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
    }
    for (path, body) in fixtures() {
        for status in [301, 401, 403, 404, 500] {
            let row = assess(path, status, body.as_bytes()).unwrap();
            assert_eq!(row.status, "not_assessed");
            assert_eq!(row.details.len(), 1);
        }
    }
}
#[test]
fn wrong_namespaces_ambiguous_fields_auth_only_documents_and_bad_types_are_not_metadata() {
    for (path, body) in [
        ("/HNAP1", HNAP_XML.replace(HNAP, "urn:wrong")),
        (
            "/HNAP1",
            HNAP_XML.replace(
                "<ModelName>M1</ModelName>",
                "<ModelName>M1</ModelName><ModelName>M2</ModelName>",
            ),
        ),
        ("/HNAP1", HNAP_XML.replace(">OK<", ">ERROR<")),
        (
            "/cgi-bin/authLogin.cgi",
            "<QDocRoot version='1'><authPassed>1</authPassed><authSid>PRIVATE</authSid></QDocRoot>"
                .into(),
        ),
        (
            "/cgi-bin/authLogin.cgi",
            QNAP_XML.replace("<forceSSL>1</forceSSL>", "<forceSSL>unknown</forceSSL>"),
        ),
        (
            "/xmldata?item=all",
            ILO_XML.replace("10.1.2.3", "outside.invalid"),
        ),
    ] {
        assert_eq!(
            assess(path, 200, body.as_bytes()).unwrap().status,
            "not_assessed"
        );
    }
    assert!(!selected("/cgi-bin/authLogin.cgi?user=admin"));
    assert!(!selected("/xmldata?item=other"));
}
#[test]
fn each_device_profile_runs_only_pinned_custom_port_head_options_and_selected_get() {
    for (path, body) in fixtures() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for method in ["HEAD", "OPTIONS", "GET"] {
                let (socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut socket = BufReader::new(socket);
                let mut request = String::new();
                loop {
                    let mut line = String::new();
                    socket.read_line(&mut line).unwrap();
                    assert!(!line.is_empty());
                    request.push_str(&line);
                    if line == "\r\n" {
                        break;
                    }
                }
                assert!(request.starts_with(&format!("{method} {path} HTTP/1.1\r\n")));
                assert!(!request.to_ascii_lowercase().contains("authorization:"));
                assert!(!request.to_ascii_lowercase().contains("cookie:"));
                let body = if method == "GET" { body } else { "" };
                socket.get_mut().write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).unwrap();
                socket
                    .get_mut()
                    .shutdown(std::net::Shutdown::Write)
                    .unwrap();
                assert_eq!(socket.read(&mut [0]).unwrap(), 0);
            }
        });
        let rows = crate::native_http::run(
            address,
            &format!("http://selected.invalid:{}{path}", address.port()),
            "http",
            "",
            Duration::from_millis(500),
            true,
            || true,
        );
        server.join().unwrap();
        let id = profile(path).unwrap().0;
        assert_eq!(
            rows.iter().find(|row| row.id == id).unwrap().status,
            "observed"
        );
        assert!(crate::protocol_checks::validate(&rows));
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
}
