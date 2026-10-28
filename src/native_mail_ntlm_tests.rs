// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    time::Duration,
};
fn fixture(
    protocol: &'static str,
    challenge: Option<&'static str>,
    preauth: bool,
) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut stream = BufReader::new(socket);
        let greeting = match protocol {
            "SMTP" => "220 synthetic ESMTP\r\n",
            "IMAP" if preauth => "* PREAUTH ready\r\n",
            "IMAP" => "* OK ready\r\n",
            _ => "+OK ready\r\n",
        };
        stream.get_mut().write_all(greeting.as_bytes()).unwrap();
        let (capability, reply, auth) = match protocol {
            "SMTP" => (
                "EHLO cumo.invalid\r\n",
                "250-synthetic\r\n250-AUTH NTLM LOGIN\r\n250 HELP\r\n",
                "AUTH NTLM\r\n",
            ),
            "IMAP" => (
                "cumo1 CAPABILITY\r\n",
                "* CAPABILITY IMAP4rev1 AUTH=NTLM\r\ncumo1 OK complete\r\n",
                "cumo2 AUTHENTICATE NTLM\r\n",
            ),
            _ => (
                "CAPA\r\n",
                "+OK capabilities\r\nSASL NTLM PLAIN\r\nUIDL\r\n.\r\n",
                "AUTH NTLM\r\n",
            ),
        };
        let mut line = String::new();
        stream.read_line(&mut line).unwrap();
        assert_eq!(line, capability);
        stream.get_mut().write_all(reply.as_bytes()).unwrap();
        if protocol == "SMTP" {
            line.clear();
            stream.read_line(&mut line).unwrap();
            assert_eq!(line, "HELP\r\n");
            stream.get_mut().write_all(b"214 Help\r\n").unwrap();
        }
        if preauth {
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
            return;
        }
        line.clear();
        stream.read_line(&mut line).unwrap();
        assert_eq!(line, auth);
        let prefix = if protocol == "SMTP" { "334" } else { "+" };
        if challenge == Some("denied") {
            stream
                .get_mut()
                .write_all(if protocol == "SMTP" {
                    b"535 Rejected\r\n"
                } else if protocol == "IMAP" {
                    b"cumo2 NO Rejected\r\n"
                } else {
                    b"-ERR Rejected\r\n"
                })
                .unwrap();
        } else {
            stream
                .get_mut()
                .write_all(format!("{prefix}\r\n").as_bytes())
                .unwrap();
            line.clear();
            stream.read_line(&mut line).unwrap();
            let type1 = crate::digest::base64_decode(line.trim()).unwrap();
            assert_eq!(type1, crate::auth_attempt::ntlm_type1());
            assert_eq!(&type1[..12], b"NTLMSSP\0\x01\0\0\0");
            let blob = challenge
                .map(str::to_owned)
                .unwrap_or_else(|| crate::digest::base64_encode(&crate::native_ntlm::fixture()));
            stream
                .get_mut()
                .write_all(format!("{prefix} {blob}\r\n").as_bytes())
                .unwrap();
        }
        assert_eq!(
            stream.read(&mut [0]).unwrap(),
            0,
            "a Type-3 or session command was sent"
        );
    });
    let rows = crate::native_inventory::run(
        crate::native_wire::Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        protocol,
        Duration::from_millis(500),
        || true,
    );
    server.join().unwrap();
    rows
}
#[test]
fn mail_ntlm_requires_an_exact_auth_capability_and_never_matches_description_text() {
    for (protocol, yes, no) in [
        ("SMTP", "AUTH=NTLM LOGIN", "X-DESCRIPTION NTLM"),
        ("IMAP", "IMAP4rev1 AUTH=NTLM", "X-AUTH=NTLM"),
        ("POP3", "SASL NTLM PLAIN", "IMPLEMENTATION NTLM"),
    ] {
        let details = |value: &str| {
            BTreeMap::from([(
                if protocol == "SMTP" {
                    "EHLO capabilities"
                } else {
                    "Capabilities"
                }
                .into(),
                vec![value.into()],
            )])
        };
        assert!(advertised(protocol, &details(yes)));
        assert!(!advertised(protocol, &details(no)));
        assert!(!advertised(
            protocol,
            &details(&yes.replace("NTLM", "NTLMv2"))
        ));
    }
    assert!(!advertised(
        "SMTP",
        &BTreeMap::from([("HELP response".into(), vec!["AUTH NTLM".into()])])
    ));
}
#[test]
fn native_mail_ntlm_metadata_stops_after_type2_on_the_same_capability_connection() {
    for protocol in ["SMTP", "IMAP", "POP3"] {
        let rows = fixture(protocol, None, false);
        // SMTP inventory also appends the two independent CVE advertisement indicators.
        assert_eq!(rows.len(), if protocol == "SMTP" { 5 } else { 2 });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            rows[1].id,
            format!("native-{}-ntlm-info", protocol.to_ascii_lowercase())
        );
        assert_eq!(rows[1].status, "observed");
        assert_eq!(rows[1].details["NetBIOS computer name"], ["DC01"]);
        if protocol == "SMTP" {
            assert_eq!(rows[3].id, "native-smtp-cve2011-1720");
            assert_eq!(rows[4].id, "native-smtp-cve2011-1764");
        }
        assert!(crate::protocol_checks::validate(&rows));
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains("SECRET12"));
        assert!(!encoded.contains(&crate::digest::base64_encode(&crate::native_ntlm::fixture())));
    }
}
#[test]
fn mail_ntlm_denials_malformed_blobs_and_preauth_never_become_metadata_success() {
    for protocol in ["SMTP", "IMAP", "POP3"] {
        for challenge in ["denied", "!!!", "TlRMTVNTUAADAAAA"] {
            let rows = fixture(protocol, Some(challenge), false);
            assert_eq!(rows[0].status, "observed");
            assert_eq!(rows[1].status, "not_assessed");
            assert!(rows[1].details.is_empty());
        }
    }
    let rows = fixture("IMAP", None, true);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
}
