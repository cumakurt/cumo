// SPDX-License-Identifier: AGPL-3.0-only
//! Fragmented, in-memory protocol peers. No sockets or external targets.
use super::*;
use std::{cell::RefCell, io::Cursor, rc::Rc};
struct Transcript {
    input: Cursor<Vec<u8>>,
    output: Rc<RefCell<Vec<u8>>>,
}
impl Read for Transcript {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let length = buf.len().min(3);
        self.input.read(&mut buf[..length])
    }
}
impl Write for Transcript {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.output.borrow_mut().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
fn peer(input: impl Into<Vec<u8>>) -> (Io, Rc<RefCell<Vec<u8>>>) {
    let output = Rc::new(RefCell::new(Vec::new()));
    (
        Io::Fixture(Box::new(Transcript {
            input: Cursor::new(input.into()),
            output: output.clone(),
        })),
        output,
    )
}
#[test]
fn ftp_success_rejection_and_incomplete_replies() {
    for (reply, expected) in [
        (
            b"331 Password required\r\n230 Logged in\r\n".as_slice(),
            Some(true),
        ),
        (b"331 Password required\r\n530 Denied\r\n", Some(false)),
        (b"331 Password required\r\n500 Protocol error\r\n", None),
        (b"230 Already accepted\r\n", None),
        (b"230", None),
    ] {
        let (mut io, written) = peer(reply);
        let result = ftp_login(&mut io, "fixture-user", "fixture-value");
        match expected {
            Some(true) => assert!(matches!(result, Ok(true))),
            Some(false) => assert!(matches!(result, Err(AttemptError::Rejected))),
            _ => assert!(result.is_err()),
        }
        assert!(written.borrow().starts_with(b"USER fixture-user\r\n"));
    }
}

#[test]
fn smtp_mechanisms_accept_only_complete_authentication() {
    for mechanism in ["PLAIN", "LOGIN", "CRAM-MD5"] {
        for success in [false, true] {
            let final_reply = if success {
                "235 2.7.0 Accepted\r\n"
            } else {
                "535 5.7.8 Denied\r\n"
            };
            let replies = match mechanism {
                "LOGIN" => format!("334 VXNlcm5hbWU6\r\n334 UGFzc3dvcmQ6\r\n{final_reply}"),
                "CRAM-MD5" => format!("334 PGZpeHR1cmVAaW52YWxpZD4=\r\n{final_reply}"),
                _ => final_reply.into(),
            };
            let (mut io, output) = peer(replies.into_bytes());
            let result = smtp_login(
                &mut io,
                &format!("250-fixture\r\n250 AUTH {mechanism}\r\n"),
                "fixture-user",
                "fixture-value",
            );
            if success {
                assert!(matches!(result, Ok(true)), "{mechanism}: {result:?}");
            } else {
                assert!(matches!(result, Err(AttemptError::Rejected)));
            }
            assert!(
                output
                    .borrow()
                    .starts_with(format!("AUTH {mechanism}").as_bytes())
            );
        }
    }
    let (mut io, output) = peer(Vec::new());
    assert!(smtp_login(&mut io, "250 AUTH XOAUTH2\r\n", "fixture", "value").is_err());
    assert!(output.borrow().is_empty());
    for reply in [
        b"235".as_slice(),
        b"2350 malformed\r\n",
        b"235-incomplete\r\n",
        b"235-first\r\n535 changed code\r\n",
    ] {
        let (mut io, _) = peer(reply);
        assert!(smtp_read(&mut io).is_err());
    }
}
#[test]
fn http_headers_are_scoped_framed_and_support_multiple_challenges() {
    let(mut io,output)=peer(b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Digest realm=\"a,b\"\r\nWWW-Authenticate: Basic realm=\"fixture\"\r\nContent-Length: 100000\r\n\r\n".as_slice());
    let (status, challenge) = http_conversation(&mut io, "::1", 8443, "/fixture", None).unwrap();
    assert_eq!(status, 401);
    assert!(has_basic_challenge(&challenge));
    assert!(
        output
            .borrow()
            .windows(18)
            .any(|w| w == b"Host: [::1]:8443\r\n")
    );
    let(mut io,_)=peer(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 40\r\n\r\nWWW-Authenticate: Basic realm=\"body\"".as_slice());
    assert!(!has_basic_challenge(
        &http_conversation(&mut io, "fixture.invalid", 80, "/", None)
            .unwrap()
            .1
    ));
    for challenge in [
        "Digest realm=\"Basic\"",
        "Digest realm=\"a, Basic injected\"",
        "Bearer token",
    ] {
        assert!(!has_basic_challenge(challenge));
    }
    for malformed in [
        b"NOTHTTP 200 OK\r\n\r\n".as_slice(),
        b"HTTP/1.1 200 OK\r\n",
        b"HTTP/1.1 20 OK\r\n\r\n",
    ] {
        let (mut io, _) = peer(malformed);
        assert!(http_conversation(&mut io, "fixture.invalid", 80, "/", None).is_err());
    }
}
fn mysql_greeting(plugin: &str) -> Vec<u8> {
    // HandshakeV10 wire layout, constructed independently from the parser.
    let caps = 0x00088201u32;
    let mut packet = b"\x0a8.0-fixture\0".to_vec();
    packet.extend(7u32.to_le_bytes());
    packet.extend(b"12345678\0");
    packet.extend((caps as u16).to_le_bytes());
    packet.push(45);
    packet.extend(2u16.to_le_bytes());
    packet.extend(((caps >> 16) as u16).to_le_bytes());
    packet.push(21);
    packet.extend([0; 10]);
    packet.extend(b"abcdefghijkl\0");
    packet.extend(plugin.as_bytes());
    packet.push(0);
    packet
}
fn mysql_packet(sequence: u8, body: &[u8]) -> Vec<u8> {
    let mut p = (body.len() as u32).to_le_bytes()[..3].to_vec();
    p.push(sequence);
    p.extend(body);
    p
}
#[test]
fn mysql_handshake_and_native_sha2_success_denial_and_switch() {
    for plugin in ["mysql_native_password", "caching_sha2_password"] {
        let greeting = mysql_greeting(plugin);
        let (scramble, actual) = mysql_handshake(&greeting).unwrap();
        assert_eq!(actual, plugin);
        assert_eq!(scramble, b"12345678abcdefghijkl");
        let (mut io, output) = peer(mysql_packet(2, &[0, 0, 0, 2, 0, 0, 0]));
        assert!(matches!(
            mysql_login(&mut io, 0, greeting.clone(), "fixture", "value", false),
            Ok(true)
        ));
        assert!(!output.borrow().windows(5).any(|w| w == b"value"));
        let (mut io, _) = peer(mysql_packet(2, &[0xff, 0x15, 0x04]));
        assert!(matches!(
            mysql_login(&mut io, 0, greeting.clone(), "fixture", "value", false),
            Err(AttemptError::Rejected)
        ));
        let (mut io, _) = peer(mysql_packet(2, &[0]));
        assert!(mysql_login(&mut io, 0, greeting, "fixture", "value", false).is_err());
    }
    let mut switch = b"\xfemysql_native_password\0".to_vec();
    switch.extend(b"12345678abcdefghijkl\0");
    let input = [
        mysql_packet(2, &switch),
        mysql_packet(4, &[0, 0, 0, 2, 0, 0, 0]),
    ]
    .concat();
    let (mut io, _) = peer(input);
    assert!(matches!(
        mysql_login(
            &mut io,
            0,
            mysql_greeting("caching_sha2_password"),
            "fixture",
            "value",
            false
        ),
        Ok(true)
    ));
    for secure in [false, true] {
        let input = [
            mysql_packet(2, &[1, 4]),
            mysql_packet(4, &[0, 0, 0, 2, 0, 0, 0]),
        ]
        .concat();
        let (mut io, output) = peer(input);
        let result = mysql_login(
            &mut io,
            0,
            mysql_greeting("caching_sha2_password"),
            "fixture",
            "value",
            secure,
        );
        assert_eq!(matches!(result, Ok(true)), secure);
        assert_eq!(output.borrow().windows(6).any(|w| w == b"value\0"), secure);
    }
    let packet = mysql_greeting("mysql_native_password");
    for n in 0..packet.len() {
        assert!(mysql_handshake(&packet[..n]).is_none(), "truncated at {n}");
    }
}
fn pg_message(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut p = vec![tag];
    p.extend(((body.len() + 4) as u32).to_be_bytes());
    p.extend(body);
    p
}
fn pg_auth(kind: u32, extra: &[u8]) -> Vec<u8> {
    pg_message(b'R', &[kind.to_be_bytes().as_slice(), extra].concat())
}
#[test]
fn postgres_cleartext_md5_and_trust_are_distinct() {
    for kind in [3, 5] {
        let salt = if kind == 5 { vec![1, 2, 3, 4] } else { vec![] };
        let input = [pg_auth(kind, &salt), pg_auth(0, &[])].concat();
        let (mut io, _) = peer(input);
        assert!(matches!(
            postgres_login(&mut io, "fixture", "value", "client-nonce"),
            Ok(true)
        ));
        let input = [pg_auth(kind, &salt), pg_message(b'E', b"C28P01\0\0")].concat();
        let (mut io, _) = peer(input);
        assert!(matches!(
            postgres_login(&mut io, "fixture", "wrong", "client-nonce"),
            Err(AttemptError::Rejected)
        ));
    }
    for input in [
        pg_auth(0, &[]),
        pg_message(b'Z', b"I"),
        pg_auth(5, &[]),
        pg_auth(5, &[1, 2, 3]),
    ] {
        let (mut io, _) = peer(input);
        assert!(postgres_login(&mut io, "fixture", "value", "client-nonce").is_err());
    }
}
#[test]
fn postgres_scram_requires_nonce_and_verified_server_final() {
    let nonce = "rOprNGfwEbeRWgbNEkqO";
    let server_first =
        "r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096";
    let base = [
        pg_auth(10, b"SCRAM-SHA-256\0\0"),
        pg_auth(11, server_first.as_bytes()),
    ]
    .concat();
    for (final_reply, expected) in [
        ("v=6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=", true),
        ("v=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", false),
        ("e=invalid-proof", false),
    ] {
        let input = [
            base.clone(),
            pg_auth(12, final_reply.as_bytes()),
            pg_auth(0, &[]),
        ]
        .concat();
        let (mut io, _) = peer(input);
        assert_eq!(
            matches!(postgres_login(&mut io, "user", "pencil", nonce), Ok(true)),
            expected
        );
    }
    for input in [
        [base.clone(), pg_auth(0, &[])].concat(),
        [
            pg_auth(10, b"SCRAM-SHA-256\0\0"),
            pg_auth(11, b"r=unrelated,s=YWJj,i=4096"),
        ]
        .concat(),
    ] {
        let (mut io, _) = peer(input);
        assert!(postgres_login(&mut io, "user", "pencil", nonce).is_err());
    }
}
#[test]
fn mssql_login_requires_complete_loginack_and_no_done_error() {
    let loginack = [0xad, 10, 0, 1, 0x74, 0, 0, 4, 0, 16, 0, 0, 0];
    let completed = [
        loginack.as_slice(),
        &[0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    ]
    .concat();
    assert_eq!(classify_mssql(&completed), "ok");
    assert_eq!(classify_mssql(&loginack), "error");
    let denied = [
        0xaa, 14, 0, 0x18, 0x48, 0, 0, 1, 14, 0, 0, 0, 0, 0, 0, 0, 0, 0xfd, 2, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0,
    ];
    assert_eq!(classify_mssql(&denied), "denied");
    for payload in [
        vec![0xad, 0, 0],
        vec![0xad, 10, 0, 1],
        vec![0xfd],
        [
            loginack.as_slice(),
            &[0xfd, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        ]
        .concat(),
    ] {
        assert_eq!(classify_mssql(&payload), "error");
    }
}
#[test]
fn mqtt_connack_requires_exact_size_flags_and_status() {
    for (input, expected) in [
        (vec![0x20, 2, 0, 0], Some(true)),
        (vec![0x20, 2, 0, 4], Some(false)),
        (vec![0x20, 2, 0, 5], Some(false)),
        (vec![0x20, 0, 0, 0], None),
        (vec![0x20, 2, 1, 0], None),
        (vec![0x20, 2, 0], None),
        (vec![0x20, 2, 0, 3], None),
    ] {
        let (mut io, output) = peer(input);
        let result = mqtt_login(&mut io, "fixture", "value");
        match expected {
            Some(true) => {
                assert!(matches!(result, Ok(true)));
                assert!(output.borrow().ends_with(&[0xe0, 0]));
            }
            Some(false) => assert!(matches!(result, Err(AttemptError::Rejected))),
            _ => assert!(result.is_err()),
        }
    }
}
#[test]
fn vnc_all_supported_versions_success_denial_and_anonymous() {
    for version in [b"RFB 003.003\n", b"RFB 003.007\n", b"RFB 003.008\n"] {
        for success in [false, true] {
            let mut input = version.to_vec();
            input.extend(if version == b"RFB 003.003\n" {
                vec![0, 0, 0, 2]
            } else {
                vec![1, 2]
            });
            input.extend(0u8..16);
            input.extend((if success { 0u32 } else { 1u32 }).to_be_bytes());
            let (mut io, output) = peer(input);
            let result = vnc_login(&mut io, "fixture");
            assert_eq!(matches!(result, Ok(true)), success);
            assert_eq!(
                output.borrow().len(),
                if version == b"RFB 003.003\n" { 28 } else { 29 }
            );
        }
        let mut input = version.to_vec();
        input.extend(if version == b"RFB 003.003\n" {
            vec![0, 0, 0, 1]
        } else {
            vec![1, 1]
        });
        let (mut io, _) = peer(input);
        assert!(matches!(
            vnc_login(&mut io, "fixture"),
            Err(AttemptError::Message(_))
        ));
    }
}
fn smb_reply(command: u16, id: u64, status: u32, session: u64, body: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 64];
    packet[..4].copy_from_slice(b"\xfeSMB");
    packet[4..6].copy_from_slice(&64u16.to_le_bytes());
    packet[8..12].copy_from_slice(&status.to_le_bytes());
    packet[12..14].copy_from_slice(&command.to_le_bytes());
    packet[16] = 1;
    packet[24..32].copy_from_slice(&id.to_le_bytes());
    packet[40..48].copy_from_slice(&session.to_le_bytes());
    packet.extend(body);
    netbios(&packet)
}
fn smb_transcript(flags: u16, status: u32, port: u16) -> Vec<u8> {
    let mut negotiate = vec![0; 64];
    negotiate[..2].copy_from_slice(&65u16.to_le_bytes());
    negotiate[4..6].copy_from_slice(&0x0210u16.to_le_bytes());
    let mut token = b"NTLMSSP\0".to_vec();
    token.extend(2u32.to_le_bytes());
    token.resize(48, 0);
    token[20..24].copy_from_slice(&0x00888205u32.to_le_bytes());
    token[24..32].copy_from_slice(b"12345678");
    token[40..42].copy_from_slice(&4u16.to_le_bytes());
    token[42..44].copy_from_slice(&4u16.to_le_bytes());
    token[44..48].copy_from_slice(&48u32.to_le_bytes());
    token.extend([0; 4]);
    let mut challenge = vec![9, 0, 0, 0, 72, 0];
    challenge.extend((token.len() as u16).to_le_bytes());
    challenge.extend(token);
    let mut accepted = vec![9, 0];
    accepted.extend(flags.to_le_bytes());
    accepted.extend([0; 4]);
    let mut input = if port == 139 {
        vec![0x82, 0, 0, 0]
    } else {
        vec![]
    };
    input.extend(smb_reply(0, 0, 0, 0, &negotiate));
    input.extend(smb_reply(1, 1, 0xc0000016, 42, &challenge));
    input.extend(smb_reply(1, 2, status, 42, &accepted));
    input
}
#[test]
fn smb_checks_authentication_guest_null_and_response_correlation() {
    for port in [139, 445] {
        let (mut io, output) = peer(smb_transcript(0, 0, port));
        assert!(matches!(
            smb_login(&mut io, port, "fixture", "value", "LAB"),
            Ok(true)
        ));
        assert!(output.borrow().windows(8).any(|w| w == b"NTLMSSP\0"));
        for flags in [1, 2, 3] {
            let (mut io, _) = peer(smb_transcript(flags, 0, port));
            assert!(smb_login(&mut io, port, "fixture", "value", "LAB").is_err());
        }
        let (mut io, _) = peer(smb_transcript(0, 0xc000006d, port));
        assert!(matches!(
            smb_login(&mut io, port, "fixture", "wrong", "LAB"),
            Err(AttemptError::Rejected)
        ));
    }
    let mut packet = smb_reply(1, 2, 0, 42, &[9, 0, 0, 0, 0, 0, 0, 0])[4..].to_vec();
    assert!(smb_response(&packet, 1, 2, Some(42)).is_ok());
    packet[24] = 3;
    assert!(smb_response(&packet, 1, 2, Some(42)).is_err());
    packet[24] = 2;
    packet[0] = 0;
    assert!(smb_response(&packet, 1, 2, Some(42)).is_err());
}
fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    assert!(body.len() < 128);
    [vec![tag, body.len() as u8], body.to_vec()].concat()
}
fn snmp_reply(community: &str, id: u8, error: u8) -> Vec<u8> {
    let binding = tlv(
        0x30,
        &[vec![6, 8, 43, 6, 1, 2, 1, 1, 1, 0], tlv(4, b"fixture")].concat(),
    );
    let pdu = tlv(
        0xa2,
        &[vec![2, 1, id, 2, 1, error, 2, 1, 0], tlv(0x30, &binding)].concat(),
    );
    tlv(
        0x30,
        &[vec![2, 1, 1], tlv(4, community.as_bytes()), pdu].concat(),
    )
}
#[test]
fn snmp_checks_community_request_version_error_and_ber_bounds() {
    let packet = snmp_reply("fixture-community", 7, 0);
    let mut wrong_oid = packet.clone();
    let offset = wrong_oid
        .windows(10)
        .position(|bytes| bytes == [6, 8, 43, 6, 1, 2, 1, 1, 1, 0])
        .unwrap();
    wrong_oid[offset + 9] = 1;
    assert!(!snmp_response(&wrong_oid, 7, "fixture-community"));
    assert!(snmp_response(&packet, 7, "fixture-community"));
    assert!(!snmp_response(&packet, 8, "fixture-community"));
    assert!(!snmp_response(&packet, 7, "other-community"));
    assert!(!snmp_response(
        &snmp_reply("fixture-community", 7, 1),
        7,
        "fixture-community"
    ));
    for n in 0..packet.len() {
        assert!(!snmp_response(&packet[..n], 7, "fixture-community"));
    }
    for malformed in [
        vec![0x30, 0x80],
        vec![0x30, 0xff],
        vec![0x30, 0x88, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
    ] {
        assert!(ber_read(&malformed, 0).is_none());
    }
}
#[test]
fn malformed_binary_packets_do_not_panic() {
    for length in 0..128 {
        for byte in [0, 1, 0x7f, 0x80, 0xad, 0xff] {
            let input = vec![byte; length];
            let _ = mysql_handshake(&input);
            let _ = classify_mssql(&input);
            let _ = parse_ntlm_challenge(&input);
            let _ = snmp_response(&input, 7, "fixture");
            let _ = ber_read(&input, 0);
        }
    }
}
#[test]
fn credential_attempt_boundary_rejects_invalid_inputs_and_plain_smtp() {
    for request in [
        serde_json::json!({"protocol":"smtp","host":"fixture.invalid","port":25}),
        serde_json::json!({"protocol":"ssh","host":"-oProxyCommand=anything","port":22}),
        serde_json::json!({"protocol":"ftp","host":"fixture.invalid","port":0}),
        serde_json::json!({"protocol":"ftp","host":"fixture.invalid","port":21,"password":"x\r\nNOOP"}),
    ] {
        assert!(perform(&request).is_err());
    }
}
#[test]
fn child_process_deadlines_reap_children_and_bound_output() {
    let child = Command::new("sh")
        .args(["-c", "printf fixture"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (output, timed_out) = run_bounded(child, 2).unwrap();
    assert!(output.status.success());
    assert!(!timed_out);
    assert_eq!(output.stdout, b"fixture");
    let child = Command::new("sleep").arg("2").spawn().unwrap();
    let (output, timed_out) = run_bounded(child, 0).unwrap();
    assert!(timed_out);
    assert!(!output.status.success());
    let child = Command::new("sh")
        .args(["-c", "head -c 131072 /dev/zero"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (output, timed_out) = run_bounded(child, 2).unwrap();
    assert!(!timed_out);
    assert_eq!(output.stdout.len(), 65536);
}
#[test]
fn anonymous_mqtt_is_not_a_credential_match_and_controls_are_bounded() {
    let mut calls = 0;
    let result = mqtt_authenticate(
        |credentials| {
            calls += 1;
            assert!(credentials.is_none());
            Ok(true)
        },
        "fixture",
        "value",
    );
    assert!(result.is_err());
    assert_eq!(calls, 1);
    let mut calls = 0;
    let result = mqtt_authenticate(
        |credentials| {
            calls += 1;
            if calls == 1 {
                assert!(credentials.is_none());
                Err(AttemptError::Rejected)
            } else {
                assert_eq!(credentials, Some(("fixture", "value")));
                Ok(true)
            }
        },
        "fixture",
        "value",
    );
    assert!(matches!(result, Ok(true)));
    assert_eq!(calls, 2);
    let (mut io, output) = peer([0x20, 2, 0, 4]);
    assert!(matches!(
        mqtt_exchange(&mut io, &mqtt_packet(None).unwrap()),
        Err(AttemptError::Rejected)
    ));
    let bytes = output.borrow();
    assert_eq!(bytes[9], 2);
    assert!(bytes.windows(5).any(|w| w == b"cumo-"));
}
#[test]
fn http_basic_requires_challenge_and_conclusive_authenticated_status() {
    for status in [200, 204, 401, 403, 429, 500] {
        let mut calls = 0;
        let result = http_authenticate("fixture", "value", |token| {
            calls += 1;
            if calls == 1 {
                assert!(token.is_none());
                Ok((401, "Basic realm=\"fixture\"".into()))
            } else {
                assert_eq!(token, Some("Zml4dHVyZTp2YWx1ZQ=="));
                Ok((status, String::new()))
            }
        });
        assert_eq!(matches!(result, Ok(true)), (200..300).contains(&status));
        if matches!(status, 429 | 500) {
            assert!(matches!(result, Err(AttemptError::Message(_))));
        }
        assert_eq!(calls, 2);
    }
    let mut calls = 0;
    assert!(
        http_authenticate("fixture", "value", |_| {
            calls += 1;
            Ok((200, String::new()))
        })
        .is_err()
    );
    assert_eq!(calls, 1);
}
#[test]
fn ftp_multiline_and_smtp_plain_continuation_are_supported() {
    let (mut io, _) = peer(b"220-Welcome\r\nplain banner line\r\n220 Ready\r\n".as_slice());
    assert!(ftp_read(&mut io).unwrap().ends_with("220 Ready\r\n"));
    let (mut io, output) = peer(b"334 Continue\r\n235 Accepted\r\n".as_slice());
    assert!(matches!(smtp_plain(&mut io, "fixture", "value"), Ok(true)));
    assert_eq!(output.borrow().iter().filter(|b| **b == b'\n').count(), 2);
}
#[test]
fn external_helpers_require_password_or_nla_proof_not_exit_status_alone() {
    let expected = "fixture@fixture.invalid's password: ";
    assert!(askpass_allowed(expected, expected));
    for prompt in [
        "Enter new password: ",
        "Retype new password: ",
        "Current password: ",
        "other@fixture.invalid's password: ",
    ] {
        assert!(!askpass_allowed(prompt, expected));
    }
    assert!(ssh_password_verified(
        "Authenticated to fixture.invalid ([192.0.2.1]:22) using \"password\".\n",
        "fixture.invalid"
    ));
    for log in [
        "Authenticated to fixture.invalid ([192.0.2.1]:22) using \"none\".",
        "Authenticated using \"password\" with partial success.",
        "debug1: Remote: Authenticated to fixture.invalid ([192.0.2.1]:22) using \"password\".",
        "Authenticated to other.invalid ([192.0.2.1]:22) using \"password\".",
    ] {
        assert!(!ssh_password_verified(log, "fixture.invalid"));
    }
    assert!(matches!(
        rdp_result(true, "Authentication only, exit status 0", false),
        Ok(true)
    ));
    assert!(rdp_result(true, "", false).is_err());
    assert!(rdp_result(false, "Authentication only, exit status 0", false).is_err());
    assert!(matches!(
        rdp_result(false, "ERRCONNECT_LOGON_FAILURE", false),
        Err(AttemptError::Rejected)
    ));
    assert!(rdp_result(false, "", true).is_err());
    for error in [
        TlsError::Certificate,
        TlsError::Handshake,
        TlsError::Io(io::Error::from(io::ErrorKind::UnexpectedEof)),
    ] {
        assert!(matches!(
            tls_map(error, "Certificate rejected", "Handshake failed"),
            AttemptError::Message(_) | AttemptError::Generic
        ));
    }
}
#[test]
fn mssql_negotiates_full_tls_and_rejects_invalid_prelogin_lengths() {
    let request = mssql_prelogin();
    assert_eq!(request[0], 0x12);
    assert_eq!(tds_encryption(&request[8..]), Some(1));
    for mode in [0, 1, 2, 3, 255] {
        let response = [1, 0, 6, 0, 1, 0xff, mode];
        assert_eq!(mssql_require_tls(&response).is_ok(), matches!(mode, 1 | 3));
    }
    for input in [
        vec![1, 0, 5, 0, 0],
        vec![1, 0, 255, 0, 1],
        vec![0xff],
        vec![],
    ] {
        assert!(mssql_require_tls(&input).is_err());
    }
    let (mut io, _) = peer(tds_packet(0x12, &[0; 8]));
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let control = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (_peer, _) = listener.accept().unwrap();
    let mut active = || true;
    let mut channel = crate::native_audit_io::Stream::new(
        &mut io,
        &control,
        Instant::now() + Duration::from_secs(1),
        &mut active,
    );
    assert!(crate::native_mssql_session::message(&mut channel, &mut 32768).is_err());
}
#[test]
fn mysql_sequence_and_postgres_error_redaction_are_enforced() {
    let (mut io, _) = peer(mysql_packet(99, &[0, 0, 0, 2, 0, 0, 0]));
    assert!(
        mysql_login(
            &mut io,
            0,
            mysql_greeting("mysql_native_password"),
            "fixture",
            "value",
            false
        )
        .is_err()
    );
    assert!(postgres_sqlstate(b"Cfixture-value\0\0").is_empty());
    let (mut io, _) = peer(pg_message(b'E', b"Cfixture-value\0\0"));
    let result = postgres_login(&mut io, "fixture", "value", "nonce");
    assert!(!format!("{result:?}").contains("fixture-value"));
    let (mut io, _) = peer(pg_auth(10, b"SCRAM-SHA-256\0\0"));
    assert!(matches!(
        postgres_login(&mut io, "fixture", "\u{00e9}", "nonce"),
        Err(AttemptError::Message(_))
    ));
}

#[test]
fn mssql_preserves_unicode_identity_and_rejects_overlong_names_before_connecting() {
    let username = "é".repeat(65);
    let packet = mssql_login_packet(&username, "", "fixture.invalid");
    let offset = u16::from_le_bytes([packet[40], packet[41]]) as usize;
    let count = u16::from_le_bytes([packet[42], packet[43]]) as usize;
    assert_eq!(count, 65);
    let decoded = String::from_utf16(
        &packet[offset..offset + count * 2]
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>(),
    )
    .unwrap();
    assert_eq!(decoded, username);
    let request = serde_json::json!({"protocol":"mssql","host":"127.0.0.1","port":1,
        "username":"a".repeat(129),"password":""});
    assert!(perform(&request).unwrap_err().contains("LOGIN7 bound"));
    for body in [
        vec![1, 0, 0, 0, 1, 0xff, 1],                     // Table overlap.
        vec![1, 0, 6, 0, 1, 0, 1],                        // No terminator.
        vec![1, 0, 11, 0, 1, 1, 0, 12, 0, 1, 0xff, 1, 1], // Duplicate encryption.
        vec![1, 0, 11, 0, 1, 0, 0, 11, 0, 1, 0xff, 1],    // Overlapping values.
    ] {
        assert!(mssql_require_tls(&body).is_err());
    }
}
