// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

// Independent RFC 4120 fixture encoder/reader, separate from production DER helpers.
fn fixture(tag: u8, bytes: &[u8]) -> Vec<u8> {
    let mut result = vec![tag];
    match bytes.len() {
        0..=127 => result.push(bytes.len() as u8),
        128..=255 => result.extend([0x81, bytes.len() as u8]),
        _ => {
            result.push(0x82);
            result.extend((bytes.len() as u16).to_be_bytes());
        }
    }
    result.extend(bytes);
    result
}
fn fctx(index: u8, bytes: Vec<u8>) -> Vec<u8> {
    fixture(0xa0 + index, &bytes)
}
fn fint(value: u8) -> Vec<u8> {
    fixture(2, &[value])
}
fn fstr(value: &str) -> Vec<u8> {
    fixture(0x1b, value.as_bytes())
}
fn fname(kind: u8, parts: &[&str]) -> Vec<u8> {
    fixture(
        0x30,
        &[
            fctx(0, fint(kind)),
            fctx(
                1,
                fixture(
                    0x30,
                    &parts.iter().flat_map(|name| fstr(name)).collect::<Vec<_>>(),
                ),
            ),
        ]
        .concat(),
    )
}
fn error_fields(user: &str, realm: &str, code: u8) -> Vec<Vec<u8>> {
    vec![
        fctx(0, fint(5)),
        fctx(1, fint(30)),
        fctx(4, fixture(0x18, b"20261027123045Z")),
        fctx(5, fixture(2, &[1, 2, 3])),
        fctx(6, fint(code)),
        fctx(7, fstr(realm)),
        fctx(8, fname(1, &[user])),
        fctx(9, fstr(realm)),
        fctx(10, fname(2, &["krbtgt", realm])),
        fctx(11, fstr("PRIVATE_SERVER_ERROR")),
        fctx(12, fixture(4, b"PRIVATE_HINTS")),
    ]
}
fn ferror(user: &str, realm: &str, code: u8) -> Vec<u8> {
    fixture(
        0x7e,
        &fixture(0x30, &error_fields(user, realm, code).concat()),
    )
}
fn encrypted_fixture() -> Vec<u8> {
    fixture(
        0x30,
        &[
            fctx(0, fint(18)),
            fctx(1, fint(1)),
            fctx(2, fixture(4, b"PRIVATE_CIPHERTEXT_MATERIAL")),
        ]
        .concat(),
    )
}
fn fasrep(user: &str, realm: &str) -> Vec<u8> {
    let ticket = fixture(
        0x61,
        &fixture(
            0x30,
            &[
                fctx(0, fint(5)),
                fctx(1, fstr(realm)),
                fctx(2, fname(2, &["krbtgt", realm])),
                fctx(3, encrypted_fixture()),
            ]
            .concat(),
        ),
    );
    fixture(
        0x6b,
        &fixture(
            0x30,
            &[
                fctx(0, fint(5)),
                fctx(1, fint(11)),
                fctx(3, fstr(realm)),
                fctx(4, fname(1, &[user])),
                fctx(5, ticket),
                fctx(6, encrypted_fixture()),
            ]
            .concat(),
        ),
    )
}
fn ftake<'a>(bytes: &mut &'a [u8], expected: u8) -> &'a [u8] {
    assert_eq!(bytes[0], expected);
    let first = bytes[1];
    let (header, size) = match first {
        0..=127 => (2, usize::from(first)),
        0x81 => (3, usize::from(bytes[2])),
        0x82 => (4, usize::from(u16::from_be_bytes([bytes[2], bytes[3]]))),
        _ => panic!("invalid fixture TLV"),
    };
    let value = &bytes[header..header + size];
    *bytes = &bytes[header + size..];
    value
}
fn fonly(bytes: &[u8], expected: u8) -> &[u8] {
    let mut rest = bytes;
    let value = ftake(&mut rest, expected);
    assert!(rest.is_empty());
    value
}
fn read_name(bytes: &[u8], kind: u8) -> Vec<String> {
    let mut principal = fonly(bytes, 0x30);
    assert_eq!(fonly(ftake(&mut principal, 0xa0), 2), [kind]);
    let mut names = fonly(ftake(&mut principal, 0xa1), 0x30);
    assert!(principal.is_empty());
    let mut parts = Vec::new();
    while !names.is_empty() {
        parts.push(
            std::str::from_utf8(ftake(&mut names, 0x1b))
                .unwrap()
                .to_string(),
        );
    }
    parts
}
#[derive(Clone)]
struct Request {
    user: String,
    realm: String,
    nonce: Vec<u8>,
    till: String,
}
fn decode_request(bytes: &[u8]) -> Request {
    let mut request = fonly(fonly(bytes, 0x6a), 0x30);
    assert_eq!(fonly(ftake(&mut request, 0xa1), 2), [5]);
    assert_eq!(fonly(ftake(&mut request, 0xa2), 2), [10]);
    // The next tag is the body, proving preauthentication data is absent.
    let mut body = fonly(ftake(&mut request, 0xa4), 0x30);
    assert!(request.is_empty());
    assert_eq!(fonly(ftake(&mut body, 0xa0), 3), [0, 0, 0, 0, 0]);
    let names = read_name(ftake(&mut body, 0xa1), 1);
    assert_eq!(names.len(), 1);
    let realm = std::str::from_utf8(fonly(ftake(&mut body, 0xa2), 0x1b))
        .unwrap()
        .to_string();
    assert_eq!(read_name(ftake(&mut body, 0xa3), 2), ["krbtgt", &realm]);
    let till = std::str::from_utf8(fonly(ftake(&mut body, 0xa5), 0x18))
        .unwrap()
        .to_string();
    assert_eq!(till.len(), 15);
    assert!(till.ends_with('Z'));
    assert!(till[..14].bytes().all(|b| b.is_ascii_digit()));
    let nonce = fonly(ftake(&mut body, 0xa7), 2).to_vec();
    assert!(!nonce.is_empty() && nonce.len() <= 5);
    assert_eq!(fonly(ftake(&mut body, 0xa8), 0x30), [2, 1, 18, 2, 1, 17]);
    assert!(body.is_empty());
    Request {
        user: names[0].clone(),
        realm,
        nonce,
        till,
    }
}
struct Server {
    address: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<Mutex<Vec<Request>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    fn new(respond: impl Fn(&Request) -> (Vec<u8>, Option<u32>) + Send + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let thread = std::thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut length = [0; 4];
                if stream.read_exact(&mut length).is_err() {
                    continue;
                }
                let length = u32::from_be_bytes(length) as usize;
                assert!(length <= 1024);
                let mut body = vec![0; length];
                stream.read_exact(&mut body).unwrap();
                let request = decode_request(&body);
                let (response, declared) = respond(&request);
                seen.lock().unwrap().push(request);
                let _ = stream.write_all(&declared.unwrap_or(response.len() as u32).to_be_bytes());
                let _ = stream.write_all(&response);
            }
        });
        Self {
            address,
            stop,
            requests,
            thread: Some(thread),
        }
    }
    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            address: self.address,
            host: "never-resolve.invalid",
            interface: "",
            tls: false,
        }
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}
fn positive(request: &Request) -> (Vec<u8>, Option<u32>) {
    let response = match request.user.as_str() {
        "required" => ferror(&request.user, &request.realm, 25),
        "revoked" => ferror(&request.user, &request.realm, 18),
        "issued" => fasrep(&request.user, &request.realm),
        "policy" => ferror(&request.user, &request.realm, 12),
        _ => ferror(&request.user, &request.realm, 6),
    };
    (response, None)
}
fn candidates() -> Vec<String> {
    ["required", "revoked", "issued", "unknown", "policy"]
        .map(str::to_string)
        .to_vec()
}
#[test]
fn genuine_tcp_as_exchanges_compare_controls_and_discard_secret_bearing_contents() {
    let server = Server::new(positive);
    let rows = run(
        server.endpoint(),
        "EXAMPLE.TEST",
        &candidates(),
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.status, "risk_indicator");
    assert!(row.details["Qualified comparison"][0].starts_with("3 candidates"));
    let report = serde_json::to_string(&rows).unwrap();
    assert!(!report.contains("PRIVATE_"));
    assert!(!report.contains("cumo_absent_"));
    let requests = server.requests.lock().unwrap();
    assert_eq!(requests.len(), 7);
    assert!(requests[0].user.starts_with("cumo_absent_"));
    assert!(requests[6].user.starts_with("cumo_absent_"));
    assert_ne!(requests[0].user, requests[6].user);
    let nonces: BTreeSet<_> = requests.iter().map(|r| &r.nonce).collect();
    assert_eq!(nonces.len(), requests.len());
    assert!(
        requests
            .iter()
            .all(|r| r.realm == "EXAMPLE.TEST" && !report.contains(&r.till))
    );
}
#[test]
fn catchall_preauthentication_and_failed_final_control_do_not_imply_recognition() {
    for final_only in [false, true] {
        let controls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = controls.clone();
        let server = Server::new(move |request| {
            if request.user.starts_with("cumo_absent_") {
                let index = count.fetch_add(1, Ordering::SeqCst);
                if !final_only || index == 1 {
                    return (ferror(&request.user, &request.realm, 25), None);
                }
            }
            positive(request)
        });
        let rows = run(
            server.endpoint(),
            "EXAMPLE.TEST",
            &candidates(),
            Duration::from_secs(1),
            &mut || true,
        );
        assert_ne!(rows[0].status, "risk_indicator");
        if !final_only {
            assert_eq!(server.requests.lock().unwrap().len(), 1);
        }
    }
}
#[test]
fn candidate_unknown_and_other_errors_are_typed_without_existence_claims() {
    let server = Server::new(positive);
    let rows = run(
        server.endpoint(),
        "EXAMPLE.TEST",
        &["unknown".into(), "policy".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(rows[0].status, "observed");
    assert!(
        rows[0].details["Candidate KDC advertisements"][0].contains("client principal unknown")
    );
    assert!(rows[0].details["Candidate KDC advertisements"][1].contains("recognition unassessed"));
}
#[test]
fn strict_error_schema_rejects_duplicates_wrong_realm_principal_time_and_lengths() {
    for mode in 0..9 {
        let server = Server::new(move |request| {
            if request.user.starts_with("cumo_absent_") {
                return positive(request);
            }
            let mut fields = error_fields(&request.user, &request.realm, 25);
            match mode {
                0 => fields.insert(1, fields[0].clone()),
                1 => fields[7] = fctx(9, fstr("OTHER.TEST")),
                2 => fields[6] = fctx(8, fname(1, &["different"])),
                3 => fields[8] = fctx(10, fname(2, &["other", &request.realm])),
                4 => fields[2] = fctx(4, fixture(0x18, b"20260230123045Z")),
                5 => fields[3] = fctx(5, fixture(2, &[0x0f, 0x42, 0x40])),
                6 => fields[4] = fctx(6, fixture(2, &[0, 25])),
                7 => fields.push(fctx(13, fint(1))),
                8 => {
                    let mut bytes = ferror(&request.user, &request.realm, 25);
                    bytes.push(0);
                    return (bytes, None);
                }
                _ => unreachable!(),
            }
            (fixture(0x7e, &fixture(0x30, &fields.concat())), None)
        });
        let rows = run(
            server.endpoint(),
            "EXAMPLE.TEST",
            &["required".into()],
            Duration::from_secs(1),
            &mut || true,
        );
        assert_ne!(rows[0].status, "risk_indicator", "mode {mode}");
        assert!(
            rows[0].details.contains_key("Incomplete assessment"),
            "mode {mode}"
        );
        assert_eq!(server.requests.lock().unwrap().len(), 2);
    }
}
#[test]
fn absent_optional_client_echo_is_supported_but_asrep_wrong_client_is_rejected() {
    let server = Server::new(|request| {
        let fields: Vec<_> = error_fields(
            &request.user,
            &request.realm,
            if request.user == "required" { 25 } else { 6 },
        )
        .into_iter()
        .filter(|f| !matches!(f[0], 0xa7 | 0xa8))
        .collect();
        (fixture(0x7e, &fixture(0x30, &fields.concat())), None)
    });
    let rows = run(
        server.endpoint(),
        "EXAMPLE.TEST",
        &["required".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(rows[0].status, "risk_indicator");
    let server = Server::new(|request| {
        if request.user == "issued" {
            (fasrep("different", &request.realm), None)
        } else {
            positive(request)
        }
    });
    let rows = run(
        server.endpoint(),
        "EXAMPLE.TEST",
        &["issued".into()],
        Duration::from_secs(1),
        &mut || true,
    );
    assert_ne!(rows[0].status, "risk_indicator");
}
#[test]
fn tcp_zero_oversized_indefinite_and_truncated_frames_are_not_assessments() {
    for mode in 0..5 {
        let server = Server::new(move |request| {
            let response = ferror(&request.user, &request.realm, 6);
            match mode {
                0 => (vec![], Some(0)),
                1 => (vec![], Some(8193)),
                2 => (vec![0x7e, 0x80, 0, 0], None),
                3 => (response.clone(), Some(response.len() as u32 + 1)),
                4 => (vec![], Some(0x80000001)),
                _ => unreachable!(),
            }
        });
        let rows = run(
            server.endpoint(),
            "EXAMPLE.TEST",
            &["required".into()],
            Duration::from_secs(1),
            &mut || true,
        );
        assert_eq!(rows[0].status, "not_assessed", "mode {mode}");
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }
}
#[test]
fn explicit_input_cancellation_deadline_and_ten_request_cap_are_enforced() {
    let server = Server::new(positive);
    for (realm, users) in [
        ("", vec!["name".into()]),
        ("bad..realm", vec!["name".into()]),
        ("EXAMPLE.TEST", vec![]),
        ("EXAMPLE.TEST", vec!["bad/name".into()]),
        ("EXAMPLE.TEST", vec!["same".into(), "same".into()]),
        ("EXAMPLE.TEST", (0..9).map(|n| format!("user{n}")).collect()),
    ] {
        assert_eq!(
            run(
                server.endpoint(),
                realm,
                &users,
                Duration::from_secs(1),
                &mut || true
            )[0]
            .status,
            "not_assessed"
        );
    }
    assert_eq!(
        run(
            server.endpoint(),
            "EXAMPLE.TEST",
            &["required".into()],
            Duration::from_secs(1),
            &mut || false
        )[0]
        .status,
        "not_assessed"
    );
    assert_eq!(
        run(
            server.endpoint(),
            "EXAMPLE.TEST",
            &["required".into()],
            Duration::ZERO,
            &mut || true
        )[0]
        .status,
        "not_assessed"
    );
    assert!(server.requests.lock().unwrap().is_empty());
    let users: Vec<_> = (0..8).map(|n| format!("user{n}")).collect();
    let rows = run(
        server.endpoint(),
        "EXAMPLE.TEST",
        &users,
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(server.requests.lock().unwrap().len(), REQUEST_LIMIT);
}
#[test]
fn request_and_aggregate_byte_budgets_stop_before_connecting() {
    let server = Server::new(positive);
    let mut active = || true;
    let mut probes = Probes {
        endpoint: server.endpoint(),
        deadline: Instant::now() + Duration::from_secs(1),
        realm: "EXAMPLE.TEST",
        till: "20261027123045Z".into(),
        requests: REQUEST_LIMIT,
        remaining: TOTAL_LIMIT,
        nonces: BTreeSet::new(),
        active: &mut active,
    };
    assert!(matches!(probes.exchange("required"), Err(Error::ByteLimit)));
    probes.requests = 0;
    probes.remaining = 0;
    assert!(matches!(probes.exchange("required"), Err(Error::ByteLimit)));
    assert!(server.requests.lock().unwrap().is_empty());
}

#[test]
fn real_wire_aggregate_budget_prevents_unbounded_response_retention() {
    let server = Server::new(|request| {
        let mut fields = error_fields(&request.user, &request.realm, 6);
        fields[9] = fctx(11, fstr(&"x".repeat(2048)));
        fields[10] = fctx(12, fixture(4, &vec![0x55; 4096]));
        (fixture(0x7e, &fixture(0x30, &fields.concat())), None)
    });
    let users: Vec<_> = (0..8).map(|n| format!("user{n}")).collect();
    let rows = run(
        server.endpoint(),
        "EXAMPLE.TEST",
        &users,
        Duration::from_secs(1),
        &mut || true,
    );
    assert_ne!(rows[0].status, "risk_indicator");
    assert!(rows[0].details.contains_key("Incomplete assessment"));
    assert!(crate::protocol_checks::validate(&rows));
    assert!(server.requests.lock().unwrap().len() <= REQUEST_LIMIT);
}
#[test]
fn in_flight_tcp_read_checks_cancellation_without_waiting_for_full_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let received = Arc::new(AtomicBool::new(false));
    let signal = received.clone();
    let thread = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut length = [0; 4];
        socket.read_exact(&mut length).unwrap();
        let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
        socket.read_exact(&mut bytes).unwrap();
        decode_request(&bytes);
        signal.store(true, Ordering::SeqCst);
        let mut byte = [0];
        assert_eq!(socket.read(&mut byte).unwrap(), 0);
    });
    let endpoint = Endpoint {
        address,
        host: "never-resolve.invalid",
        interface: "",
        tls: false,
    };
    let start = Instant::now();
    let rows = run(
        endpoint,
        "EXAMPLE.TEST",
        &["required".into()],
        Duration::from_secs(1),
        &mut || !received.load(Ordering::SeqCst),
    );
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].details["Incomplete assessment"][0].contains("cancel"));
    assert!(start.elapsed() < Duration::from_millis(500));
    assert!(crate::protocol_checks::validate(&rows));
    thread.join().unwrap();
}
#[test]
fn direct_runtime_rows_are_valid_and_survive_storage_on_all_entry_paths() {
    let server = Server::new(positive);
    for realm in ["EXAMPLE.TEST", "invalid realm"] {
        let mut rows = run(
            server.endpoint(),
            realm,
            &["required".into()],
            Duration::from_secs(1),
            &mut || true,
        );
        assert!(crate::protocol_checks::validate(&rows));
        let status = rows[0].status.clone();
        crate::protocol_checks::bound(&mut rows);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, "native-krb5-enum-users");
        assert_eq!(rows[0].status, status);
    }
}

#[test]
fn asrep_client_encryption_must_match_offer_while_ticket_encryption_is_independent() {
    for (unsupported_outer, etype) in [(true, 1u8), (true, 23), (true, 99), (false, 23)] {
        let server = Server::new(move |request| {
            if request.user != "issued" {
                return positive(request);
            }
            let mut reply = fasrep(&request.user, &request.realm);
            let positions: Vec<_> = reply
                .windows(5)
                .enumerate()
                .filter_map(|(at, bytes)| (bytes == [0xa0, 3, 2, 1, 18]).then_some(at))
                .collect();
            assert_eq!(positions.len(), 2);
            let position = if unsupported_outer {
                positions[1]
            } else {
                positions[0]
            };
            reply[position + 4] = etype;
            (reply, None)
        });
        let rows = run(
            server.endpoint(),
            "EXAMPLE.TEST",
            &["issued".into()],
            Duration::from_secs(1),
            &mut || true,
        );
        if unsupported_outer {
            assert_ne!(rows[0].status, "risk_indicator");
            assert!(!rows[0].details.contains_key("Qualified comparison"));
        } else {
            assert_eq!(rows[0].status, "risk_indicator");
        }
        assert!(crate::protocol_checks::validate(&rows));
    }
}
