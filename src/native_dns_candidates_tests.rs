// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::TcpListener,
};
fn encoded(name: &Name) -> Vec<u8> {
    let mut out = vec![];
    for label in name {
        out.push(label.len() as u8);
        out.extend(label);
    }
    out.push(0);
    out
}
fn record(name: &Name, kind: u16, data: &[u8]) -> Vec<u8> {
    let mut out = encoded(name);
    out.extend(kind.to_be_bytes());
    out.extend([0, 1, 0, 0, 0, 30]);
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}
fn request(socket: &mut std::net::TcpStream) -> (Vec<u8>, Name, u16) {
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut size = [0; 2];
    socket.read_exact(&mut size).unwrap();
    let mut bytes = vec![0; u16::from_be_bytes(size) as usize];
    socket.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes[2..4], &[0, 0]);
    assert_eq!(&bytes[4..6], &[0, 1]);
    let mut at = 12;
    let name = crate::native_dnssd::name(&bytes, &mut at).unwrap();
    let kind = u16::from_be_bytes(bytes[at..at + 2].try_into().unwrap());
    assert_eq!(&bytes[at + 2..], &[0, 1]);
    (bytes, name, kind)
}
fn response(request: &[u8], answers: &[Vec<u8>], code: u8) -> Vec<u8> {
    let mut out = request.to_vec();
    out[2] = 0x84;
    out[3] = code;
    out[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
    for answer in answers {
        out.extend(answer);
    }
    out
}
fn send(socket: &mut std::net::TcpStream, reply: &[u8]) {
    socket
        .write_all(&(reply.len() as u16).to_be_bytes())
        .unwrap();
    socket.write_all(reply).unwrap();
}
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
#[test]
fn explicit_candidates_and_ipv6_scopes_are_strictly_bounded() {
    for candidates in [vec!["www".into()], vec!["api.dev".into(), "www".into()]] {
        assert!(validate_candidates("example.test", &candidates).is_ok());
    }
    for candidate in [
        "", "-a", "a-", "*.dev", "www.", "a..b", "../a", "a/b", "a\r\n", "é",
    ] {
        assert!(
            validate_candidates("example.test", &[candidate.into()]).is_err(),
            "{candidate}"
        );
    }
    assert!(validate_candidates("", &["www".into()]).is_err());
    assert!(validate_candidates("example.test", &["WWW".into(), "www".into()]).is_err());
    assert!(validate_candidates("example.test", &vec!["www".into(); 17]).is_err());
    for scope in [
        "2001:db8::1",
        "2001:db8::/124",
        "2001:db8::/125",
        "2001:db8::/128",
        "",
    ] {
        assert!(validate_ipv6_scope(scope).is_ok(), "{scope}");
    }
    for scope in [
        "2001:db8::/123",
        "2001:db8::1/124",
        "2001:db8::/129",
        "2001:db8::/0",
        "ff00::/124",
        "::",
        "127.0.0.1",
        "example.test",
        "2001:db8::/124/128",
    ] {
        assert!(validate_ipv6_scope(scope).is_err(), "{scope}");
    }
    assert_eq!(ipv6_addresses("2001:db8::/124").unwrap().len(), 16);
    assert_eq!(
        ipv6_addresses("2001:db8::f").unwrap(),
        vec!["2001:db8::f".parse::<Ipv6Addr>().unwrap()]
    );
    let reverse = reverse_name("2001:db8::f".parse().unwrap());
    assert_eq!(reverse.len(), 34);
    assert_eq!(reverse[0], b"f");
    assert_eq!(reverse[31], b"2");
}
#[test]
fn candidate_queries_match_explicit_parents_and_preserve_wildcard_ambiguity() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut controls = BTreeSet::new();
        for index in 0..12 {
            let (mut socket, _) = listener.accept().unwrap();
            let (bytes, name, kind) = request(&mut socket);
            let parent = if index < 4 {
                owner("dev.example.test")
            } else if index < 8 {
                owner("example.test")
            } else if index < 10 {
                owner("dev.example.test")
            } else {
                owner("example.test")
            };
            assert_eq!(&name[1..], &parent);
            assert_eq!(
                kind,
                if index % 2 == 0 && index >= 8 || index % 4 < 2 && index < 8 {
                    1
                } else {
                    28
                }
            );
            if index < 8 {
                assert_eq!(name[0].len(), 24);
                assert!(name[0].iter().all(u8::is_ascii_hexdigit));
                controls.insert(name.clone());
            } else {
                assert_eq!(
                    name[0],
                    if index < 10 {
                        b"api".to_vec()
                    } else {
                        b"www".to_vec()
                    }
                );
            }
            let answers = if kind == 1 {
                vec![record(&name, 1, &[192, 0, 2, 7])]
            } else {
                vec![]
            };
            send(&mut socket, &response(&bytes, &answers, 0));
        }
        assert_eq!(controls.len(), 4);
    });
    let rows = run(
        endpoint(address),
        "example.test",
        &["api.dev".into(), "www".into()],
        "",
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Query coverage"][0].starts_with("4/4"));
    assert_eq!(rows[0].details["Candidate address advertisements"].len(), 2);
    assert!(
        rows[0].details["Candidate address advertisements"]
            .iter()
            .all(|line| line.contains("matches a wildcard control"))
    );
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn exact_ipv6_prefix_scope_collects_only_correlated_ptr_and_never_follows_names() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for offset in 0..16 {
            let (mut socket, _) = listener.accept().unwrap();
            let (bytes, name, kind) = request(&mut socket);
            assert_eq!(kind, 12);
            let ip = Ipv6Addr::from(u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap()) + offset);
            assert_eq!(name, reverse_name(ip));
            let answers = if offset == 2 {
                vec![
                    record(&name, 12, &encoded(&owner("advertisement.example.test"))),
                    record(
                        &owner("foreign.ip6.arpa"),
                        12,
                        &encoded(&owner("ignored.example.test")),
                    ),
                ]
            } else {
                vec![]
            };
            send(
                &mut socket,
                &response(&bytes, &answers, if offset == 2 { 0 } else { 3 }),
            );
        }
    });
    let rows = run(
        endpoint(address),
        "",
        &[],
        "2001:db8::/124",
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(
        rows[0].details["PTR advertisements"],
        vec!["2001:db8::2: advertisement.example.test"]
    );
    assert!(rows[0].details["Query coverage"][0].starts_with("16/16"));
    assert!(crate::protocol_checks::validate(&rows));
}
#[test]
fn wrong_transactions_questions_truncation_and_malformed_frames_never_establish_ptr_inventory() {
    for variant in 0..8 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let (bytes, name, _) = request(&mut socket);
            let mut reply = response(
                &bytes,
                &[record(&name, 12, &encoded(&owner("ptr.example.test")))],
                0,
            );
            match variant {
                0 => reply[0] ^= 1,
                1 => reply[13] = if reply[13] == b'a' { b'b' } else { b'a' },
                2 => reply[2] |= 2,
                3 => {
                    reply.pop();
                }
                4 => reply.push(0),
                5 => reply[6..8].copy_from_slice(&65u16.to_be_bytes()),
                6 => {
                    socket.write_all(&8193u16.to_be_bytes()).unwrap();
                    return;
                }
                _ => {
                    let end = reply.len();
                    reply[end - 1] = 0xc0;
                }
            }
            send(&mut socket, &reply);
        });
        let rows = run(
            endpoint(address),
            "",
            &[],
            "2001:db8::1",
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].status, "not_assessed", "variant {variant}");
        assert!(rows[0].details["PTR advertisements"].is_empty());
    }
}
#[test]
fn cancelled_invalid_and_disabled_scopes_never_contact_the_peer() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = endpoint(listener.local_addr().unwrap());
    assert!(run(endpoint, "", &[], "", Duration::from_secs(1), &mut || true).is_empty());
    assert!(
        run(
            endpoint,
            "example.test",
            &["www".into()],
            "2001:db8::/123",
            Duration::from_secs(1),
            &mut || true
        )
        .is_empty()
    );
    let rows = run(
        endpoint,
        "example.test",
        &["www".into()],
        "2001:db8::/124",
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.status == "not_assessed"));
    assert!(listener.accept().is_err());
}
#[test]
fn complete_negative_candidate_answers_are_observations_without_absence_claims() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for _ in 0..6 {
            let (mut socket, _) = listener.accept().unwrap();
            let (bytes, _, _) = request(&mut socket);
            send(&mut socket, &response(&bytes, &[], 3));
        }
    });
    let rows = run(
        endpoint(address),
        "example.test",
        &["missing".into()],
        "",
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Candidate address advertisements"].is_empty());
    assert!(rows[0].details["Query coverage"][0].starts_with("2/2"));
}

#[test]
fn maximal_multilabel_candidate_scope_is_capped_at_ninety_six_queries() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut controls = BTreeSet::new();
        for index in 0..96 {
            let (mut socket, _) = listener.accept().unwrap();
            let (bytes, name, kind) = request(&mut socket);
            assert!(matches!(kind, 1 | 28));
            assert_eq!(name.len(), 4);
            assert_eq!(&name[2..], &owner("example.test"));
            if index < 64 {
                assert_eq!(name[0].len(), 24);
                controls.insert(name.clone());
            } else {
                assert_eq!(name[0], b"www");
            }
            send(&mut socket, &response(&bytes, &[], 3));
        }
        assert_eq!(controls.len(), 32);
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let candidates = (0..16).map(|i| format!("www.p{i}")).collect::<Vec<_>>();
    let rows = run(
        endpoint(address),
        "example.test",
        &candidates,
        "",
        Duration::from_secs(3),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert!(rows[0].details["Query coverage"][0].starts_with("32/32"));
    assert_eq!(rows[0].details["Wildcard controls"].len(), 32);
}
#[test]
fn expired_budget_sends_no_queries_and_reports_no_inventory() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = endpoint(listener.local_addr().unwrap());
    let deadline = Instant::now() - Duration::from_secs(1);
    let forward = brute(
        endpoint,
        "example.test",
        &["www".into()],
        deadline,
        &mut || true,
    );
    let reverse = reverse(
        endpoint,
        &["2001:db8::1".parse().unwrap()],
        deadline,
        &mut || true,
    );
    assert_eq!(forward.status, "not_assessed");
    assert_eq!(reverse.status, "not_assessed");
    assert!(listener.accept().is_err());
}

#[test]
fn forward_queries_reject_wrong_question_and_malformed_addresses_and_filter_unrelated_records() {
    for variant in 0..6 {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            for index in 0..6 {
                let (mut socket, _) = listener.accept().unwrap();
                let (bytes, name, kind) = request(&mut socket);
                if index < 4 {
                    send(&mut socket, &response(&bytes, &[], 3));
                    continue;
                }
                let data = if kind == 1 {
                    vec![192, 0, 2, 5]
                } else {
                    vec![0; 16]
                };
                let foreign_owner = owner("foreign.example.test");
                let mut answer = record(
                    if variant == 4 { &foreign_owner } else { &name },
                    kind,
                    &data,
                );
                if variant == 2 {
                    answer = record(&name, kind, &data[..data.len() - 1]);
                }
                if variant == 3 {
                    let at = encoded(&name).len();
                    answer[at + 2..at + 4].copy_from_slice(&3u16.to_be_bytes());
                }
                if variant == 5 {
                    answer = record(&name, 5, &encoded(&owner("alias.example.test")));
                }
                let mut reply = response(&bytes, &[answer], 0);
                if variant == 0 {
                    let end = bytes.len();
                    reply[end - 3] ^= 1;
                }
                if variant == 1 {
                    let end = bytes.len();
                    reply[end - 1] ^= 1;
                }
                send(&mut socket, &reply);
            }
        });
        let rows = run(
            endpoint(address),
            "example.test",
            &["www".into()],
            "",
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(
            rows[0].status,
            if matches!(variant, 3 | 4) {
                "observed"
            } else {
                "not_assessed"
            },
            "variant {variant}"
        );
        assert!(rows[0].details["Candidate address advertisements"].is_empty());
    }
}
#[test]
fn alias_only_wildcard_controls_remain_incomplete_and_cannot_establish_nonwildcard_names() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for index in 0..6 {
            let (mut socket, _) = listener.accept().unwrap();
            let (bytes, name, kind) = request(&mut socket);
            let answer = if index < 4 {
                record(&name, 5, &encoded(&owner("alias.example.test")))
            } else {
                record(
                    &name,
                    kind,
                    &if kind == 1 {
                        vec![192, 0, 2, 5]
                    } else {
                        vec![0; 16]
                    },
                )
            };
            send(&mut socket, &response(&bytes, &[answer], 0));
        }
    });
    let rows = run(
        endpoint(address),
        "example.test",
        &["www".into()],
        "",
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(rows[0].status, "observed");
    assert!(
        rows[0].details["Candidate address advertisements"]
            .iter()
            .all(|line| line.contains("wildcard controls incomplete"))
    );
    assert!(
        rows[0].details["Wildcard controls"]
            .iter()
            .all(|line| line.contains("complete=false"))
    );
}
