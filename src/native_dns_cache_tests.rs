// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    net::{SocketAddr, UdpSocket},
    time::Instant,
};

const NORMAL: u8 = 0x80;
const TRUNCATED: u8 = 0x82;

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn a_record(address: [u8; 4]) -> Vec<u8> {
    let mut record = vec![0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4];
    record.extend_from_slice(&address);
    record
}

fn cname_record() -> Vec<u8> {
    // Alias target points back at the question owner; RDATA is opaque to the check.
    vec![0xc0, 0x0c, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xc0, 0x0c]
}

fn response(query: &[u8], flags: u8, code: u8, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = query.to_vec();
    bytes[2] = flags;
    bytes[3] = code;
    bytes[6..8].copy_from_slice(&(answers.len() as u16).to_be_bytes());
    for answer in answers {
        bytes.extend_from_slice(answer);
    }
    bytes
}

/// Answers exactly the six expected fixed-name queries and then checks that no
/// seventh datagram arrives.
fn serve<F>(respond: F) -> (SocketAddr, std::thread::JoinHandle<()>)
where
    F: FnMut(&[u8], SocketAddr) -> Vec<u8> + Send + 'static,
{
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let mut respond = respond;
        let mut buffer = [0u8; 2048];
        for _ in 0..NAMES.len() {
            let (size, peer) = socket.recv_from(&mut buffer).expect("expected a query");
            assert!(size <= MAX_REPLY);
            let reply = respond(&buffer[..size], peer);
            socket.send_to(&reply, peer).unwrap();
        }
        socket
            .set_read_timeout(Some(Duration::from_millis(150)))
            .unwrap();
        assert!(
            socket.recv_from(&mut buffer).is_err(),
            "no extra datagram may be sent"
        );
    });
    (address, handle)
}

fn run_with<F>(respond: F) -> Vec<ResultRow>
where
    F: FnMut(&[u8], SocketAddr) -> Vec<u8> + Send + 'static,
{
    let (address, server) = serve(respond);
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
    server.join().unwrap();
    rows
}

#[test]
fn two_complete_public_answers_are_observed_and_every_query_is_faithful() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut buffer = [0u8; 2048];
        let mut identifiers = std::collections::BTreeSet::new();
        let mut names = Vec::new();
        for _ in 0..NAMES.len() {
            let (size, peer) = socket.recv_from(&mut buffer).unwrap();
            let query = &buffer[..size];
            assert_eq!(query[2], 0, "every query must have RD=0 and no flags");
            assert_eq!(&query[4..6], &[0, 1], "exactly one question");
            assert_eq!(&query[6..12], &[0, 0, 0, 0, 0, 0], "no other records");
            let mut at = 12;
            let name = crate::advanced::name(query, &mut at).unwrap();
            assert_eq!(&query[at..at + 4], &[0, 1, 0, 1], "A/IN question");
            assert_eq!(at + 4, size, "question consumes the datagram");
            assert!(NAMES.contains(&name.as_str()), "name outside fixed list");
            assert!(
                identifiers.insert(u16::from_be_bytes([query[0], query[1]])),
                "identifiers must be unique"
            );
            names.push(name.clone());
            let answers = if name == "example.com" || name == "www.iana.org" {
                vec![a_record([192, 0, 2, 1])]
            } else {
                Vec::new()
            };
            let code = if answers.is_empty() { 3 } else { 0 };
            socket
                .send_to(&response(query, NORMAL, code, &answers), peer)
                .unwrap();
        }
        assert_eq!(names.len(), NAMES.len(), "one datagram per fixed name");
    });
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
    server.join().unwrap();
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.id, "native-dns-cache-snoop");
    assert_eq!(row.status, "observed");
    assert_eq!(row.severity, "low");
    assert_eq!(
        row.details["Cached name count"],
        vec!["2 of 6 fixed public names"]
    );
    assert_eq!(
        row.details["Cached names"]
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        vec!["example.com", "www.iana.org"]
    );
    assert_eq!(row.details["Query profile"][0], QUERY_PROFILE);
    assert!(EVIDENCE.len() <= 900);
    assert!(RECOMMENDATION.len() <= 300);
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn error_mismatched_truncated_and_cname_only_replies_are_not_evidence() {
    type Reply = Box<dyn FnMut(&[u8], SocketAddr) -> Vec<u8> + Send>;
    let cases: Vec<Reply> = vec![
        Box::new(|query, _| response(query, NORMAL, 3, &[])),
        Box::new(|query, _| {
            let mut reply = response(query, NORMAL, 0, &[a_record([192, 0, 2, 1])]);
            let identifier = u16::from_be_bytes([query[0], query[1]]).wrapping_add(1);
            reply[..2].copy_from_slice(&identifier.to_be_bytes());
            reply
        }),
        Box::new(|query, _| response(query, NORMAL, 0, &[cname_record()])),
        Box::new(|query, _| response(query, TRUNCATED, 0, &[a_record([192, 0, 2, 1])])),
    ];
    for respond in cases {
        let rows = run_with(respond);
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.status, "not_assessed");
        assert_eq!(row.severity, "info");
        assert!(!row.details.contains_key("Cached names"));
        assert!(
            row.details["Cache-presence assessment"][0].contains("resolver hardening"),
            "detail must explain alternative causes"
        );
        assert!(crate::protocol_checks::validate(&rows));
    }
}

#[test]
fn silent_peer_stays_unknown_within_the_budget() {
    // Keep the socket bound but never read from it; the client sees timeouts.
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    let started = Instant::now();
    let rows = run(endpoint(address), Duration::from_millis(40), &mut || true);
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details["Cache-presence assessment"][0].contains("silence"));
    assert_eq!(rows[0].details["Query profile"][0], QUERY_PROFILE);
    drop(socket);
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn cancellation_tls_and_multicast_endpoints_send_no_datagram() {
    let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
    peer.set_nonblocking(true).unwrap();
    let address = peer.local_addr().unwrap();

    assert!(run(endpoint(address), Duration::from_millis(100), &mut || false).is_empty());
    assert!(
        run(
            Endpoint {
                tls: true,
                ..endpoint(address)
            },
            Duration::from_millis(100),
            &mut || true
        )
        .is_empty()
    );
    let multicast: SocketAddr = "224.0.0.1:53".parse().unwrap();
    assert!(
        run(endpoint(multicast), Duration::from_millis(100), &mut || {
            true
        })
        .is_empty()
    );

    let mut buffer = [0u8; 2048];
    assert_eq!(
        peer.recv_from(&mut buffer).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock,
        "no datagram may reach the peer"
    );
}

#[test]
fn malformed_replies_never_panic_or_count_as_evidence() {
    let mut counter = 0usize;
    let rows = run_with(move |query, _| {
        counter = counter.wrapping_add(1);
        match counter % 6 {
            0 => vec![0x00],
            1 => vec![0x00; 12],
            2 => {
                let mut bytes = vec![0u8; 12];
                bytes[2] = NORMAL;
                bytes[5] = 1;
                bytes[7] = 0xff;
                bytes
            }
            3 => {
                let mut bytes = vec![0u8; 12];
                bytes[2] = NORMAL;
                bytes[5] = 1;
                bytes.extend([0xc0, 0x0c, 0, 1, 0, 1]);
                bytes
            }
            4 => {
                let mut bytes = response(query, NORMAL, 0, &[]);
                bytes[7] = 1;
                bytes.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3]);
                bytes
            }
            _ => vec![0xab; 2000],
        }
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(!rows[0].details.contains_key("Cached names"));
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn parse_requires_a_complete_matching_question_and_a_owned_a_record() {
    let request = query("example.com", 7).unwrap();
    let good = response(&request, NORMAL, 0, &[a_record([192, 0, 2, 1])]);
    assert!(parse("example.com", &request, &good).unwrap().cache_present);
    assert!(
        !parse(
            "example.com",
            &request,
            &response(&request, NORMAL, 3, &[a_record([192, 0, 2, 1])])
        )
        .unwrap()
        .cache_present
    );
    assert!(
        !parse(
            "example.com",
            &request,
            &response(&request, NORMAL, 0, &[cname_record()])
        )
        .unwrap()
        .cache_present
    );
    assert!(
        parse(
            "example.com",
            &request,
            &response(&request, TRUNCATED, 0, &[a_record([192, 0, 2, 1])])
        )
        .is_err()
    );
    assert!(
        parse(
            "example.net",
            &request,
            &response(&request, NORMAL, 0, &[a_record([192, 0, 2, 1])])
        )
        .is_err()
    );
    let mut extra = good.clone();
    extra.push(0);
    assert!(parse("example.com", &request, &extra).is_err());

    let mut wrong_size = response(&request, NORMAL, 0, &[]);
    wrong_size[7] = 1;
    wrong_size.extend([0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 3, 1, 2, 3]);
    assert!(parse("example.com", &request, &wrong_size).is_err());
}
