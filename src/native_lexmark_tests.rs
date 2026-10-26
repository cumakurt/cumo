// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::net::{SocketAddr, UdpSocket};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn txt_rdata(values: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for value in values {
        out.push(value.len() as u8);
        out.extend(*value);
    }
    out
}

fn answer(owner: &[u8], dtype: u16, class: u16, rdata: &[u8]) -> Vec<u8> {
    let mut out = owner.to_vec();
    out.extend(dtype.to_be_bytes());
    out.extend(class.to_be_bytes());
    out.extend(120u32.to_be_bytes());
    out.extend((rdata.len() as u16).to_be_bytes());
    out.extend(rdata);
    out
}

fn txt_record(value: &str) -> Vec<u8> {
    answer(&[0], TYPE_TXT, CLASS_IN, &txt_rdata(&[value.as_bytes()]))
}

fn single(value: &[u8]) -> Vec<u8> {
    txt_rdata(&[value])
}

fn records(values: &[&str]) -> Vec<Vec<u8>> {
    values.iter().map(|value| txt_record(value)).collect()
}

fn response(id: u16, questions: u16, answers: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(id.to_be_bytes());
    out.extend(0x8400u16.to_be_bytes());
    out.extend(questions.to_be_bytes());
    out.extend((answers.len() as u16).to_be_bytes());
    out.extend(0u16.to_be_bytes());
    out.extend(0u16.to_be_bytes());
    if questions == 1 {
        out.extend([0u8]);
        out.extend(TYPE_PTR.to_be_bytes());
        out.extend(CLASS_IN.to_be_bytes());
    }
    for answer in answers {
        out.extend(answer);
    }
    out
}

/// Serves exactly one request and asserts the reference query bytes before
/// answering. `None` models a silent endpoint.
fn fixture(
    reply: impl FnOnce(u16) -> Option<Vec<u8>> + Send + 'static,
    timeout: Duration,
) -> Vec<ResultRow> {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut request = [0u8; 128];
        let (size, peer) = socket.recv_from(&mut request).expect("probe request");
        assert_eq!(size, QUERY_SIZE);
        let id = u16::from_be_bytes([request[0], request[1]]);
        assert_ne!(id, 0);
        // RD flag, one question, no other sections, root PTR IN.
        assert_eq!(&request[2..4], &[0x01, 0x00]);
        assert_eq!(&request[4..12], &[0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        assert_eq!(request[12], 0);
        assert_eq!(&request[13..17], &[0x00, 0x0c, 0x00, 0x01]);
        if let Some(reply) = reply(id) {
            socket.send_to(&reply, peer).unwrap();
        }
    });
    let rows = run(endpoint(address), timeout, &mut || true);
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}

fn assert_not_assessed(rows: &[ResultRow]) {
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "not_assessed");
    assert_eq!(rows[0].severity, "info");
    assert!(rows[0].details.contains_key("Assessment"));
    assert!(rows[0].details["Assessment"][0].len() <= 512);
    assert!(rows[0].evidence.len() <= 1024);
}

const ADVERTISEMENTS: [&str; 12] = [
    "IPADDRESS: 10.46.200.170",
    "IPNAME: \"ET0020006E4A37\"",
    "MACLAA: \"000000000000\"",
    "MACUAA: \"0004007652EC\"",
    "MDNSNAME: \"S300-S400 Series (32)\"",
    "PASSWORDSET: FALSE",
    "NEWPASSWORDTYPE: TRUE",
    "1284STRID: 1 \"S300-S400 Series\"",
    "SECUREMODE: FALSE",
    "PRINTERVIDPID: 1 \"043d0180\"",
    "product=(S300-S400: Series)",
    "OEMBYTE: 1 0",
];

fn advertised() -> impl FnOnce(u16) -> Option<Vec<u8>> {
    move |id| Some(response(id, 1, &records(&ADVERTISEMENTS)))
}

#[test]
fn public_model_product_and_password_advertisements_are_retained() {
    let rows = fixture(advertised(), Duration::from_millis(250));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, ID);
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].severity, "info");
    assert!(!rows[0].details.contains_key("Advertised model name"));
    assert_eq!(
        rows[0].details["Advertised product"],
        ["S300-S400: Series (unverified advertisement)"]
    );
    assert_eq!(
        rows[0].details["Advertised IEEE 1284 model"],
        ["S300-S400 Series (unverified advertisement)"]
    );
    assert_eq!(rows[0].details["Administrative password set"], ["no"]);
    assert_eq!(rows[0].details["New password type advertised"], ["yes"]);
    assert_eq!(
        rows[0].details["Retention scope"],
        ["12 TXT advertisements; only model, product, IEEE 1284 and password flags retained"]
    );
    assert!(rows[0].details["Protocol family"][0].contains("HBN3"));
    assert!(rows[0].evidence.len() <= 1024);
}

#[test]
fn private_network_host_serial_and_hardware_identifiers_are_discarded() {
    let rows = fixture(advertised(), Duration::from_millis(250));
    let saved = serde_json::to_string(&rows).unwrap();
    for private in [
        "10.46.200.170",
        "ET0020006E4A37",
        "0004007652EC",
        "000000000000",
        "043d0180",
        "IPADDRESS",
        "IPNAME",
        "MACUAA",
        "MACLAA",
        "SERVER",
        "OEMBYTE",
        "SECUREMODE",
        "ADAPTERCAP",
        "S300-S400 Series (32)",
    ] {
        assert!(
            !saved.contains(private),
            "private value persisted: {private}"
        );
    }
}

#[test]
fn mdns_zero_identifier_empty_question_and_compressed_owner_names_are_accepted() {
    let plain = records(&["MDNSNAME: \"S300-S400 Series\"", "PASSWORDSET: TRUE"]);
    let compressed = vec![
        answer(
            &[0xc0, 0x0c],
            TYPE_TXT,
            CLASS_IN,
            &single(b"MDNSNAME: \"S300-S400 Series\""),
        ),
        txt_record("PASSWORDSET: TRUE"),
    ];
    for (questions, answers) in [(1, plain.clone()), (0, plain), (1, compressed)] {
        let reply = response(0, questions, &answers);
        let rows = fixture(move |_| Some(reply.clone()), Duration::from_millis(250));
        assert_eq!(rows[0].status, "observed");
        assert!(!rows[0].details.contains_key("Advertised model name"));
        assert_eq!(rows[0].details["Administrative password set"], ["yes"]);
    }
}

#[test]
fn multiple_txt_strings_in_one_record_are_projected_individually() {
    let segments = txt_rdata(&[b"MDNSNAME: \"S300-S400 Series\"", b"PASSWORDSET: FALSE"]);
    let rows = fixture(
        move |id| {
            Some(response(
                id,
                1,
                &[answer(&[0], TYPE_TXT, CLASS_IN, &segments)],
            ))
        },
        Duration::from_millis(250),
    );
    assert_eq!(rows[0].status, "observed");
    assert!(!rows[0].details.contains_key("Advertised model name"));
    assert_eq!(rows[0].details["Administrative password set"], ["no"]);
}

#[test]
fn missing_response_truncation_and_malformed_dns_framing_are_not_assessed() {
    // A silent endpoint, then structurally invalid DNS responses.
    assert_not_assessed(&fixture(|_| None, Duration::from_millis(20)));

    let valid = records(&["MDNSNAME: \"S300-S400 Series\""]);
    let mut no_qr = response(0, 1, &valid);
    no_qr[2..4].copy_from_slice(&0x0400u16.to_be_bytes());
    let mut truncated_flag = response(0, 1, &valid);
    truncated_flag[2..4].copy_from_slice(&0x8600u16.to_be_bytes());
    let mut error_code = response(0, 1, &valid);
    error_code[2..4].copy_from_slice(&0x8403u16.to_be_bytes());
    let mut two_questions = response(0, 1, &valid);
    two_questions[5] = 2;
    two_questions.extend([0u8]);
    two_questions.extend(TYPE_PTR.to_be_bytes());
    two_questions.extend(CLASS_IN.to_be_bytes());
    let mut wrong_type = response(0, 1, &valid);
    let question = 13;
    wrong_type[question..question + 2].copy_from_slice(&1u16.to_be_bytes());
    let mut trailing = response(0, 1, &valid);
    trailing.push(0);
    let bad_owner = answer(
        &[0x40],
        TYPE_TXT,
        CLASS_IN,
        &single(b"MDNSNAME: \"S300-S400 Series\""),
    );
    // A pointer at offset 0x11 targets itself, so the hop guard must reject it.
    let pointer_loop = answer(
        &[0xc0, 0x11],
        TYPE_TXT,
        CLASS_IN,
        &single(b"MDNSNAME: \"S300-S400 Series\""),
    );
    let short_rdata = answer(&[0], TYPE_TXT, CLASS_IN, &[]);
    let mut overrun = short_rdata.clone();
    let length_at = overrun.len() - 2;
    overrun[length_at..].copy_from_slice(&200u16.to_be_bytes());
    let bad_text = answer(&[0], TYPE_TXT, CLASS_IN, &[9, b'a']);
    let binary = answer(&[0], TYPE_TXT, CLASS_IN, &single(b"MDNSNAME: \"S300\x01\""));
    let only_discarded = records(&["IPADDRESS: 10.46.200.170", "MACUAA: \"0004007652EC\""]);
    let invalid_boolean = records(&["PASSWORDSET: MAYBE"]);
    let duplicate = records(&["MDNSNAME: \"S300\"", "MDNSNAME: \"S400\""]);
    let no_separator = records(&["REFERENCES S300-S400"]);

    let cases: Vec<Vec<u8>> = vec![
        vec![0u8; 5],
        no_qr,
        truncated_flag,
        error_code,
        two_questions,
        wrong_type,
        trailing,
        response(0, 1, &[bad_owner]),
        response(0, 1, &[pointer_loop]),
        response(0, 1, &[overrun]),
        response(0, 1, &[bad_text]),
        response(0, 1, &[binary]),
        response(0, 1, &only_discarded),
        response(0, 1, &invalid_boolean),
        response(0, 1, &duplicate),
        response(0, 1, &no_separator),
    ];
    for case in cases {
        let rows = fixture(move |_| Some(case.clone()), Duration::from_millis(250));
        assert_not_assessed(&rows);
        let saved = serde_json::to_string(&rows).unwrap();
        assert!(!saved.contains("10.46.200.170"));
        assert!(!saved.contains("0004007652EC"));
    }
}

#[test]
fn mismatched_identifier_is_rejected_as_uncorrelated() {
    let rows = fixture(
        |id| {
            let other = if id == u16::MAX { id - 2 } else { id + 1 };
            Some(response(other, 1, &records(&["MDNSNAME: \"S300\""])))
        },
        Duration::from_millis(250),
    );
    assert_not_assessed(&rows);
}

#[test]
fn oversized_response_is_rejected_without_partial_retention() {
    let mut bytes = vec![0u8; MAX_RESPONSE + 1];
    bytes[0..2].copy_from_slice(&1u16.to_be_bytes());
    let rows = fixture(move |_| Some(bytes.clone()), Duration::from_millis(250));
    assert_not_assessed(&rows);
    assert_eq!(rows[0].details["Assessment"], [Error::ByteLimit.reason()]);
}

#[test]
fn cancellation_does_not_send_a_datagram() {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let address = socket.local_addr().unwrap();
    assert!(run(endpoint(address), Duration::from_secs(1), &mut || false).is_empty());
    let mut bytes = [0u8; 64];
    assert_eq!(
        socket.recv_from(&mut bytes).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn non_unicast_or_tls_endpoint_is_rejected_before_transport() {
    for (address, tls) in [
        ("255.255.255.255:9100", false),
        ("239.1.2.3:5353", false),
        ("0.0.0.0:5353", false),
        ("127.0.0.1:5353", true),
    ] {
        let rows = run(
            Endpoint {
                address: address.parse().unwrap(),
                host: "localhost",
                interface: "",
                tls,
            },
            Duration::from_secs(1),
            &mut || true,
        );
        assert_not_assessed(&rows);
        assert!(rows[0].details["Assessment"][0].contains("Non-unicast"));
    }
}

#[test]
fn mdns_display_names_are_discarded_even_when_they_look_like_models() {
    let rows = fixture(
        |id| {
            Some(response(
                id,
                1,
                &records(&["MDNSNAME: \"PRIVATE_OFFICE_PRINTER\"", "PASSWORDSET: TRUE"]),
            ))
        },
        Duration::from_millis(250),
    );
    assert_eq!(rows[0].status, "observed");
    assert!(
        !serde_json::to_string(&rows)
            .unwrap()
            .contains("PRIVATE_OFFICE_PRINTER")
    );
}
