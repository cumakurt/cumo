// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn packet(stream: &mut std::net::TcpStream) -> Vec<u8> {
    let mut header = [0; 4];
    stream.read_exact(&mut header).unwrap();
    assert_eq!(&header[..2], &[3, 0]);
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    let mut bytes = vec![0; length - 4];
    stream.read_exact(&mut bytes).unwrap();
    bytes
}
fn send(stream: &mut std::net::TcpStream, bytes: &[u8]) {
    for part in tpkt(bytes).chunks(2) {
        stream.write_all(part).unwrap();
    }
}
fn accept(stream: &mut std::net::TcpStream, slot: u8) {
    let connect = packet(stream);
    assert_eq!(&connect[..4], &[17, 0xe0, 0, 0]);
    assert_eq!(&connect[6..13], &[0, 0xc1, 2, 1, 0, 0xc2, 2]);
    assert_eq!(&connect[13..18], &[1, slot, 0xc0, 1, 10]);
    let mut cc = vec![9, 0xd0];
    cc.extend(&connect[4..6]);
    cc.extend([0x12, 0x34, 0, 0xc0, 1, 10]);
    send(stream, &cc);
    let setup = packet(stream);
    assert_eq!(&setup[..7], &[2, 0xf0, 0x80, 0x32, 1, 0, 0]);
    assert_eq!(&setup[9..], &[0, 8, 0, 0, 0xf0, 0, 0, 1, 0, 1, 3, 0xc0]);
    let mut reply = vec![2, 0xf0, 0x80, 0x32, 3, 0, 0];
    reply.extend(&setup[7..9]);
    reply.extend([0, 8, 0, 0, 0, 0, 0xf0, 0, 0, 1, 0, 1, 0, 240]);
    send(stream, &reply);
}
fn query_request(stream: &mut std::net::TcpStream, id: u16, continuation: Option<u8>) -> u16 {
    let request = packet(stream);
    assert_eq!(&request[..7], &[2, 0xf0, 128, 0x32, 7, 0, 0]);
    let reference = word(&request, 7).unwrap();
    if let Some(sequence) = continuation {
        assert_eq!(
            &request[9..],
            &[
                0, 12, 0, 4, 0, 1, 0x12, 8, 0x12, 0x44, 1, sequence, 0, 0, 0, 0, 0x0a, 0, 0, 0
            ]
        );
    } else {
        assert_eq!(
            &request[9..21],
            &[0, 8, 0, 8, 0, 1, 0x12, 4, 0x11, 0x44, 1, 0]
        );
        assert_eq!(&request[21..25], &[0xff, 9, 0, 4]);
        assert_eq!(word(&request, 25).unwrap(), id);
        assert_eq!(&request[27..], &[0, 0]);
    }
    reference
}
fn userdata(reference: u16, id: u16, value: &[u8], first: bool, more: bool) -> Vec<u8> {
    let parameters = [0, 1, 0x12, 8, 0x12, 0x84, 1, 77, 0, u8::from(more), 0, 0];
    let mut data = vec![0xff, 9];
    data.extend(((value.len() + if first { 4 } else { 0 }) as u16).to_be_bytes());
    if first {
        data.extend(id.to_be_bytes());
        data.extend([0, 0]);
    }
    data.extend(value);
    pdu(7, reference, &parameters, &data)
}
fn module() -> Vec<u8> {
    let mut bytes = vec![0, 28, 0, 3];
    for (id, text) in [
        (1, b"6ES7 fixture module".as_slice()),
        (6, b"6ES7 base hardware"),
        (7, b"PRIVATE-reserved"),
    ] {
        let mut record = vec![0; 28];
        record[..2].copy_from_slice(&(id as u16).to_be_bytes());
        record[2..2 + text.len()].copy_from_slice(text);
        if id == 7 {
            record[24..].copy_from_slice(&[b'V', 2, 6, 9]);
        }
        bytes.extend(record);
    }
    bytes
}
fn component() -> Vec<u8> {
    let mut bytes = vec![0, 34, 0, 7];
    for (id, text) in [
        (1, b"Fixture system".as_slice()),
        (2, b"Fixture module"),
        (3, b"PRIVATE-project"),
        (4, b"Fixture copyright"),
        (5, b"PRIVATE-serial"),
        (7, b"Fixture CPU"),
        (11, b"PRIVATE-location"),
    ] {
        let mut record = vec![0; 34];
        record[..2].copy_from_slice(&(id as u16).to_be_bytes());
        record[2..2 + text.len()].copy_from_slice(text);
        bytes.extend(record);
    }
    bytes
}
fn fixture(server: impl FnOnce(std::net::TcpStream) + Send + 'static) -> ResultRow {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        server(stream);
    });
    let mut rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        "S7comm",
        Duration::from_secs(1),
        || true,
    );
    let row = rows.remove(0);
    worker.join().unwrap();
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
    row
}
#[test]
fn fixed_identification_lists_handle_cotp_fragments_and_szl_continuation_without_process_or_control_requests()
 {
    let row = fixture(|mut stream| {
        accept(&mut stream, 2);
        let reference = query_request(&mut stream, 0x11, None);
        let reply = userdata(reference, 0x11, &module(), true, false);
        let mut first = vec![2, 0xf0, 0];
        first.extend(&reply[..17]);
        send(&mut stream, &first);
        let mut last = vec![2, 0xf0, 128];
        last.extend(&reply[17..]);
        send(&mut stream, &last);
        let reference = query_request(&mut stream, 0x1c, None);
        let component = component();
        send(
            &mut stream,
            &[
                &[2, 0xf0, 128][..],
                &userdata(reference, 0x1c, &component[..140], true, true),
            ]
            .concat(),
        );
        let reference = query_request(&mut stream, 0x1c, Some(77));
        send(
            &mut stream,
            &[
                &[2, 0xf0, 128][..],
                &userdata(reference, 0x1c, &component[140..], false, false),
            ]
            .concat(),
        );
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(row.status, "observed");
    assert_eq!(
        crate::native_inventory::confirmed_protocol(std::slice::from_ref(&row)),
        Some("S7comm")
    );
    assert_eq!(
        row.details["Basic firmware version advertisement"],
        ["2.6.9"]
    );
    assert_eq!(row.details["Module type advertisement"], ["Fixture CPU"]);
    assert_eq!(row.details["Association attempts"], ["1"]);
    assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
}
#[test]
fn alternate_slot_uses_only_the_same_endpoint_and_setup_denial_stops_before_szl_queries() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut first, _) = listener.accept().unwrap();
        first
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request = packet(&mut first);
        assert_eq!(word(&request, 13).unwrap(), 0x0102);
        let mut refusal = vec![6, 0x80];
        refusal.extend(&request[4..6]);
        refusal.extend([0x12, 0x34, 0]);
        send(&mut first, &refusal);
        drop(first);
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request = packet(&mut stream);
        assert_eq!(word(&request, 13).unwrap(), 0x0101);
        let mut cc = vec![6, 0xd0];
        cc.extend(&request[4..6]);
        cc.extend([0x12, 0x34, 0]);
        send(&mut stream, &cc);
        let setup = packet(&mut stream);
        let mut denial = vec![2, 0xf0, 128, 0x32, 3, 0, 0];
        denial.extend(&setup[7..9]);
        denial.extend([0, 0, 0, 0, 0x81, 4]);
        send(&mut stream, &denial);
        crate::native_transport_fixture::finish(stream);
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let row = run(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    )
    .unwrap();
    worker.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.details["Association attempts"], ["2"]);
    assert!(row.details["Setup assessment"][0].contains("0x8104"));
}
#[test]
fn failed_later_identification_retains_completed_module_metadata_and_stops() {
    let row = fixture(|mut stream| {
        accept(&mut stream, 2);
        let reference = query_request(&mut stream, 0x11, None);
        send(
            &mut stream,
            &[
                &[2, 0xf0, 128][..],
                &userdata(reference, 0x11, &module(), true, false),
            ]
            .concat(),
        );
        let reference = query_request(&mut stream, 0x1c, None);
        send(
            &mut stream,
            &[
                &[2, 0xf0, 128][..],
                &userdata(
                    reference.wrapping_add(1),
                    0x1c,
                    &component()[..100],
                    true,
                    false,
                ),
            ]
            .concat(),
        );
        crate::native_transport_fixture::finish(stream);
    });
    assert_eq!(row.status, "observed");
    assert!(row.details.contains_key("Module order-code advertisement"));
    assert!(row.details.contains_key("Incomplete assessment"));
    assert!(!row.details.contains_key("Module type advertisement"));
}
#[test]
fn wrong_references_truncated_record_tables_duplicate_indices_and_cancelled_transport_are_rejected()
{
    let valid = module();
    for length in 0..valid.len() {
        assert!(identity(&valid[..length], 0x11).is_err());
    }
    let mut duplicate = valid.clone();
    duplicate[32..34].copy_from_slice(&1u16.to_be_bytes());
    assert!(identity(&duplicate, 0x11).is_err());
    let mut wrong = valid.clone();
    wrong[1] = 26;
    assert!(identity(&wrong, 0x11).is_err());
    let bytes = userdata(9, 0x11, &valid, true, false);
    assert!(parse_pdu(&bytes, 10).is_err());
    for length in 0..bytes.len() {
        assert!(parse_pdu(&bytes[..length], 9).is_err());
    }
    assert!(text(b"abc\0PRIVATE").is_err());
    assert!(text(&[255]).is_err());
    assert_eq!(text(b"abc\0  ").unwrap(), "abc");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(
        run(
            Endpoint {
                address: listener.local_addr().unwrap(),
                host: "localhost",
                interface: "",
                tls: false
            },
            Duration::from_secs(1),
            &mut || false
        ),
        Err(Error::Cancelled)
    ));
    assert!(listener.accept().is_err());
}
