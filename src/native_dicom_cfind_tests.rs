// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    time::Duration,
};

fn endpoint(address: SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn fixture(server: impl FnOnce(TcpStream) + Send + 'static) -> Vec<ResultRow> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        server(socket);
    });
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || true);
    handle.join().unwrap();
    rows
}

fn read_pdu(socket: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut header = [0; 6];
    socket.read_exact(&mut header).unwrap();
    let length = u32::from_be_bytes(header[2..].try_into().unwrap()) as usize;
    let mut body = vec![0; length];
    socket.read_exact(&mut body).unwrap();
    (header[0], body)
}

fn read_pdvs(body: &[u8]) -> Vec<(u8, u8, Vec<u8>)> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < body.len() {
        let length = u32::from_be_bytes(body[cursor..cursor + 4].try_into().unwrap()) as usize;
        let id = body[cursor + 4];
        let control = body[cursor + 5];
        out.push((id, control, body[cursor + 6..cursor + 4 + length].to_vec()));
        cursor += 4 + length;
    }
    out
}

fn read_message(socket: &mut TcpStream) -> (Vec<u8>, Vec<u8>) {
    let mut command = Vec::new();
    let mut dataset = Vec::new();
    let mut command_done = false;
    let mut dataset_done = false;
    loop {
        let (kind, body) = read_pdu(socket);
        assert_eq!(kind, 4, "client sent an unexpected PDU");
        for (id, control, payload) in read_pdvs(&body) {
            assert_eq!(id, 1);
            if control & 0x01 != 0 {
                command.extend(payload);
                command_done = control & 0x02 != 0;
            } else {
                dataset.extend(payload);
                dataset_done = control & 0x02 != 0;
            }
        }
        if command_done {
            let fields = elements(&command).unwrap();
            let data_set_type = fields
                .iter()
                .find(|(group, element, _)| *group == 0 && *element == 0x0800)
                .map(|(_, _, value)| unsigned_short(value).unwrap())
                .unwrap();
            if data_set_type == 0x0101 || dataset_done {
                return (command, dataset);
            }
        }
    }
}

fn value<'a>(fields: &[(u16, u16, &'a [u8])], group: u16, element_id: u16) -> &'a [u8] {
    fields
        .iter()
        .find(|(field_group, field_element, _)| {
            *field_group == group && *field_element == element_id
        })
        .unwrap()
        .2
}

fn accepted_response() -> Vec<u8> {
    let mut body = vec![0; 68];
    body[1] = 1;
    body[4..20].fill(b' ');
    body[4..11].copy_from_slice(b"ANY-SCP");
    body[20..36].fill(b' ');
    body[20..24].copy_from_slice(b"CUMO");
    body.extend(item(0x10, APPLICATION));
    let mut context = vec![1, 0, 0, 0];
    context.extend(item(0x40, IMPLICIT_LE));
    body.extend(item(0x21, &context));
    let mut user = item(0x51, &16384u32.to_be_bytes());
    user.extend(item(0x52, b"2.25.123456789"));
    user.extend(item(0x55, b"FIXTURE_01"));
    body.extend(item(0x50, &user));
    pdu(2, &body)
}

fn response_command(status: u16, data_set_type: u16) -> Vec<u8> {
    command(&[
        (0x0000, 0x0002, padded(STUDY_FIND, 0)),
        (0x0000, 0x0100, 0x8020u16.to_le_bytes().to_vec()),
        (0x0000, 0x0120, 1u16.to_le_bytes().to_vec()),
        (0x0000, 0x0800, data_set_type.to_le_bytes().to_vec()),
        (0x0000, 0x0900, status.to_le_bytes().to_vec()),
    ])
}

fn response_with(field: u16, message: u16, data_set_type: u16) -> Vec<u8> {
    command(&[
        (0x0000, 0x0100, field.to_le_bytes().to_vec()),
        (0x0000, 0x0120, message.to_le_bytes().to_vec()),
        (0x0000, 0x0800, data_set_type.to_le_bytes().to_vec()),
        (0x0000, 0x0900, 0xFF00u16.to_le_bytes().to_vec()),
    ])
}

fn pdata(context: u8, command: &[u8], dataset: Option<&[u8]>) -> Vec<u8> {
    let mut body = Vec::new();
    let mut push = |control: u8, data: &[u8]| {
        let mut pdv = vec![context, control];
        pdv.extend_from_slice(data);
        body.extend((pdv.len() as u32).to_be_bytes());
        body.extend(pdv);
    };
    push(0x03, command);
    if let Some(dataset) = dataset {
        push(0x02, dataset);
    }
    pdu(4, &body)
}

fn pending_dataset(modalities: &[u8], name: Option<&[u8]>, identifier: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(element(0x0008, 0x0061, &padded(modalities, b' ')));
    if let Some(name) = name {
        bytes.extend(element(0x0010, 0x0010, &padded(name, b' ')));
    }
    if let Some(identifier) = identifier {
        bytes.extend(element(0x0010, 0x0020, &padded(identifier, b' ')));
    }
    bytes
}

fn success_server(mut socket: TcpStream) {
    let (kind, body) = read_pdu(&mut socket);
    assert_eq!(kind, 1);
    assert_eq!(&body[4..20], b"ANY-SCP         ");
    assert_eq!(&body[20..36], b"CUMO            ");
    assert_eq!(u16::from_be_bytes([body[0], body[1]]) & 1, 1);
    let fields = items(&body[68..]).unwrap();
    assert_eq!(
        fields.iter().map(|field| field.0).collect::<Vec<_>>(),
        [0x10, 0x20, 0x50]
    );
    assert!(same_uid(fields[0].1, APPLICATION));
    let context = items(&fields[1].1[4..]).unwrap();
    assert_eq!(context.len(), 2);
    assert_eq!(context[0].0, 0x30);
    assert!(same_uid(context[0].1, STUDY_FIND));
    assert_eq!(context[1].0, 0x40);
    assert!(same_uid(context[1].1, IMPLICIT_LE));
    socket.write_all(&accepted_response()).unwrap();

    let (request, identifier) = read_message(&mut socket);
    let command_fields = elements(&request).unwrap();
    assert!(same_uid(value(&command_fields, 0, 0x0002), STUDY_FIND));
    assert_eq!(value(&command_fields, 0, 0x0100), &[0x20, 0x00]);
    assert_eq!(value(&command_fields, 0, 0x0110), &[0x01, 0x00]);
    assert_eq!(value(&command_fields, 0, 0x0700), &[0x00, 0x00]);
    assert_eq!(value(&command_fields, 0, 0x0800), &[0x02, 0x01]);
    let identifier_fields = elements(&identifier).unwrap();
    assert_eq!(value(&identifier_fields, 0x0008, 0x0052), b"STUDY ");
    assert_eq!(value(&identifier_fields, 0x0020, 0x000D), b"");
    assert_eq!(value(&identifier_fields, 0x0008, 0x0061), b"");

    socket
        .write_all(&pdata(
            1,
            &response_command(0xFF00, 0x0102),
            Some(&pending_dataset(
                b"CT",
                Some(b"SECRET^NAME"),
                Some(b"SECRETID"),
            )),
        ))
        .unwrap();
    socket
        .write_all(&pdata(
            1,
            &response_command(0xFF01, 0x0102),
            Some(&pending_dataset(b"MR\\CT", None, None)),
        ))
        .unwrap();
    socket
        .write_all(&pdata(1, &response_command(0x0000, 0x0101), None))
        .unwrap();

    let (kind, body) = read_pdu(&mut socket);
    assert_eq!(kind, 5);
    assert_eq!(body, [0; 4]);
    socket.write_all(&pdu(6, &[0; 4])).unwrap();
}

#[test]
fn study_root_cfind_counts_matches_and_modalities_without_retaining_identifiers() {
    let rows = fixture(success_server);
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.id, ID);
    assert_eq!(row.status, "risk_indicator");
    assert_eq!(row.severity, "low");
    assert_eq!(row.details["Matching studies"], ["2"]);
    assert_eq!(row.details["Modality types"], ["CT, MR"]);
    assert_eq!(
        row.details["Identifier-bearing attributes"],
        [
            "1 of 2 pending responses contained PatientName and/or PatientID attributes; values discarded"
        ]
    );
    assert!(row.details["C-FIND outcome"][0].contains("0x0000 (Success)"));
    assert_eq!(row.details["Association cleanup"], ["A-RELEASE confirmed"]);
    assert!(row.details["Peer implementation"][0].contains("2.25.123456789"));
    assert!(crate::protocol_checks::validate(&rows));
    let encoded = serde_json::to_string(&rows).unwrap();
    for secret in ["SECRET^NAME", "SECRETID"] {
        assert!(!encoded.contains(secret), "retained value: {secret}");
    }
}

#[test]
fn truncated_dimse_frames_produce_an_unassessed_row() {
    let rows = fixture(|mut socket| {
        let (kind, _) = read_pdu(&mut socket);
        assert_eq!(kind, 1);
        socket.write_all(&accepted_response()).unwrap();
        let _ = read_message(&mut socket);
        // Declare a 64-byte P-DATA body, then send four bytes and close.
        let mut header = vec![4u8, 0];
        header.extend(64u32.to_be_bytes());
        socket.write_all(&header).unwrap();
        socket.write_all(&[1, 0x03, 1, 0]).unwrap();
        socket.shutdown(std::net::Shutdown::Write).ok();
    });
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn association_and_command_parsers_reject_truncated_or_inconsistent_frames() {
    let association_body = &accepted_response()[6..];
    for length in 0..association_body.len() {
        assert!(association(&association_body[..length]).is_err());
    }
    assert!(association(association_body).is_ok());

    let response = response_command(0xFF00, 0x0102);
    for length in 0..response.len() {
        assert!(response_status(&response[..length]).is_err());
    }
    assert_eq!(response_status(&response).unwrap().status, 0xFF00);

    assert!(response_status(&response_with(0x0020, 1, 0x0102)).is_err());
    assert!(response_status(&response_with(0x8020, 2, 0x0102)).is_err());
    assert!(response_status(&response_with(0x8020, 1, 0x0103)).is_err());

    let dataset = pending_dataset(b"CT", Some(b"NAME"), Some(b"ID"));
    assert_eq!(dataset_summary(&[]).unwrap().attributes, 0);
    assert!(dataset_summary(&dataset[..9]).is_err());
    assert!(dataset_summary(&dataset[..dataset.len() - 1]).is_err());
    assert_eq!(dataset_summary(&dataset).unwrap().attributes, 3);
    assert!(dataset_summary(&[0x08, 0x00, 0x61, 0x00, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
}

#[test]
fn dimse_probe_rejects_non_unicast_and_cancellation_before_any_association() {
    let rows = run(
        endpoint("224.0.0.1:11112".parse().unwrap()),
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "not_assessed");
    assert!(rows[0].evidence.contains("not a unicast"));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let rows = run(endpoint(address), Duration::from_secs(1), &mut || false);
    assert!(rows.is_empty());
    assert!(matches!(
        listener.accept(),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock
    ));
}

#[test]
fn modality_and_status_helpers_are_bounded_and_explicit() {
    assert!(modality_token("CT"));
    assert!(modality_token("NM"));
    assert!(!modality_token("ct"));
    assert!(!modality_token(""));
    assert!(!modality_token("SECRET^NAME"));
    assert_eq!(status_meaning(0x0000), "Success");
    assert_eq!(status_meaning(0xFF01), "Pending warning");
    assert_eq!(status_meaning(0xA700), "Refused: out of resources");
    assert_eq!(status_meaning(0xC123), "Failed: unable to process");
    assert_eq!(status_meaning(0x1234), "Failure or unassigned status");
}
