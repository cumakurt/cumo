// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::collections::BTreeMap;
use std::net::{TcpListener, TcpStream};
use std::{
    io::{Read, Write},
    time::Duration,
};

fn status(version: &str, uam: Option<&str>) -> ResultRow {
    let mut details = BTreeMap::from([(
        "AFP version advertisements".to_string(),
        vec![version.to_string()],
    )]);
    if let Some(uam) = uam {
        details.insert(
            "User authentication module advertisements".to_string(),
            vec![uam.to_string()],
        );
    }
    ResultRow {
        id: "native-afp-server-info".into(),
        status: "observed".into(),
        details,
        ..Default::default()
    }
}

fn request(socket: &mut TcpStream) -> (u8, u16, Vec<u8>) {
    let mut head = [0; 16];
    socket.read_exact(&mut head).unwrap();
    assert_eq!(head[0], 0);
    assert_eq!(head[4..8], [0; 4]);
    assert_eq!(head[12..], [0; 4]);
    let length = u32::from_be_bytes(head[8..12].try_into().unwrap()) as usize;
    assert!(length <= MAX_REPLY);
    let mut body = vec![0; length];
    socket.read_exact(&mut body).unwrap();
    (head[1], u16::from_be_bytes([head[2], head[3]]), body)
}

fn response(socket: &mut TcpStream, command: u8, id: u16, code: i32, body: &[u8]) {
    let mut packet = frame(command, id, body);
    packet[0] = 1;
    packet[4..8].copy_from_slice(&code.to_be_bytes());
    socket.write_all(&packet).unwrap();
}

fn volume_record(flags: u8, name: &str) -> Vec<u8> {
    let mut record = vec![flags, name.len() as u8];
    record.extend_from_slice(name.as_bytes());
    record
}

fn volumes_body(names: &[(u8, &str)]) -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0, names.len() as u8];
    for (flags, name) in names {
        body.extend(volume_record(*flags, name));
    }
    body
}

fn entry(name: &str, is_directory: bool) -> Vec<u8> {
    let mut parameters = vec![0, 6, 0, 0, 0, 0];
    parameters.extend(NAME_HINT.to_be_bytes());
    parameters.extend((name.len() as u16).to_be_bytes());
    parameters.extend_from_slice(name.as_bytes());
    if parameters.len() % 2 == 1 {
        parameters.push(0);
    }
    let mut record = Vec::new();
    record.extend(((4 + parameters.len()) as u16).to_be_bytes());
    record.push(if is_directory { 0x80 } else { 0 });
    record.push(0);
    record.extend(parameters);
    record
}

fn entries_body(items: &[(&str, bool)]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(NAME_PARAMETER_BITMAP.to_be_bytes());
    body.extend(NAME_PARAMETER_BITMAP.to_be_bytes());
    body.extend((items.len() as u16).to_be_bytes());
    for (name, is_directory) in items {
        body.extend(entry(name, *is_directory));
    }
    body
}

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}

fn positive_fixture() -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let handle = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        let (command, id, body) = request(&mut socket);
        assert_eq!(command, DSI_OPEN_SESSION);
        assert_eq!(body, [1, 4, 0, 0, 4, 0]);
        response(&mut socket, DSI_OPEN_SESSION, id, 0, &[0, 4, 0, 1, 0, 0]);

        let (command, next, body) = request(&mut socket);
        assert_eq!(command, DSI_COMMAND);
        assert_eq!(next, id.wrapping_add(1));
        let mut login = vec![AFP_LOGIN, 6];
        login.extend_from_slice(b"AFP3.3");
        login.push(15);
        login.extend_from_slice(b"No User Authent");
        assert_eq!(body, login);
        response(&mut socket, DSI_COMMAND, next, 0, &[]);

        let (_, next, body) = request(&mut socket);
        assert_eq!(next, id.wrapping_add(2));
        assert_eq!(body, [AFP_GET_SERVER_PARMS]);
        response(
            &mut socket,
            DSI_COMMAND,
            next,
            0,
            &volumes_body(&[(0, "Public"), (0x80, "Archived"), (0, "Guest Share")]),
        );

        let (_, next, body) = request(&mut socket);
        assert_eq!(next, id.wrapping_add(3));
        let mut open = vec![AFP_OPEN_VOLUME, 0, 0, 0x20, 6];
        open.extend_from_slice(b"Public");
        open.push(0);
        assert_eq!(body, open);
        response(&mut socket, DSI_COMMAND, next, 0, &[0, 0x20, 0x12, 0x34]);

        let (_, next, body) = request(&mut socket);
        assert_eq!(next, id.wrapping_add(4));
        assert_eq!(body[0], AFP_ENUMERATE_EXT2);
        assert_eq!(body[1], 0);
        assert_eq!(word(&body, 2).unwrap(), 0x1234);
        assert_eq!(
            u32::from_be_bytes(body[4..8].try_into().unwrap()),
            ROOT_DIRECTORY_ID
        );
        assert_eq!(word(&body, 8).unwrap(), NAME_PARAMETER_BITMAP);
        assert_eq!(word(&body, 10).unwrap(), NAME_PARAMETER_BITMAP);
        assert_eq!(word(&body, 12).unwrap(), REQUEST_COUNT);
        assert_eq!(u32::from_be_bytes(body[14..18].try_into().unwrap()), 1);
        assert_eq!(
            u32::from_be_bytes(body[18..22].try_into().unwrap()) as usize,
            MAX_REPLY
        );
        assert_eq!(body[22], PATH_TYPE_UTF8);
        assert_eq!(
            u32::from_be_bytes(body[23..27].try_into().unwrap()),
            NAME_HINT
        );
        assert_eq!(word(&body, 27).unwrap(), 0);
        assert_eq!(body.len(), 29);
        response(
            &mut socket,
            DSI_COMMAND,
            next,
            0,
            &entries_body(&[("Report.txt", false), ("Shared", true), ("notes", false)]),
        );

        let (_, next, body) = request(&mut socket);
        assert_eq!(next, id.wrapping_add(5));
        assert_eq!(body, [AFP_CLOSE_VOLUME, 0, 0x12, 0x34]);
        response(&mut socket, DSI_COMMAND, next, 0, &[]);

        let (_, next, body) = request(&mut socket);
        assert_eq!(next, id.wrapping_add(6));
        assert_eq!(body, [AFP_LOGOUT]);
        response(&mut socket, DSI_COMMAND, next, 0, &[]);

        let (command, next, body) = request(&mut socket);
        assert_eq!(command, DSI_CLOSE_SESSION);
        assert_eq!(next, id.wrapping_add(7));
        assert!(body.is_empty());
        crate::native_transport_fixture::finish(socket);
    });
    (address, handle)
}

#[test]
fn guest_root_listing_retains_only_bounded_names_types_and_volume_context() {
    let (address, server) = positive_fixture();
    let row = run(
        endpoint(address),
        &status("AFP3.3", Some("No User Authent")),
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "observed");
    assert_eq!(row.severity, "info");
    assert_eq!(row.id, "native-afp-ls");
    assert_eq!(row.details["Selected volume advertisement"], ["Public"]);
    assert_eq!(
        row.details["Directory entries"],
        ["Report.txt (file)", "Shared (directory)", "notes (file)"]
    );
    assert!(row.details["Listing scope"][0].contains("no recursion"));
    let cleanup = &row.details["Cleanup assessment"][0];
    for needle in [
        "FPCloseVol acknowledged",
        "FP logout acknowledged",
        "DSI close session sent (true)",
    ] {
        assert!(cleanup.contains(needle), "missing {needle}");
    }
    assert!(row.evidence.contains("Explicit caller opt-in"));
    assert!(row.evidence.contains("At most 32 entries"));
    let serialized = serde_json::to_string(&row).unwrap();
    for needle in ["Archived", "Guest Share", "4660", "PRIVATE"] {
        assert!(!serialized.contains(needle), "leaked {needle}");
    }
    assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
}

#[test]
fn gating_cancellation_tls_and_non_unicast_endpoints_never_open_a_session() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();

    let missing = run(
        endpoint(address),
        &status("AFP3.3", None),
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(missing.status, "not_assessed");
    assert!(listener.accept().is_err());

    let unsupported = run(
        endpoint(address),
        &status("AFP2.2", Some("No User Authent")),
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(unsupported.status, "not_assessed");
    assert!(listener.accept().is_err());

    let cancelled = run(
        endpoint(address),
        &status("AFP3.3", Some("No User Authent")),
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(cancelled.status, "not_assessed");
    assert!(cancelled.evidence.contains("cancelled"));
    assert!(listener.accept().is_err());

    let multicast = run(
        endpoint("239.255.255.250:548".parse().unwrap()),
        &status("AFP3.3", Some("No User Authent")),
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(multicast.status, "not_assessed");
    assert!(multicast.evidence.contains("not a unicast"));

    let mut tls = endpoint("127.0.0.1:548".parse().unwrap());
    tls.tls = true;
    let secured = run(
        tls,
        &status("AFP3.3", Some("No User Authent")),
        Duration::from_secs(1),
        &mut || true,
    );
    assert_eq!(secured.status, "not_assessed");
    assert!(crate::protocol_checks::validate(&[
        missing,
        unsupported,
        cancelled,
        multicast,
        secured
    ]));
}

#[test]
fn guest_login_denial_stops_before_volume_selection_or_open() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (_, id, _) = request(&mut socket);
        response(&mut socket, DSI_OPEN_SESSION, id, 0, &[0, 4, 0, 1, 0, 0]);
        let (_, id, _) = request(&mut socket);
        response(&mut socket, DSI_COMMAND, id, -5002, &[]);
        let (_, id, body) = request(&mut socket);
        assert_eq!(body, [AFP_LOGOUT]);
        response(&mut socket, DSI_COMMAND, id, 0, &[]);
        let (_, _, body) = request(&mut socket);
        assert!(body.is_empty());
        crate::native_transport_fixture::finish(socket);
    });
    let row = run(
        endpoint(address),
        &status("AFP3.3", Some("No User Authent")),
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.details["Guest login code"], ["-5002"]);
    assert!(!row.details.contains_key("Selected volume advertisement"));
    assert!(!row.details.contains_key("Directory entries"));
    assert!(row.details["Cleanup assessment"][0].contains("FP logout acknowledged"));
}

#[test]
fn enumeration_denial_reports_the_code_and_still_closes_the_volume() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let (_, id, _) = request(&mut socket);
        response(&mut socket, DSI_OPEN_SESSION, id, 0, &[0, 4, 0, 1, 0, 0]);
        let (_, id, _) = request(&mut socket);
        response(&mut socket, DSI_COMMAND, id, 0, &[]);
        let (_, id, _) = request(&mut socket);
        response(
            &mut socket,
            DSI_COMMAND,
            id,
            0,
            &volumes_body(&[(0, "Public")]),
        );
        let (_, id, _) = request(&mut socket);
        response(&mut socket, DSI_COMMAND, id, 0, &[0, 0x20, 0x12, 0x34]);
        let (_, id, body) = request(&mut socket);
        assert_eq!(body[0], AFP_ENUMERATE_EXT2);
        response(&mut socket, DSI_COMMAND, id, -5012, &[]);
        let (_, id, body) = request(&mut socket);
        assert_eq!(body[0], AFP_CLOSE_VOLUME);
        response(&mut socket, DSI_COMMAND, id, 0, &[]);
        let (_, id, _) = request(&mut socket);
        response(&mut socket, DSI_COMMAND, id, 0, &[]);
        let (_, _, body) = request(&mut socket);
        assert!(body.is_empty());
        crate::native_transport_fixture::finish(socket);
    });
    let row = run(
        endpoint(address),
        &status("AFP3.3", Some("No User Authent")),
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert_eq!(row.details["Directory enumeration code"], ["-5012"]);
    assert!(row.details["Cleanup assessment"][0].contains("FPCloseVol acknowledged"));
    assert!(!row.details.contains_key("Directory entries"));
}

#[test]
fn oversized_and_uncorrelated_dsi_replies_are_not_assessed() {
    for wrong_id in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let (_, id, _) = request(&mut socket);
            let mut head = vec![1, DSI_OPEN_SESSION];
            head.extend((if wrong_id { id.wrapping_add(1) } else { id }).to_be_bytes());
            head.extend([0; 4]);
            head.extend(if wrong_id { 0u32 } else { 9000u32 }.to_be_bytes());
            head.extend([0; 4]);
            socket.write_all(&head).unwrap();
            if !wrong_id {
                socket.write_all(&[0]).unwrap();
            }
        });
        let row = run(
            endpoint(address),
            &status("AFP3.3", Some("No User Authent")),
            Duration::from_secs(1),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(row.status, "not_assessed", "wrong_id={wrong_id}");
        assert!(!row.details.contains_key("Directory entries"));
    }
}

#[test]
fn entry_parser_rejects_truncation_and_malformed_records() {
    let good = entries_body(&[("Report.txt", false), ("Shared", true), ("notes", false)]);
    assert_eq!(entries(&good).unwrap().len(), 3);
    for end in 0..good.len() {
        assert!(entries(&good[..end]).is_err(), "prefix {end}");
    }
    assert!(entries(&entries_body(&[])).unwrap().is_empty());

    let mut invalid = good.clone();
    invalid[0] = 0;
    assert!(entries(&invalid).is_err());

    let mut invalid = good.clone();
    invalid[4..6].copy_from_slice(&33u16.to_be_bytes());
    assert!(entries(&invalid).is_err());

    let start = 6;
    let mut invalid = good.clone();
    invalid[start..start + 2].copy_from_slice(&21u16.to_be_bytes());
    assert!(entries(&invalid).is_err());

    for at in [start + 2, start + 3] {
        let mut invalid = good.clone();
        invalid[at] = if at == start + 2 { 0x40 } else { 1 };
        assert!(entries(&invalid).is_err());
    }

    let mut invalid = good.clone();
    invalid[start + 4..start + 6].copy_from_slice(&7u16.to_be_bytes());
    assert!(entries(&invalid).is_err());

    let mut invalid = good.clone();
    invalid[start + 14..start + 16].copy_from_slice(&0u16.to_be_bytes());
    assert!(entries(&invalid).is_err());

    let mut invalid = good.clone();
    invalid[start + 14..start + 16].copy_from_slice(&256u16.to_be_bytes());
    assert!(entries(&invalid).is_err());

    for byte in [0xffu8, 0x01, b'/'] {
        let mut invalid = good.clone();
        invalid[start + 16] = byte;
        assert!(entries(&invalid).is_err(), "name byte {byte}");
    }

    let mut invalid = good.clone();
    invalid.push(0);
    assert!(entries(&invalid).is_err());

    let mut invalid = good.clone();
    invalid[start..start + 2].copy_from_slice(&200u16.to_be_bytes());
    assert!(entries(&invalid).is_err());

    let mut invalid = good;
    invalid[start..start + 2].copy_from_slice(&4u16.to_be_bytes());
    assert!(entries(&invalid).is_err());
}

#[test]
fn odd_name_padding_and_name_validation_are_bounded() {
    let odd = entries_body(&[("abc", false)]);
    assert_eq!(entries(&odd).unwrap()[0].name, "abc");
    let mut invalid = odd.clone();
    let length = usize::from(word(&invalid, 6).unwrap());
    let padding = 6 + length - 1;
    assert_eq!(invalid[padding], 0);
    invalid[padding] = 1;
    assert!(entries(&invalid).is_err());

    for name in [".", "..", "a/b", "a\\b", "bad\u{1}"] {
        assert!(
            entries(&entries_body(&[(name, false)])).is_err(),
            "name {name}"
        );
    }
}

#[test]
fn volume_and_display_parsers_reject_unbounded_or_ambiguous_records() {
    let body = volumes_body(&[(0, "Public"), (0x80, "Archived")]);
    let parsed = volumes(&body).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].name, b"Public");
    assert!(!parsed[0].password_protected);
    assert!(parsed[1].password_protected);
    assert!(volumes(&volumes_body(&[])).unwrap().is_empty());

    let mut invalid = body.clone();
    invalid[5] = 0x40;
    assert!(volumes(&invalid).is_err());

    let mut invalid = body.clone();
    invalid[6] = 0;
    assert!(volumes(&invalid).is_err());

    for end in 0..body.len() {
        assert!(volumes(&body[..end]).is_err(), "prefix {end}");
    }
    assert!(volumes(&[0, 0, 0, 0, 65]).is_err());
    assert!(volumes(b"\0\0\0\0\x01\0\x03a\0b").is_err());

    assert_eq!(display_name(b"Public").unwrap(), "Public");
    assert_eq!(display_name(&[0x8e]).unwrap(), "é");
    assert!(display_name(b"").is_err());
    assert!(display_name(b"a/b").is_err());
    assert!(display_name(&[0x01]).is_err());
    assert!(display_name(&[0u8]).is_err());
}

#[test]
fn frame_and_request_bounds_are_deterministic() {
    let packet = frame(DSI_COMMAND, 0x1234, &[1, 2, 3]);
    assert_eq!(&packet[..2], &[0, DSI_COMMAND]);
    assert_eq!(&packet[2..4], &[0x12, 0x34]);
    assert_eq!(&packet[8..12], &[0, 0, 0, 3]);
    assert_eq!(&packet[16..], &[1, 2, 3]);
    assert_eq!(MAX_ENTRIES, usize::from(REQUEST_COUNT));
}
