// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn word(value: u16, little: bool) -> [u8; 2] {
    if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    }
}
fn number(value: u32, little: bool) -> [u8; 4] {
    if little {
        value.to_le_bytes()
    } else {
        value.to_be_bytes()
    }
}
fn tiff(little: bool) -> Vec<u8> {
    let mut bytes = if little {
        b"II".to_vec()
    } else {
        b"MM".to_vec()
    };
    bytes.extend(word(42, little));
    bytes.extend(number(8, little));
    bytes.extend(word(6, little));
    for (tag, kind, length, value) in [
        (0x010f, 2, 8, number(86, little)),
        (0x0110, 2, 5, number(94, little)),
        (0x0131, 2, 4, *b"1.0\0"),
        (0x0112, 3, 1, {
            let v = word(6, little);
            [v[0], v[1], 0, 0]
        }),
        (0x013b, 2, 15, number(100, little)),
        (0x8825, 4, 1, number(0xfffffff0, little)),
    ] {
        bytes.extend(word(tag, little));
        bytes.extend(word(kind, little));
        bytes.extend(number(length, little));
        bytes.extend(value);
    }
    bytes.extend(number(0, little));
    assert_eq!(bytes.len(), 86);
    bytes.extend(b"Fixture\0Unit\0\0PRIVATE_PERSON\0");
    bytes
}
fn segment(out: &mut Vec<u8>, marker: u8, bytes: &[u8]) {
    out.extend([0xff, marker]);
    out.extend(((bytes.len() + 2) as u16).to_be_bytes());
    out.extend(bytes);
}
fn image(little: bool) -> Vec<u8> {
    let mut bytes = vec![0xff, 0xd8];
    let mut app = b"Exif\0\0".to_vec();
    app.extend(tiff(little));
    segment(&mut bytes, 0xe1, &app);
    segment(&mut bytes, 0xc0, &[8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
    segment(&mut bytes, 0xda, &[1, 1, 0, 0, 63, 0]);
    bytes.extend([0, 0xff, 0, 1, 0xff, 0xd9]);
    bytes
}
#[test]
fn little_and_big_endian_ifd0_retain_only_selected_equipment_fields_without_private_subdirectory_reads()
 {
    for little in [true, false] {
        let row = assess(
            "/selected.JPG?token=PRIVATE",
            200,
            Some("image/jpeg"),
            &image(little),
        );
        assert_eq!(row.status, "observed");
        assert_eq!(row.details["Equipment make advertisement"], ["Fixture"]);
        assert_eq!(row.details["Equipment model advertisement"], ["Unit"]);
        assert_eq!(row.details["Orientation advertisement"], ["6"]);
        assert_eq!(row.details["Image software advertisement"], ["1.0"]);
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
#[test]
fn truncated_ambiguous_bad_offset_bad_type_and_oversized_profiles_are_unassessed() {
    let good = image(true);
    for end in 0..good.len() {
        assert!(jpeg(&good[..end]).is_none(), "cut {end}");
    }
    let mut bad = tiff(true);
    bad[18..22].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(exif(&bad).is_none());
    let mut bad = tiff(true);
    bad[12..14].copy_from_slice(&4u16.to_le_bytes());
    assert!(exif(&bad).is_none());
    let mut bad = tiff(true);
    bad[22..24].copy_from_slice(&0x010fu16.to_le_bytes());
    assert!(exif(&bad).is_none());
    let mut trailing = good.clone();
    trailing.push(0);
    assert!(jpeg(&trailing).is_none());
    let mut duplicate = vec![0xff, 0xd8];
    let mut app = b"Exif\0\0".to_vec();
    app.extend(tiff(true));
    segment(&mut duplicate, 0xe1, &app);
    duplicate.extend(&good[2..]);
    assert!(jpeg(&duplicate).is_none());
    for (status, mime) in [
        (200, None),
        (200, Some("text/plain")),
        (302, Some("image/jpeg")),
        (403, Some("image/jpeg")),
    ] {
        assert_eq!(
            assess("/photo.jpg", status, mime, &good).status,
            "not_assessed"
        );
    }
    assert_eq!(
        assess("/photo.png", 200, Some("image/jpeg"), &good).status,
        "not_assessed"
    );
    assert!(jpeg(&vec![0; 32769]).is_none());
}
#[test]
fn selected_image_wire_fetch_is_exact_and_never_crawls_an_image_link_or_retains_query_values() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for method in ["HEAD", "OPTIONS", "GET"] {
            let (mut peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(std::time::Duration::from_secs(2)))
                .unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                peer.read_exact(&mut byte).unwrap();
                head.push(byte[0]);
                assert!(head.len() < 8192);
            }
            assert!(String::from_utf8(head).unwrap().starts_with(&format!(
                "{method} /photo.jpg?token=PRIVATE_IMAGE HTTP/1.1\r\n"
            )));
            let body = if method == "GET" { image(true) } else { vec![] };
            write!(peer,"HTTP/1.1 200 OK\r\nContent-Type: image/jpeg\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
            peer.write_all(&body).unwrap();
        }
    });
    let host = format!(
        "http://127.0.0.1:{}/photo.jpg?token=PRIVATE_IMAGE",
        address.port()
    );
    let rows = crate::native_http::run(
        address,
        &host,
        "http",
        "",
        std::time::Duration::from_secs(1),
        false,
        || true,
    );
    server.join().unwrap();
    let row = rows
        .iter()
        .find(|r| r.id == "native-http-selected-image-metadata")
        .unwrap();
    assert_eq!(row.status, "observed");
    assert!(
        !serde_json::to_string(row)
            .unwrap()
            .contains("PRIVATE_IMAGE")
    );
    assert!(crate::protocol_checks::validate(&rows));
}
