// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::io::{Read, Write};
fn fixture() -> Vec<u8> {
    let text = include_str!("native_rmi_packet.hex").trim();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn independently_serialized_string_array_handles_modified_utf8_without_class_loading() {
    let bytes = fixture();
    let values = names(&bytes).unwrap().unwrap();
    assert_eq!(
        values,
        [
            "service/main",
            "unicode/🚀",
            "service/main",
            "https://PRIVATE.invalid/PRIVATE"
        ]
    );
    for length in 0..bytes.len() {
        assert!(names(&bytes[..length]).is_err());
    }
    for invalid in [
        vec![0],
        vec![0xc1, 0x81],
        vec![0xed, 0xa0, 0x80],
        vec![0xf0, 0x9f, 0x9a, 0x80],
        vec![0xe0, 0x80, 0x80],
        vec![0xc2, 0x7f],
    ] {
        assert!(modified(&invalid).is_err());
    }
    assert_eq!(modified(&[0xc0, 0x80]).unwrap(), "\0");
    let mut bad = bytes.clone();
    bad.push(0x70);
    assert!(names(&bad).is_err());
    let mut bad = bytes.clone();
    bad[22] = 0x73;
    assert!(names(&bad).is_err());
    let mut bad = bytes.clone();
    let at = bad
        .windows(5)
        .position(|w| w == [0x71, 0, 0x7e, 0, 2])
        .unwrap();
    bad[at + 4] = 1;
    assert!(names(&bad).is_err());
    let mut exception = bytes;
    exception[7] = 2;
    assert!(names(&exception).unwrap().is_none());
    assert_eq!(CALL.len(), 48);
    assert_eq!(&CALL[..14], b"JRMI\0\x02\x4c\x50\xac\xed\0\x05\x77\x22");
    assert_eq!(&CALL[14..36], &[0; 22]);
    assert_eq!(&CALL[36..40], &1i32.to_be_bytes());
    assert_eq!(&CALL[40..], &0x44154dc9d4e63bdfu64.to_be_bytes());
}
#[test]
fn only_fixed_list_call_is_sent_without_lookup_dgc_or_returned_endpoint_connections() {
    let rows = crate::native_transport_fixture::run("RMI registry", |mut stream| {
        let mut call = vec![0; 48];
        stream.read_exact(&mut call).unwrap();
        assert_eq!(call, CALL);
        for chunk in fixture().chunks(3) {
            stream.write_all(chunk).unwrap();
        }
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        crate::native_transport_fixture::finish(stream);
    });
    let row = &rows[0];
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Advertised binding count"], ["4"]);
    assert_eq!(
        row.details["Advertised binding names"],
        ["service/main", "unicode/🚀", "service/main"]
    );
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
    assert_eq!(
        crate::native_inventory::confirmed_protocol(&rows),
        Some("RMI registry")
    );
}
#[test]
fn malformed_object_and_exception_returns_never_deserialize_classes_or_infer_registry_access() {
    for mode in 0..3 {
        let rows = crate::native_transport_fixture::run("Java-RMI", move |mut stream| {
            let mut call = vec![0; 48];
            stream.read_exact(&mut call).unwrap();
            let mut bytes = fixture();
            match mode {
                0 => bytes[7] = 2,
                1 => bytes[22] = 0x73,
                _ => {
                    bytes.pop();
                }
            }
            stream.write_all(&bytes).unwrap();
            stream.shutdown(std::net::Shutdown::Write).unwrap();
            crate::native_transport_fixture::finish(stream);
        });
        assert_eq!(rows[0].status, "not_assessed");
        assert_eq!(crate::native_inventory::confirmed_protocol(&rows), None);
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    assert!(matches!(
        run(
            Endpoint {
                address: listener.local_addr().unwrap(),
                host: "selected.invalid",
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
#[test]
#[ignore = "requires local Java source launcher and loopback RMI registry"]
fn real_java_registry_returns_names_without_any_object_lookup_or_deserialization() {
    use std::{
        io::{BufRead, BufReader},
        process::{Command, Stdio},
    };
    struct Running(std::process::Child);
    impl Drop for Running {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let fixture = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/RmiRegistryFixture.java");
    let mut running = Running(
        Command::new("java")
            .arg(fixture)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut output = BufReader::new(running.0.stdout.take().unwrap());
    let mut port = String::new();
    output.read_line(&mut port).unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    let rows = crate::native_inventory::run(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        "RMI registry",
        Duration::from_secs(1),
        || true,
    );
    assert_eq!(rows[0].status, "observed");
    assert_eq!(rows[0].details["Advertised binding count"], ["3"]);
    let bindings = &rows[0].details["Advertised binding names"];
    assert!(bindings.contains(&"service/main".into()));
    assert!(bindings.contains(&"unicode/🚀".into()));
    assert_eq!(bindings.len(), 2);
    assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    assert!(crate::protocol_checks::validate(&rows));
    running.0.stdin.take().unwrap().write_all(b"\n").unwrap();
    assert!(running.0.wait().unwrap().success());
}
#[test]
fn array_limits_block_boundaries_and_codebase_annotations_cannot_expand_the_decoder_scope() {
    let bytes = fixture();
    let first = bytes
        .windows(15)
        .position(|window| window == b"\x74\x00\x0cservice/main")
        .unwrap();
    for count in [0u32, 32, 128, 129] {
        let mut packet = bytes[..first - 4].to_vec();
        packet.extend(count.to_be_bytes());
        for index in 0..count {
            let name = format!("binding/{index}");
            packet.push(0x74);
            packet.extend((name.len() as u16).to_be_bytes());
            packet.extend(name.as_bytes());
        }
        if count > 128 {
            assert!(matches!(names(&packet), Err(Error::ByteLimit)));
        } else {
            assert_eq!(names(&packet).unwrap().unwrap().len(), count as usize);
        }
    }
    let mut split = bytes[..5].to_vec();
    split.extend([0x77, 1, bytes[7], 0x77, 14]);
    split.extend(&bytes[8..]);
    assert_eq!(names(&split).unwrap(), names(&bytes).unwrap());
    let mut long = bytes[..first].to_vec();
    long.push(0x7c);
    long.extend(12u64.to_be_bytes());
    long.extend(&bytes[first + 3..]);
    assert_eq!(names(&long).unwrap(), names(&bytes).unwrap());
    let annotation = first - 7;
    assert_eq!(&bytes[annotation..annotation + 3], &[0x70, 0x78, 0x70]);
    let codebase = b"https://PRIVATE.invalid/classes";
    let mut code = bytes[..annotation].to_vec();
    code.push(0x74);
    code.extend((codebase.len() as u16).to_be_bytes());
    code.extend(codebase);
    code.extend(&bytes[annotation + 1..]);
    assert!(matches!(names(&code), Err(Error::InvalidResponse)));
}

fn metadata_fixture(proxy: bool) -> Vec<u8> {
    // Captured from the independent ObjectOutputStream fixture in
    // tests/fixtures/RmiMetadataFixture.java, including real superclass UIDs.
    let text = if proxy {
        include_str!("native_rmi_metadata_proxy.hex")
    } else {
        include_str!("native_rmi_metadata_static.hex")
    }
    .trim();
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn independent_java_static_and_dynamic_stubs_supply_inert_class_interface_codebase_and_reference_metadata()
 {
    for proxy in [false, true] {
        let bytes = metadata_fixture(proxy);
        let value = metadata::parse(&bytes).unwrap().unwrap();
        assert!(
            value
                .classes
                .contains(&"java.rmi.server.RemoteObject".into())
        );
        assert_eq!(value.codebases, ["https://example.invalid/classes/"]);
        assert!(
            value
                .reference
                .contains("UnicastRef2 advertised host=192.0.2.44")
        );
        assert_eq!(
            value.interfaces,
            if proxy {
                vec!["RmiMetadataFixture$Sample"]
            } else {
                vec![]
            }
        );
        for length in 0..bytes.len() {
            assert!(metadata::parse(&bytes[..length]).is_err());
        }
        let mut trailing = bytes.clone();
        trailing.push(0x70);
        assert!(metadata::parse(&trailing).is_err());
        // Unsupported factory/class/custom-data graphs cannot become generic deserialization.
        let at = bytes.windows(11).position(|w| w == b"UnicastRef2").unwrap() + 11;
        let mut factory = bytes.clone();
        factory[at] = 1;
        assert!(metadata::parse(&factory).is_err());
        let at = bytes
            .windows(28)
            .position(|w| w == b"java.rmi.server.RemoteObject")
            .unwrap();
        let mut uid = bytes.clone();
        uid[at + 28] ^= 1;
        assert!(metadata::parse(&uid).is_err());
        let mut exception = bytes;
        exception[7] = 2;
        assert!(metadata::parse(&exception).unwrap().is_none());
    }
    let call = lookup_call("unicode/🚀").unwrap();
    assert_eq!(&call[..36], &CALL[..36]);
    assert_eq!(&call[36..40], &2i32.to_be_bytes());
    assert_eq!(&call[40..48], &CALL[40..]);
    assert_eq!(call[48], 0x74);
    assert_eq!(modified(&call[51..]).unwrap(), "unicode/🚀");
}

#[test]
fn bounded_dump_looks_up_only_selected_registry_bindings_and_retains_prior_metadata_on_failure() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for index in 0..3 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut call = vec![0; 48];
            stream.read_exact(&mut call).unwrap();
            if index == 0 {
                assert_eq!(call, CALL);
                stream.write_all(&fixture()).unwrap();
            } else {
                assert_eq!(&call[..36], &CALL[..36]);
                assert_eq!(&call[36..40], &2i32.to_be_bytes());
                assert_eq!(&call[40..], &CALL[40..]);
                let mut header = [0; 3];
                stream.read_exact(&mut header).unwrap();
                assert_eq!(header[0], 0x74);
                let mut name = vec![0; u16::from_be_bytes([header[1], header[2]]) as usize];
                stream.read_exact(&mut name).unwrap();
                assert_eq!(
                    modified(&name).unwrap(),
                    if index == 1 {
                        "service/main"
                    } else {
                        "unicode/🚀"
                    }
                );
                let mut bytes = metadata_fixture(index == 1);
                if index == 2 {
                    bytes.pop();
                }
                stream.write_all(&bytes).unwrap();
            }
            crate::native_transport_fixture::finish(stream);
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let row = run_dumpregistry(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        Duration::from_secs(2),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.id, "native-rmi-registry-dump");
    assert_eq!(row.status, "observed");
    assert_eq!(row.details["Advertised binding count"], ["4"]);
    assert_eq!(
        row.details["Advertised binding names"],
        ["service/main", "unicode/🚀"]
    );
    assert!(
        row.details["Binding #1 metadata"].contains(&"Interface: RmiMetadataFixture$Sample".into())
    );
    assert!(row.details["Binding #2 lookup"][0].starts_with("Not assessed:"));
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn eight_successful_binding_metadata_lookups_stay_within_result_schema_bounds() {
    let base = fixture();
    let first = base
        .windows(15)
        .position(|w| w == b"\x74\x00\x0cservice/main")
        .unwrap();
    let mut list = base[..first - 4].to_vec();
    list.extend(8u32.to_be_bytes());
    for index in 0..8 {
        let name = format!("service/{index}");
        list.push(0x74);
        list.extend((name.len() as u16).to_be_bytes());
        list.extend(name.as_bytes());
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for index in 0..=8 {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut call = vec![0; 48];
            stream.read_exact(&mut call).unwrap();
            if index == 0 {
                assert_eq!(call, CALL);
                stream.write_all(&list).unwrap();
            } else {
                assert_eq!(&call[36..40], &2i32.to_be_bytes());
                let mut header = [0; 3];
                stream.read_exact(&mut header).unwrap();
                let mut name = vec![0; u16::from_be_bytes([header[1], header[2]]) as usize];
                stream.read_exact(&mut name).unwrap();
                assert_eq!(modified(&name).unwrap(), format!("service/{}", index - 1));
                stream.write_all(&metadata_fixture(index % 2 == 0)).unwrap();
            }
            crate::native_transport_fixture::finish(stream);
        }
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
    });
    let row = run_dumpregistry(
        Endpoint {
            address,
            host: "selected.invalid",
            interface: "",
            tls: false,
        },
        Duration::from_secs(3),
        &mut || true,
    )
    .unwrap();
    server.join().unwrap();
    assert_eq!(row.details.len(), 11);
    for index in 1..=8 {
        let values = &row.details[&format!("Binding #{index} metadata")];
        assert!(
            values
                .iter()
                .any(|v| v.starts_with("Reference advertisement: UnicastRef2"))
        );
        assert!(values.len() <= 128 && values.iter().all(|v| v.len() <= 512));
    }
    assert!(crate::protocol_checks::validate(&[row]));
}
