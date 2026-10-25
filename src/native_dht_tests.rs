// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn reply(transaction: &[u8], nodes: Option<&[u8]>, id: &[u8]) -> Vec<u8> {
    let mut bytes = b"d1:rd2:id".to_vec();
    native_bencode::string(id, &mut bytes);
    if let Some(nodes) = nodes {
        bytes.extend(b"5:nodes");
        native_bencode::string(nodes, &mut bytes);
    }
    bytes.extend(b"e1:t");
    native_bencode::string(transaction, &mut bytes);
    bytes.extend(b"1:y1:re");
    bytes
}
#[test]
fn krpc_encoding_matches_method_arguments_and_only_displays_bounded_contacts() {
    let id = [1; 20];
    let transaction = [2; 8];
    for find in [false, true] {
        let bytes = request(&id, &transaction, find);
        let parsed = native_bencode::parse(&bytes).unwrap();
        let top = parsed.dictionary().unwrap();
        assert_eq!(field(top, b"y").unwrap().bytes().unwrap(), b"q");
        assert_eq!(
            field(top, b"q").unwrap().bytes().unwrap(),
            if find {
                b"find_node".as_slice()
            } else {
                b"ping"
            }
        );
        assert_eq!(field(top, b"t").unwrap().bytes().unwrap(), transaction);
        let args = field(top, b"a").unwrap().dictionary().unwrap();
        assert_eq!(field(args, b"id").unwrap().bytes().unwrap(), id);
        assert_eq!(args.len(), if find { 3 } else { 1 });
        if find {
            assert_eq!(field(args, b"target").unwrap().bytes().unwrap(), id);
        }
    }
    let mut contact = vec![7; 20];
    contact.extend([192, 0, 2, 9, 0x1a, 0xe1]);
    let bytes = reply(&transaction, Some(&contact), &id);
    let Reply::Response { records, .. } = parse(&bytes, &transaction, true, Some(&id)).unwrap()
    else {
        panic!()
    };
    assert!(
        records
            .iter()
            .any(|r| r.value.contains("192.0.2.9; port 6881"))
    );
    assert!(!records.iter().any(|r| r.value.contains("070707")));
    for cut in 0..bytes.len() {
        assert!(parse(&bytes[..cut], &transaction, true, Some(&id)).is_err());
    }
    assert!(parse(&bytes, &[3; 8], true, Some(&id)).is_err());
    assert!(parse(&bytes, &transaction, true, Some(&[4; 20])).is_err());
    assert!(contacts(&[0; 25], false).is_err());
    assert!(contacts(&[0; 26], false).is_err());
}
#[test]
fn selected_udp_dispatch_uses_exactly_ping_and_find_node_and_never_contacts_returned_addresses() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut previous = None;
        let mut transactions = BTreeSet::new();
        let mut node = None;
        for find in [false, true] {
            let mut buffer = [0; 1024];
            let (size, peer) = socket.recv_from(&mut buffer).unwrap();
            if let Some(previous) = previous {
                assert_eq!(peer, previous);
            }
            previous = Some(peer);
            let message = native_bencode::parse(&buffer[..size]).unwrap();
            let top = message.dictionary().unwrap();
            let transaction = field(top, b"t").unwrap().bytes().unwrap();
            assert!(transactions.insert(transaction.to_vec()));
            assert_eq!(
                field(top, b"q").unwrap().bytes().unwrap(),
                if find {
                    b"find_node".as_slice()
                } else {
                    b"ping"
                }
            );
            let arguments = field(top, b"a").unwrap().dictionary().unwrap();
            let sender = field(arguments, b"id").unwrap().bytes().unwrap();
            if let Some(node) = node.as_ref() {
                assert_eq!(sender, node);
            } else {
                node = Some(sender.to_vec());
            }
            let mut contact = vec![9; 20];
            contact.extend([192, 0, 2, 99, 0, 80]);
            socket
                .send_to(
                    &reply(
                        transaction,
                        if find { Some(&contact) } else { None },
                        &[6; 20],
                    ),
                    peer,
                )
                .unwrap();
        }
        socket.set_nonblocking(true).unwrap();
        assert!(socket.recv_from(&mut [0; 1024]).is_err());
    });
    let observation = probe_on(
        Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(observation.status, "responded");
    assert!(
        observation
            .records
            .iter()
            .any(|r| r.value.contains("192.0.2.99"))
    );
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation],
            ..Default::default()
        })
        .is_ok()
    );
}
#[test]
fn cancelled_or_malformed_later_inventory_does_not_invent_a_peer_or_port_state() {
    let observation = probe_on(
        Endpoint {
            address: "127.0.0.1:1".parse().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(observation.status, "unknown");
    let error = b"d1:eli204e14:PRIVATE_ERRORe1:t8:123456781:y1:ee";
    assert!(parse(error, b"12345678", true, None).is_err());
    let mut error = b"d1:eli204e".to_vec();
    native_bencode::string(b"PRIVATE_ERROR", &mut error);
    error.extend(b"e1:t8:123456781:y1:ee");
    assert!(matches!(
        parse(&error, b"12345678", true, None).unwrap(),
        Reply::Denied(204)
    ));
}
