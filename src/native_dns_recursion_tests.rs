// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn response(request: &[u8], code: u8, available: bool) -> Vec<u8> {
    let mut bytes = request.to_vec();
    bytes[2] |= 0x80;
    bytes[3] = code | if available { 0x80 } else { 0 };
    bytes
}
#[test]
fn dns_recursion_pair_is_pinned_correlated_and_does_not_claim_ra_proves_upstream_lookups() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let address = socket.local_addr().unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 1024];
        let mut previous = None;
        for recursive in [false, true] {
            let (length, peer) = socket.recv_from(&mut bytes).unwrap();
            let query = &bytes[..length];
            assert_eq!(query[2], u8::from(recursive));
            assert_eq!(&query[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]);
            assert_eq!(&query[12..], b"\x07example\x03com\0\0\x01\0\x01");
            if let Some((old_peer, old_id)) = previous {
                assert_eq!(old_peer, peer);
                assert_ne!(old_id, &query[..2]);
            }
            previous = Some((peer, query[..2].to_vec()));
            socket
                .send_to(
                    &response(query, if recursive { 0 } else { 5 }, recursive),
                    peer,
                )
                .unwrap();
        }
    });
    let records = inventory(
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
    assert!(
        records
            .iter()
            .any(|record| record.name == "RD=0 reply" && record.value.contains("rcode=5"))
    );
    assert!(
        records
            .iter()
            .any(|record| record.name == "Recursive query assessment"
                && record.value.contains("cannot be distinguished"))
    );
    assert_eq!(records.len(), 4);
}
#[test]
fn dns_recursion_rejects_wrong_transaction_question_flags_lengths_and_typed_address_sizes() {
    let query = request(7, true);
    let good = response(&query, 0, true);
    assert!(parse(&good, 7, true).is_ok());
    assert!(parse(&good, 8, true).is_err());
    assert!(parse(&good, 7, false).is_err());
    for offset in [2, 3, 5, 12, query.len() - 1] {
        let mut wrong = good.clone();
        wrong[offset] ^= 0x40;
        assert!(parse(&wrong, 7, true).is_err(), "offset={offset}");
    }
    let mut extra = good.clone();
    extra.push(0);
    assert!(parse(&extra, 7, true).is_err());
    let mut bad_address = good;
    bad_address[7] = 1;
    bad_address.extend_from_slice(&[0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 3, 1, 2, 3]);
    assert!(parse(&bad_address, 7, true).is_err());
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let records = inventory(
        Endpoint {
            address: socket.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        },
        Duration::from_secs(1),
        &mut || false,
    );
    assert_eq!(records[0].value, "Diagnostic cancelled");
}
