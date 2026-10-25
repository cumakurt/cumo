// SPDX-License-Identifier: AGPL-3.0-only
//! NAT-PMP external address advertisement only; never creates or deletes mappings.
use crate::advanced::{Record, UdpObservation};
pub fn query(port: u16) -> Option<Vec<u8>> {
    (port == 5351).then(|| vec![0, 0])
}
pub fn classify(port: u16, request: &[u8], reply: &[u8]) -> Option<UdpObservation> {
    if port != 5351 || request != [0, 0] || reply.len() != 12 || reply[..2] != [0, 128] {
        return None;
    }
    let result = u16::from_be_bytes(reply[2..4].try_into().ok()?);
    let epoch = u32::from_be_bytes(reply[4..8].try_into().ok()?);
    let mut records = vec![
        Record {
            kind: "NAT-PMP".into(),
            name: "result_code".into(),
            value: result.to_string(),
        },
        Record {
            kind: "NAT-PMP".into(),
            name: "epoch_seconds".into(),
            value: epoch.to_string(),
        },
    ];
    if result == 0 {
        records.push(Record {
            kind: "NAT-PMP".into(),
            name: "external_ipv4_advertisement".into(),
            value: std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&reply[8..12]).ok()?).to_string(),
        });
    }
    Some(UdpObservation {port,status:"responded".into(),protocol:"NAT-PMP".into(),records,evidence:"Complete external-address opcode reply from the selected UDP peer. NAT-PMP has no transaction identifier; address/epoch are unverified advertisements. No returned address was followed and no port mapping was created, changed or deleted".into()})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn natpmp_external_address_is_typed_and_denied_addresses_are_discarded() {
        let request = query(5351).unwrap();
        assert_eq!(request, [0, 0]);
        let reply = [0, 128, 0, 0, 0, 0, 0, 42, 192, 0, 2, 19];
        let observation = classify(5351, &request, &reply).unwrap();
        assert_eq!(observation.records[2].value, "192.0.2.19");
        for end in 0..reply.len() {
            assert!(classify(5351, &request, &reply[..end]).is_none());
        }
        for at in [0, 1] {
            let mut bad = reply;
            bad[at] = 255;
            assert!(classify(5351, &request, &bad).is_none());
        }
        let mut denied = reply;
        denied[3] = 2;
        let observation = classify(5351, &request, &denied).unwrap();
        assert_eq!(observation.records.len(), 2);
        assert_eq!(observation.records[0].value, "2");
        assert!(classify(5351, &[0, 1], &reply).is_none());
    }
    #[test]
    fn natpmp_native_query_never_sends_a_mapping_opcode() {
        use std::{net::UdpSocket, time::Duration};
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut bytes = [0; 64];
            let (size, peer) = socket.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..size], &[0, 0]);
            socket
                .send_to(&[0, 128, 0, 0, 0, 0, 0, 9, 192, 0, 2, 10], peer)
                .unwrap();
        });
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let request = crate::advanced::query(5351);
        client.send_to(&request, address).unwrap();
        let mut bytes = [0; 64];
        let (size, _) = client.recv_from(&mut bytes).unwrap();
        assert!(classify(5351, &request, &bytes[..size]).is_some());
        server.join().unwrap();
    }
}
