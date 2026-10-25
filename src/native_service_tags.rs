// SPDX-License-Identifier: AGPL-3.0-only
//! Selected Service Tags discoverer only; advertised listener endpoints are never followed.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::time::Duration;
fn parse(bytes: &[u8]) -> Result<u16, Error> {
    if bytes.len() > 256 || !bytes.ends_with(b"\r\n") {
        return Err(Error::InvalidResponse);
    }
    let text =
        std::str::from_utf8(&bytes[..bytes.len() - 2]).map_err(|_| Error::InvalidResponse)?;
    let (urn, port) = text.split_once(' ').ok_or(Error::InvalidResponse)?;
    let uuid = urn.strip_prefix("urn:st:").ok_or(Error::InvalidResponse)?;
    if uuid.len() != 36
        || !uuid.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
        || port.is_empty()
        || port.len() > 5
        || port.starts_with('0')
        || !port.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidResponse);
    }
    port.parse()
        .ok()
        .filter(|p| *p != 0)
        .ok_or(Error::InvalidResponse)
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "Service Tags discoverer".into(),
        name: name.into(),
        value,
    }
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        let mut socket =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        socket.send(format!("[PROBE] {}\r\n", crate::store::now()).as_bytes())?;
        parse(&socket.receive()?)
    })();
    match result{
        Ok(port)=>UdpObservation{port:endpoint.address.port(),protocol:"Service Tags discoverer".into(),status:"responded".into(),records:vec![record("native-service-tags-discovery/status","observed".into()),record("native-service-tags-discovery/listener-port-advertisement",port.to_string())],evidence:"One pinned selected-peer UDP discovery query received a complete bounded URN-shaped identifier and numeric listener-port advertisement. The unique identifier is discarded and the listener is never contacted. The protocol has no echoed transaction nonce, so this is compatible discovery framing, not verified identity. Agent OS/hardware, product registration tags, system names and listener inventory remain unassessed; no TCP connection, HTTP/file request, broadcast, credential, registry mutation or new scan target is introduced".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),protocol:"Service Tags discoverer (unverified)".into(),status:"unknown".into(),records:vec![record("native-service-tags-discovery/status","not_assessed".into())],evidence:format!("Selected discovery profile not assessed: {}; silence/malformed data never establishes an open port, empty tag inventory or secure configuration",error.reason())},
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unique_urn_and_listener_are_validated_without_contacting_or_retaining_advertised_target() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut buffer = [0; 256];
            let (size, peer) = socket.recv_from(&mut buffer).unwrap();
            let text = std::str::from_utf8(&buffer[..size]).unwrap();
            let timestamp = text
                .strip_prefix("[PROBE] ")
                .unwrap()
                .strip_suffix("\r\n")
                .unwrap()
                .parse::<u64>()
                .unwrap();
            assert!(crate::store::now().abs_diff(timestamp) < 5);
            socket
                .send_to(
                    b"urn:st:00112233-4455-6677-8899-aabbccddeeff 12345\r\n",
                    peer,
                )
                .unwrap();
            socket
                .set_read_timeout(Some(Duration::from_millis(50)))
                .unwrap();
            assert!(socket.recv_from(&mut buffer).is_err());
        });
        let row = probe_on(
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
        assert_eq!(row.status, "responded");
        assert!(
            row.records
                .iter()
                .any(|r| r.name.ends_with("listener-port-advertisement") && r.value == "12345")
        );
        assert!(!serde_json::to_string(&row).unwrap().contains("00112233"));
        assert!(
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![row],
                ..Default::default()
            })
            .is_ok()
        );
    }
    #[test]
    fn malformed_unique_ids_ports_extra_tokens_and_incomplete_lines_are_rejected() {
        for bytes in [
            b"urn:st:00112233-4455-6677-8899-aabbccddeeff 0\r\n".as_slice(),
            b"urn:st:00112233-4455-6677-8899-aabbccddeeff 65536\r\n",
            b"urn:st:00112233-4455-6677-8899-aabbccddeeff 123 extra\r\n",
            b"urn:st:00112233-4455-6677-8899-aabbccddeeff 123\n",
            b"urn:st:PRIVATE 123\r\n",
        ] {
            assert!(parse(bytes).is_err());
        }
    }
}
