// SPDX-License-Identifier: AGPL-3.0-only
//! A filename-free illegal-operation diagnostic; never start a file transfer.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::time::Duration;
fn compatible(bytes: &[u8]) -> bool {
    bytes.len() >= 6
        && bytes.len() <= 516
        && bytes[..4] == [0, 5, 0, 4]
        && bytes.last() == Some(&0)
        && !bytes[4..bytes.len() - 1].is_empty()
        && bytes[4..bytes.len() - 1]
            .iter()
            .all(|b| (32..=126).contains(b))
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        if !endpoint.is_unicast() || endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        let mut socket =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        socket.send(&[255, 255])?;
        let reply = socket.receive()?;
        if !compatible(&reply) {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    })();
    UdpObservation{port:endpoint.address.port(),protocol:"TFTP-compatible error profile".into(),status:if result.is_ok(){"responded"}else{"unknown"}.into(),records:if result.is_ok(){vec![Record{kind:"TFTP".into(),name:"illegal_operation_status".into(),value:"Selected peer returned a complete ERROR/4 response to a filename-free invalid opcode; software/version and file access unassessed".into()}]}else{vec![]},evidence:match result {Ok(())=>"One connected selected-peer UDP packet containing only opcode 65535 received a bounded TFTP-compatible ERROR/4 with terminated printable netascii error framing. Error text is discarded. No filename, RRQ/WRQ, option negotiation, DATA/ACK, transfer-ID/new-port follow-up, file read/write, retry or returned-target operation occurred. There is no transaction nonce in this diagnostic; framing is an advertisement, not installed software/version, usable file service, authorization or vulnerability proof. Servers that ignore invalid operations or reply from another transfer port remain unassessed".into(),Err(error)=>format!("TFTP error profile not assessed: {}; no transfer or file-access inference",error.reason())}}
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn filename_free_diagnostic_accepts_only_selected_complete_expected_error() {
        for (reply, expected) in [
            (b"\0\x05\0\x04Illegal operation\0".as_slice(), true),
            (b"\0\x05\0\x01File missing\0", false),
            (b"\0\x03\0\x01PRIVATE", false),
            (b"\0\x05\0\x04truncated", false),
            (b"\0\x05\0\x04\0", false),
        ] {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = socket.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let mut bytes = [0; 32];
                let (size, peer) = socket.recv_from(&mut bytes).unwrap();
                assert_eq!(&bytes[..size], &[255, 255]);
                socket.send_to(reply, peer).unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_millis(50)))
                    .unwrap();
                assert!(socket.recv_from(&mut bytes).is_err());
            });
            let row = probe_on(
                Endpoint {
                    address,
                    host: "selected.invalid",
                    interface: "",
                    tls: false,
                },
                Duration::from_millis(100),
                &mut || true,
            );
            server.join().unwrap();
            assert_eq!(row.status == "responded", expected);
            assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
        }
    }
    #[test]
    fn cancellation_and_nonunicast_do_not_send() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let row = probe_on(
            Endpoint {
                address: socket.local_addr().unwrap(),
                host: "selected.invalid",
                interface: "",
                tls: false,
            },
            Duration::from_millis(100),
            &mut || false,
        );
        assert_eq!(row.status, "unknown");
        assert!(socket.recv_from(&mut [0; 1]).is_err());
    }
}
