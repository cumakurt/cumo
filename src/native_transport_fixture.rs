// SPDX-License-Identifier: AGPL-3.0-only
//! Shared loopback fixture transport; production protocols supply their own wire assertions.
use crate::protocol_checks::ResultRow;
use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};
pub fn run(protocol: &str, server: impl FnOnce(TcpStream) + Send + 'static) -> Vec<ResultRow> {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let label = protocol.to_owned();
    let server = std::thread::spawn(move || {
        // Fail instead of blocking forever when a regression stops the client
        // from connecting at all; a hanging accept hides the actual defect.
        listener.set_nonblocking(true).unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let (socket, _) = loop {
            match listener.accept() {
                Ok(accepted) => break accepted,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    assert!(
                        std::time::Instant::now() < deadline,
                        "fixture peer never received a connection for protocol {label}"
                    );
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fixture accept failed: {error}"),
            }
        };
        socket.set_nonblocking(false).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        socket
            .set_write_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        server(socket);
    });
    let rows = crate::native_inventory::run(
        crate::native_wire::Endpoint {
            address,
            host: "localhost",
            interface: "",
            tls: false,
        },
        protocol,
        Duration::from_secs(1),
        || true,
    );
    server.join().unwrap();
    assert!(crate::protocol_checks::validate(&rows));
    rows
}
pub fn bytes(socket: &mut TcpStream, size: usize) -> Vec<u8> {
    assert!(size <= 16384);
    let mut bytes = vec![0; size];
    socket.read_exact(&mut bytes).unwrap();
    bytes
}
pub fn int(socket: &mut TcpStream) -> u32 {
    u32::from_be_bytes(bytes(socket, 4).try_into().unwrap())
}
pub fn frame(socket: &mut TcpStream, body: &[u8]) {
    socket
        .write_all(&(body.len() as u32).to_be_bytes())
        .unwrap();
    socket.write_all(body).unwrap();
}
pub fn finish(mut socket: TcpStream) {
    match socket.shutdown(std::net::Shutdown::Write) {
        Ok(()) => (),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::NotConnected | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            return;
        }
        Err(error) => panic!("fixture half-close failed: {error}"),
    }
    match socket.read(&mut [0]) {
        Ok(0) => (),
        Err(error)
            if matches!(
                error.kind(),
                std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::NotConnected
            ) => {}
        result => panic!("unexpected follow-up request: {result:?}"),
    }
}
#[test]
fn cancelled_protocol_batch_never_connects_and_ambiguous_cassandra_is_not_treated_as_thrift() {
    use crate::native_wire::{Endpoint, Error};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    let timeout = Duration::from_secs(1);
    for result in [
        crate::native_modbus::run(endpoint, timeout, &mut || false),
        crate::native_cassandra::run(endpoint, timeout, &mut || false),
        crate::native_nbd::run(endpoint, timeout, &mut || false),
        crate::native_ndmp::run(endpoint, timeout, &mut || false, &mut Vec::new()),
        crate::native_nntp::run(endpoint, timeout, &mut || false),
        crate::native_gpsd::run(endpoint, timeout, &mut || false),
        crate::native_ssh_hostkey::run(endpoint, timeout, &mut || false),
        crate::native_afp::run(endpoint, timeout, &mut || false),
        crate::native_fins::run(endpoint, timeout, &mut || false),
        crate::native_ganglia::run(endpoint, timeout, &mut || false),
        crate::native_irc::run(endpoint, timeout, &mut || false),
        crate::native_dicom::run(endpoint, timeout, &mut || false),
        crate::native_openflow::run(endpoint, timeout, &mut || false),
        crate::native_jdwp::run(endpoint, timeout, &mut || false, &mut Vec::new()),
        crate::native_uptime::run(endpoint, timeout, &mut || false),
        crate::native_gkrellm::run(endpoint, timeout, &mut || false),
        crate::native_t3::run(endpoint, timeout, &mut || false),
    ] {
        assert!(matches!(result, Err(Error::Cancelled)));
    }
    assert!(crate::native_inventory::run(endpoint, "Cassandra", timeout, || true).is_empty());
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        listener.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn explicit_secure_protocol_aliases_never_send_plaintext_or_route_to_another_adapter() {
    for (protocol, id) in [
        ("IRCS", "native-irc-info"),
        ("AFPS", "native-afp-server-info"),
        ("Oracle-TCPS", "native-oracle-tns-version"),
        ("XMPPS", "native-xmpp-info"),
        ("RMI-TLS", "native-rmi-registry-list"),
        ("GIOPS", "native-giop-naming-list"),
        ("IIOPS", "native-giop-naming-list"),
        ("IIOP-TLS", "native-giop-naming-list"),
        ("NRPES", "native-nrpe-version"),
        ("NRPE-TLS", "native-nrpe-version"),
        ("NRPE-V2-TLS", "native-nrpe-version"),
        ("FINGERS", "native-finger-users"),
        ("FINGER-TLS", "native-finger-users"),
        ("RPCAPS", "native-rpcap-info"),
        ("ISCSI-TLS", "native-iscsi-discovery"),
        ("ISNS-TLS", "native-isns-info"),
        ("MSSQL-TLS", "native-mssql-ntlm-info"),
        ("TDS-TLS", "native-mssql-ntlm-info"),
        ("XMPP-CLIENT-TLS", "native-xmpp-info"),
        ("T3S", "native-weblogic-t3-info"),
        ("DICOM-TLS", "native-dicom-ping"),
        ("DICOMS", "native-dicom-ping"),
    ] {
        let rows = run(protocol, |mut socket| {
            let header = bytes(&mut socket, 5);
            assert_eq!(header[0], 22);
            assert_eq!(header[1], 3);
            let size = u16::from_be_bytes([header[3], header[4]]) as usize;
            assert!((4..=16384).contains(&size));
            let hello = bytes(&mut socket, size);
            assert_eq!(hello[0], 1);
            // Close after the complete TLS ClientHello; no application greeting is accepted.
        });
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].status, "not_assessed");
    }
}
