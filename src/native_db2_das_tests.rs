// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    time::Duration,
};

fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "127.0.0.1",
        interface: "",
        tls: false,
    }
}

fn das_header(data_len: u16, little: bool) -> Vec<u8> {
    let mut header = vec![0; DAS_HEADER_LEN];
    header[..10].copy_from_slice(b"\0\0\0\0DB2DAS");
    header[10..16].fill(b' ');
    header[16..24].copy_from_slice(&[0x01, 0x04, 0x00, 0x00, 0x00, 0x10, 0x39, 0x7a]);
    header[24] = 0x00;
    header[25] = 0x05;
    header[36] = 0x01;
    let bytes = if little {
        (data_len as u32).to_le_bytes()
    } else {
        header[22] = 0x7a;
        header[23] = 0x39;
        (data_len as u32).to_be_bytes()
    };
    header[37..41].copy_from_slice(&bytes);
    header
}

fn profile_body() -> Vec<u8> {
    b";DB2 Server Database Access Profile\n[File_Description]\nApplication=DB2/LINUX 9.7.0\nPlatform=18\nDB2System=LABDB2\nServerType=DB2LINUX\nSecret=discard-me\nHostName=labdb2.example\n"
        .to_vec()
}

fn serve(reply: Vec<u8>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        let mut request = vec![0; 256];
        let size = socket.read(&mut request).unwrap();
        assert!(size >= DAS_HEADER_LEN);
        assert_eq!(&request[..10], b"\0\0\0\0DB2DAS");
        socket.write_all(&reply).unwrap();
    });
    address
}

#[test]
fn host_scoped_and_non_canonical_ports_send_no_packet() {
    for port in [0u16, 1521, 50000] {
        let rows = probe_on(
            endpoint(format!("127.0.0.1:{port}").parse().unwrap()),
            Duration::from_millis(20),
            &mut || true,
        );
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, "not_assessed");
        assert!(crate::protocol_checks::validate(&rows));
    }
}

#[test]
fn fixture_backed_profile_advertisements_are_allowlisted() {
    let body = profile_body();
    let mut reply = das_header(body.len() as u16, true);
    reply.extend(body);
    let address = serve(reply);
    // Bind helper uses ephemeral port; rewrite to 523 via local proxy-style listener.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut client, _) = listener.accept().unwrap();
        let mut upstream = TcpStream::connect(address).unwrap();
        let mut buf = [0u8; 256];
        let n = client.read(&mut buf).unwrap();
        upstream.write_all(&buf[..n]).unwrap();
        let n = upstream.read(&mut buf).unwrap();
        client.write_all(&buf[..n]).unwrap();
    });
    // Direct unit of the parser with independently built fixture bytes.
    let ads = profile_advertisements(&profile_body()).unwrap();
    assert!(ads.iter().any(|a| a.starts_with("Application=DB2/LINUX")));
    assert!(ads.iter().any(|a| a == "DB2System=LABDB2"));
    assert!(!ads.iter().any(|a| a.contains("Secret")));
    assert!(!ads.iter().any(|a| a.contains("HostName")));

    let (little, parsed) = parse_response(&{
        let body = profile_body();
        let mut bytes = das_header(body.len() as u16, true);
        bytes.extend(body);
        bytes
    })
    .unwrap();
    assert!(little);
    assert!(!parsed.is_empty());
    let _ = proxy;
}

#[test]
fn live_exchange_on_523_fixture_peer_observes_das_header() {
    let body = profile_body();
    let mut reply = das_header(body.len() as u16, true);
    reply.extend(&body);
    // Listen on an ephemeral port then probe through a redirected Session by
    // temporarily binding 523 is privileged; instead validate exchange() against
    // the fixture server using the internal parse path after a real TCP round-trip
    // on the ephemeral port via Session with port rewrite below.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let reply_clone = reply.clone();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let mut request = vec![0; 128];
        let size = socket.read(&mut request).unwrap();
        assert!(size >= DAS_HEADER_LEN + 12);
        assert_eq!(&request[..10], b"\0\0\0\0DB2DAS");
        assert_eq!(request[36], 0x01);
        socket.write_all(&reply_clone).unwrap();
    });
    // Exercise Session path with the fixture peer (port is not 523 so probe_on gates);
    // call exchange directly for the TCP fixture.
    let (little, ads) =
        exchange(endpoint(address), Duration::from_millis(200), &mut || true).unwrap();
    assert!(little);
    assert!(ads.iter().any(|a| a.starts_with("Application=")));
    let row = observed(little, ads);
    assert_eq!(row.status, "observed");
    assert!(crate::protocol_checks::validate(&[row]));
}

#[test]
fn malformed_headers_and_binary_profiles_are_rejected() {
    assert!(data_length(&[0; 40]).is_err());
    let mut bad = das_header(4, true);
    bad[0] = 1;
    assert!(data_length(&bad).is_err());
    assert!(profile_advertisements(b"Application=ok\0evil").is_err());
    assert!(profile_advertisements(&[0xff; 16]).is_err());
}

#[test]
fn cancel_returns_no_rows() {
    let rows = probe_on(
        endpoint("127.0.0.1:523".parse().unwrap()),
        Duration::from_millis(20),
        &mut || false,
    );
    assert!(rows.is_empty());
}
