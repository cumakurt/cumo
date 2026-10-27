// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
fn fixture(method: u32, level: u32) -> Vec<u8> {
    // Independent documented MS-RDPBCGR Server Core + Security Data layout.
    let mut blocks = vec![1, 12, 12, 0, 4, 0, 8, 0, 0, 0, 0, 0];
    let mut security = Vec::new();
    security.extend(method.to_le_bytes());
    security.extend(level.to_le_bytes());
    if method != 0 {
        let mut certificate = vec![1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 6, 0, 92, 0];
        certificate.extend(b"RSA1");
        certificate.extend(72u32.to_le_bytes());
        certificate.extend(512u32.to_le_bytes());
        certificate.extend(63u32.to_le_bytes());
        certificate.extend(65537u32.to_le_bytes());
        certificate.extend([0x37; 64]);
        certificate.extend([0; 8]);
        certificate.extend([8, 0, 72, 0]);
        certificate.extend([0x51; 64]);
        certificate.extend([0; 8]);
        security.extend(32u32.to_le_bytes());
        security.extend((certificate.len() as u32).to_le_bytes());
        security.extend([0x37; 32]);
        security.extend(certificate);
    }
    blocks.extend([2, 12]);
    blocks.extend(((security.len() + 4) as u16).to_le_bytes());
    blocks.extend(security);
    let mut gcc = vec![
        0, 5, 0, 20, 124, 0, 1, 42, 20, 0x76, 0x0a, 1, 1, 0, 1, 0xc0, 0, b'M', b'c', b'D', b'n',
    ];
    gcc.extend(per_length(blocks.len()));
    gcc.extend(blocks);
    let mut body = vec![10, 1, 0, 2, 1, 0, 48, 24];
    for _ in 0..8 {
        body.extend([2, 1, 1]);
    }
    body.extend(tlv(4, &gcc));
    let ber = tlv(0x30, &body);
    let mut packet = vec![3, 0];
    packet.extend(((ber.len() + 8) as u16).to_be_bytes());
    packet.extend([2, 0xf0, 128, 0x7f, 0x66]);
    packet.extend(&ber[1..]);
    packet
}
#[test]
fn independent_gcc_security_selections_require_full_framing_and_exact_offer() {
    for (method, level) in [(0, 0), (1, 2), (2, 3), (8, 2), (16, 4)] {
        let packet = fixture(method, level);
        assert_eq!(security_response(&packet, method).unwrap(), (method, level));
        for size in 0..packet.len() {
            assert!(security_response(&packet[..size], method).is_err());
        }
        if method != 0 {
            assert!(security_response(&packet, if method == 2 { 1 } else { 2 }).is_err());
        }
        let mut trailing = packet.clone();
        trailing.push(0);
        assert!(security_response(&trailing, method).is_err());
    }
    assert!(security_response(&fixture(2, 4), 2).is_err());
    assert!(security_response(&fixture(0, 3), 0).is_err());
}
#[test]
fn server_certificate_requires_complete_rsa_blob_or_complete_bounded_x509_chain() {
    assert!(certificate_framing(&[1, 0, 0, 0]).is_err());
    let packet = fixture(2, 3);
    let magic = packet
        .windows(4)
        .position(|bytes| bytes == b"RSA1")
        .unwrap();
    let certificate = &packet[magic - 16..];
    assert!(certificate_framing(certificate).is_ok());
    for end in 0..certificate.len() {
        assert!(certificate_framing(&certificate[..end]).is_err());
    }
    for offset in [4, 8, 12, 14, 16, 20, 24, 28, certificate.len() - 1] {
        let mut invalid = certificate.to_vec();
        invalid[offset] ^= 1;
        assert!(certificate_framing(&invalid).is_err());
    }
    let text = include_str!("native_certificate_fixture.hex").trim();
    let der = (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
        .collect::<Vec<_>>();
    let mut chain = vec![2, 0, 0, 128, 2, 0, 0, 0];
    for _ in 0..2 {
        chain.extend((der.len() as u32).to_le_bytes());
        chain.extend(&der);
    }
    chain.extend([0; 16]);
    assert!(certificate_framing(&chain).is_ok());
    chain.pop();
    assert!(certificate_framing(&chain).is_err());
}
#[test]
fn real_wire_standard_security_query_has_no_authentication_or_channel_attachment() {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut request = [0; 19];
        socket.read_exact(&mut request).unwrap();
        assert_eq!(&request[15..], &[0; 4]);
        socket
            .write_all(&[3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 0, 0])
            .unwrap();
        let mut header = [0; 4];
        socket.read_exact(&mut header).unwrap();
        let size = u16::from_be_bytes([header[2], header[3]]) as usize;
        let mut body = vec![0; size - 4];
        socket.read_exact(&mut body).unwrap();
        assert_eq!(&body[..5], &[2, 0xf0, 128, 0x7f, 0x65]);
        // Security block explicitly offers only 128-bit RC4 and no virtual channels.
        assert!(
            body.windows(12)
                .any(|value| value == [2, 0xc0, 12, 0, 2, 0, 0, 0, 0, 0, 0, 0])
        );
        assert!(body.ends_with(&[3, 0xc0, 8, 0, 0, 0, 0, 0]));
        socket.write_all(&fixture(2, 3)).unwrap();
        assert_eq!(socket.read(&mut [0; 32]).unwrap(), 0);
    });
    let endpoint = Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    };
    let mut active = || true;
    let mut session = Session::connect(
        endpoint,
        Instant::now() + Duration::from_secs(2),
        &mut active,
    )
    .unwrap();
    session.send(&negotiation_request(0)).unwrap();
    assert_eq!(
        negotiation(&frame(&mut session).unwrap(), 0).unwrap(),
        Negotiation::Legacy
    );
    session.send(&connect_initial(2)).unwrap();
    assert_eq!(
        security_response(&frame(&mut session).unwrap(), 2).unwrap(),
        (2, 3)
    );
    drop(session);
    server.join().unwrap();
}
#[test]
fn unsupported_outer_tls_nonunicast_and_cancellation_do_not_open_connections() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let endpoint = Endpoint {
        address: listener.local_addr().unwrap(),
        host: "localhost",
        interface: "",
        tls: false,
    };
    assert_eq!(
        probe_on(endpoint, Duration::from_secs(1), &mut || false)[0].status,
        "not_assessed"
    );
    assert_eq!(
        probe_on(
            Endpoint {
                tls: true,
                ..endpoint
            },
            Duration::from_secs(1),
            &mut || panic!("outer TLS")
        )[0]
        .status,
        "not_assessed"
    );
    assert!(listener.accept().is_err());
}
