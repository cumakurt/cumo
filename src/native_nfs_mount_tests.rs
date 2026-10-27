// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
};
fn read_call(socket: &mut TcpStream) -> Vec<u32> {
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let mut marker = [0; 4];
    socket.read_exact(&mut marker).unwrap();
    let length = u32::from_be_bytes(marker);
    assert!(length & 0x80000000 != 0);
    let mut body = vec![0; (length & 0x7fffffff) as usize];
    socket.read_exact(&mut body).unwrap();
    body.chunks_exact(4)
        .map(|word| u32::from_be_bytes(word.try_into().unwrap()))
        .collect()
}
fn response(socket: &mut TcpStream, id: u32, payload: &[u8]) {
    let mut body = [id, 1, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect::<Vec<_>>();
    body.extend(payload);
    // Fragmented TCP RPC records must still correlate as one response.
    socket.write_all(&8u32.to_be_bytes()).unwrap();
    socket.write_all(&body[..8]).unwrap();
    socket
        .write_all(&((body.len() as u32 - 8) | 0x80000000).to_be_bytes())
        .unwrap();
    socket.write_all(&body[8..]).unwrap();
}
fn text(body: &mut Vec<u8>, value: &str) {
    body.extend((value.len() as u32).to_be_bytes());
    body.extend(value.as_bytes());
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
}
fn export_body() -> Vec<u8> {
    let mut body = 1u32.to_be_bytes().to_vec();
    text(&mut body, "/srv/public");
    body.extend(1u32.to_be_bytes());
    text(&mut body, "*");
    body.extend([0; 4]);
    body.extend(1u32.to_be_bytes());
    text(&mut body, "/srv/team");
    body.extend(1u32.to_be_bytes());
    text(&mut body, "192.0.2.0/24");
    body.extend([0; 8]);
    body
}
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
#[test]
fn scoped_mapper_discovers_mountd_and_exports_only_selected_same_peer_port() {
    for fallback in [false, true] {
        let mapper = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = mapper.local_addr().unwrap();
        let mount = TcpListener::bind("127.0.0.1:0").unwrap();
        let mount_port = mount.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            for version in if fallback { vec![3, 1] } else { vec![3] } {
                let (mut socket, _) = mapper.accept().unwrap();
                let call = read_call(&mut socket);
                assert_eq!(
                    &call[1..],
                    &[0, 2, 100000, 2, 3, 0, 0, 0, 0, 100005, version, 6, 0]
                );
                response(
                    &mut socket,
                    call[0],
                    &(if fallback && version == 3 {
                        0
                    } else {
                        u32::from(mount_port)
                    })
                    .to_be_bytes(),
                );
                crate::native_transport_fixture::finish(socket);
            }
            let (mut socket, peer) = mount.accept().unwrap();
            assert_eq!(peer.ip(), address.ip());
            let call = read_call(&mut socket);
            assert_eq!(
                &call[1..],
                &[0, 2, 100005, if fallback { 1 } else { 3 }, 5, 0, 0, 0, 0]
            );
            response(&mut socket, call[0], &export_body());
            crate::native_transport_fixture::finish(socket);
        });
        let row = run_profile(
            endpoint(address),
            true,
            &[address.port(), mount_port],
            Duration::from_secs(3),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(row.status, "observed");
        assert_eq!(
            row.details["Export paths and client policy"],
            ["/srv/public: *", "/srv/team: 192.0.2.0/24"]
        );
        assert!(crate::protocol_checks::validate(&[row]));
    }
}
#[test]
fn mapper_advertisement_outside_selected_ports_never_connects_to_mountd() {
    let mapper = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = mapper.local_addr().unwrap();
    let mount = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = mount.local_addr().unwrap().port();
    mount.set_nonblocking(true).unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = mapper.accept().unwrap();
        let call = read_call(&mut socket);
        response(&mut socket, call[0], &u32::from(port).to_be_bytes());
        crate::native_transport_fixture::finish(socket);
    });
    let row = run_profile(
        endpoint(address),
        true,
        &[address.port()],
        Duration::from_secs(2),
        &mut || true,
    );
    server.join().unwrap();
    assert_eq!(row.status, "not_assessed");
    assert!(mount.accept().is_err());
    assert!(
        row.details["Protocol and scope outcomes"]
            .iter()
            .any(|value| value.contains("outside explicitly selected"))
    );
}
#[test]
fn direct_mountd_export_checks_transaction_and_stops_without_mount_or_files() {
    for wrong_id in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let call = read_call(&mut socket);
            assert_eq!(&call[1..], &[0, 2, 100005, 3, 5, 0, 0, 0, 0]);
            response(
                &mut socket,
                call[0].wrapping_add(u32::from(wrong_id)),
                &export_body(),
            );
            crate::native_transport_fixture::finish(socket);
        });
        let row = run(
            endpoint(address),
            &[address.port()],
            Duration::from_secs(2),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(
            row.status,
            if wrong_id { "not_assessed" } else { "observed" }
        );
    }
}
#[test]
fn export_decoder_rejects_truncation_bad_boolean_and_trailing_data() {
    let valid = export_body();
    assert!(exports(&valid).is_ok());
    for length in 0..valid.len() {
        assert!(exports(&valid[..length]).is_err());
    }
    let mut bad = valid.clone();
    bad[..4].copy_from_slice(&2u32.to_be_bytes());
    assert!(exports(&bad).is_err());
    let mut trailing = valid;
    trailing.extend([0; 4]);
    assert!(exports(&trailing).is_err());
}
#[test]
fn cancelled_or_nonunicast_export_never_connects() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        run(
            endpoint(address),
            &[address.port()],
            Duration::from_secs(1),
            &mut || false
        )
        .status,
        "not_assessed"
    );
    assert_eq!(
        run(
            endpoint("224.0.0.1:111".parse().unwrap()),
            &[111],
            Duration::from_secs(1),
            &mut || true
        )
        .status,
        "not_assessed"
    );
    assert!(listener.accept().is_err());
}

#[test]
fn direct_mountd_falls_back_only_on_explicit_version_unavailability() {
    for denied in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let call = read_call(&mut socket);
            let words = if denied {
                vec![call[0], 1, 1, 1, 1]
            } else {
                vec![call[0], 1, 0, 0, 0, 2, 1, 1]
            };
            let body = words
                .into_iter()
                .flat_map(u32::to_be_bytes)
                .collect::<Vec<_>>();
            socket
                .write_all(&((body.len() as u32) | 0x80000000).to_be_bytes())
                .unwrap();
            socket.write_all(&body).unwrap();
            crate::native_transport_fixture::finish(socket);
            if !denied {
                let (mut socket, _) = listener.accept().unwrap();
                let call = read_call(&mut socket);
                assert_eq!(&call[3..6], &[100005, 1, 5]);
                response(&mut socket, call[0], &export_body());
                crate::native_transport_fixture::finish(socket);
            }
            listener
        });
        let row = run(
            endpoint(address),
            &[address.port()],
            Duration::from_secs(2),
            &mut || true,
        );
        let listener = server.join().unwrap();
        listener.set_nonblocking(true).unwrap();
        assert!(listener.accept().is_err());
        assert_eq!(row.status, if denied { "not_assessed" } else { "observed" });
    }
}
