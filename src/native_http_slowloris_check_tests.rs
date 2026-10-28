// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

fn serve(mode: u8) -> (SocketAddr, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let incompletes = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&incompletes);
    let handle = std::thread::spawn(move || {
        listener.set_nonblocking(false).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            listener.set_nonblocking(true).unwrap();
            match listener.accept() {
                Ok((mut socket, _)) => {
                    listener.set_nonblocking(false).unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(3)))
                        .unwrap();
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 1];
                    while buf.len() < 4096 {
                        match socket.read(&mut tmp) {
                            Ok(0) => break,
                            Ok(_) => {
                                buf.push(tmp[0]);
                                if buf.ends_with(b"\r\n\r\n") {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                    let request = String::from_utf8_lossy(&buf);
                    if request.starts_with("POST /cumo-slowloris-") && !buf.ends_with(b"\r\n\r\n") {
                        counter.fetch_add(1, Ordering::SeqCst);
                        // Hold incomplete until peer closes.
                        let _ = socket.read(&mut [0u8; 1]);
                    } else if request.starts_with("GET / ") {
                        if mode == 1 {
                            // Simulate disruption: close without HTTP response.
                            return;
                        }
                        let body = b"ok";
                        let version = if mode == 2 { "HTTP/1.0" } else { "HTTP/1.1" };
                        let _ = write!(
                            socket,
                            "{version} 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = socket.write_all(body);
                    }
                }
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        || error.kind() == std::io::ErrorKind::TimedOut =>
                {
                    std::thread::sleep(Duration::from_millis(20));
                }
                Err(_) => break,
            }
        }
    });
    (address, incompletes, handle)
}

fn invoke(address: SocketAddr) -> Vec<ResultRow> {
    run(
        Endpoint {
            address,
            host: "selected.example.test",
            interface: "",
            tls: false,
        },
        Duration::from_secs(3),
        &mut || true,
    )
}

#[test]
fn control_get_after_bounded_incomplete_hold_is_observed() {
    let (address, incompletes, server) = serve(0);
    let rows = invoke(address);
    let _ = server.join();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-http-slowloris-check");
    assert_eq!(rows[0].status, "observed");
    assert!(incompletes.load(Ordering::SeqCst) >= 1);
    assert!(incompletes.load(Ordering::SeqCst) <= 4);
    assert!(crate::protocol_checks::validate(&rows));
    let source = include_str!("native_http_slowloris_check.rs");
    assert!(source.contains("HARD_HOLD"));
    assert!(source.contains("MAX_INCOMPLETE: usize = 4"));
    assert!(!source.to_ascii_lowercase().contains("while true"));
}

#[test]
fn control_get_failure_after_incomplete_hold_is_risk() {
    let (address, incompletes, server) = serve(1);
    let rows = invoke(address);
    let _ = server.join();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, "native-http-slowloris-check");
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(incompletes.load(Ordering::SeqCst) >= 1);
    assert!(crate::protocol_checks::validate(&rows));
}

#[test]
fn http10_control_response_after_hold_is_observed() {
    let (address, _, server) = serve(2);
    let rows = invoke(address);
    let _ = server.join();
    assert_eq!(rows[0].status, "observed");
    assert!(crate::protocol_checks::validate(&rows));
}
