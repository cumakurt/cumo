// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::Duration,
};

fn response_body(pkt_type: u8, valid_user: u8, total_len: u16) -> Vec<u8> {
    let mut body = vec![0u8; 15];
    body[2] = pkt_type;
    body[10] = valid_user;
    body[13..15].copy_from_slice(&total_len.to_le_bytes());
    body
}

fn send_packet(stream: &mut TcpStream, body: &[u8]) {
    let len = (body.len() as u16).to_le_bytes();
    stream.write_all(&len).unwrap();
    stream.write_all(body).unwrap();
}

fn read_packet(stream: &mut TcpStream) -> Vec<u8> {
    let mut len = [0u8; 2];
    stream.read_exact(&mut len).unwrap();
    let size = u16::from_le_bytes(len) as usize;
    let mut body = vec![0u8; size];
    stream.read_exact(&mut body).unwrap();
    body
}

#[test]
fn classify_existing_absent_and_id_type_without_retention() {
    let existing = response_body(0x16, 0x19, 0);
    assert_eq!(
        classify_user_response(&existing).unwrap(),
        (UserClass::ExistingAdvertisement, None)
    );
    let absent = response_body(0x16, 0x01, 0);
    assert_eq!(
        classify_user_response(&absent).unwrap(),
        (UserClass::AbsentAdvertisement, None)
    );
    let id_type = response_body(0x7e, 0, 64);
    assert_eq!(
        classify_user_response(&id_type).unwrap(),
        (UserClass::ExistingAdvertisement, Some(64))
    );
    let rows = rows_from_classes(&[
        ("Patrik Karlsson".into(), UserClass::ExistingAdvertisement),
        ("Missing User".into(), UserClass::AbsentAdvertisement),
    ]);
    assert_eq!(rows[0].status, "risk_indicator");
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("ID file"));
}

#[test]
fn candidate_validation_bounds() {
    assert!(validate_candidates(&["Patrik Karlsson".into()]).is_ok());
    assert!(validate_candidates(&["bad\x01name".into()]).is_err());
    assert!(validate_candidates(&vec!["u".into(); 9]).is_err());
    assert!(validate_candidates(&["dup".into(), "dup".into()]).is_err());
}

#[test]
fn empty_candidates_and_cancel_without_probe() {
    let endpoint = Endpoint {
        address: "127.0.0.1:1352".parse().unwrap(),
        host: "127.0.0.1",
        interface: "",
        tls: false,
    };
    assert_eq!(
        run(endpoint, &[], Duration::from_millis(50), &mut || true)[0].status,
        "not_assessed"
    );
    assert!(
        run(
            endpoint,
            &["operator".into()],
            Duration::from_millis(50),
            &mut || false
        )
        .is_empty()
    );
}

struct DominoServer {
    address: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    retained: Arc<Mutex<Vec<Vec<u8>>>>,
    thread: Option<thread::JoinHandle<()>>,
}

impl DominoServer {
    fn new(respond: impl Fn(&[u8]) -> (Vec<u8>, Option<Vec<u8>>) + Send + Sync + 'static) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let retained = Arc::new(Mutex::new(Vec::new()));
        let store = retained.clone();
        let handler = Arc::new(respond);
        let thread = thread::spawn(move || {
            while !done.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(error) => panic!("{error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let _init = read_packet(&mut stream);
                send_packet(&mut stream, &response_body(0x16, 0x01, 0));
                let query = read_packet(&mut stream);
                let (first, second) = handler(&query);
                send_packet(&mut stream, &first);
                if let Some(extra) = second {
                    store.lock().unwrap().push(extra.clone());
                    send_packet(&mut stream, &extra);
                }
            }
        });
        Self {
            address,
            stop,
            retained,
            thread: Some(thread),
        }
    }

    fn endpoint(&self) -> Endpoint<'_> {
        Endpoint {
            address: self.address,
            host: "never-resolve.invalid",
            interface: "",
            tls: false,
        }
    }
}

impl Drop for DominoServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        self.thread.take().unwrap().join().unwrap();
    }
}

#[test]
fn loopback_existing_absent_and_id_drain() {
    let server = DominoServer::new(|query| {
        if query.windows(b"ID User".len()).any(|w| w == b"ID User") {
            let secret = b"SECRET_ID_FILE_BYTES_SHOULD_NEVER_APPEAR".to_vec();
            (response_body(0x7e, 0, secret.len() as u16), Some(secret))
        } else if query
            .windows(b"Existing User".len())
            .any(|w| w == b"Existing User")
        {
            (response_body(0x16, 0x19, 0), None)
        } else {
            (response_body(0x16, 0x01, 0), None)
        }
    });
    let endpoint = server.endpoint();
    let rows = run(
        endpoint,
        &[
            "Existing User".into(),
            "Absent User".into(),
            "ID User".into(),
        ],
        Duration::from_secs(2),
        &mut || true,
    );
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, "risk_indicator");
    assert!(crate::protocol_checks::validate(&rows));
    let encoded = serde_json::to_string(&rows).unwrap();
    assert!(!encoded.contains("SECRET_ID_FILE"));
    assert!(
        server
            .retained
            .lock()
            .unwrap()
            .iter()
            .any(|payload| { payload.windows(6).any(|w| w == b"SECRET") })
    );
}
