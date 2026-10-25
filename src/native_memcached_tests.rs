// SPDX-License-Identifier: AGPL-3.0-only
use super::*;
const STATS: &[u8] = b"STAT version 1.6.33\r\nSTAT pid 42\r\nSTAT pointer_size 64\r\nSTAT uptime 100\r\nSTAT rusage_user 0.200001\r\nSTAT curr_items 7\r\nEND\r\n";
const SETTINGS: &[u8] = b"STAT maxconns 1024\r\nSTAT tcpport 11211\r\nSTAT udpport 0\r\nSTAT auth_enabled_sasl no\r\nSTAT shutdown_command yes\r\nSTAT domain_socket /private/path\r\nSTAT ssl_key /private/key\r\nEND\r\n";
fn endpoint(address: std::net::SocketAddr) -> Endpoint<'static> {
    Endpoint {
        address,
        host: "localhost",
        interface: "",
        tls: false,
    }
}
#[test]
fn metadata_is_typed_complete_and_excludes_private_settings() {
    let result = row(parse(STATS, false).unwrap(), parse(SETTINGS, true));
    let encoded = serde_json::to_string(&result).unwrap();
    assert!(encoded.contains("pointer_size: 64"));
    assert!(encoded.contains("shutdown_command: yes"));
    assert!(!encoded.contains("/private"));
    assert!(crate::protocol_checks::validate(&[result]));
    for end in 0..STATS.len() {
        assert!(parse(&STATS[..end], false).is_err());
    }
    for invalid in [
        b"STAT version 1.2\r\nSTAT version 1.3\r\nEND\r\n".as_slice(),
        b"STAT version 1.2\r\nSTAT pointer_size 128\r\nEND\r\n",
        b"STAT version 1.2\r\nSTAT uptime -1\r\nEND\r\n",
        b"STAT version 1.2\r\nSTAT pid 18446744073709551616\r\nEND\r\n",
        b"END\r\n",
        b"STAT version 1.2\nEND\r\n",
        b"STAT version 1.2\r\nEND\r\ntrailing\r\n",
    ] {
        assert!(parse(invalid, false).is_err());
    }
    for invalid in [
        b"STAT tcpport 65536\r\nEND\r\n".as_slice(),
        b"STAT auth_enabled_sasl false\r\nEND\r\n",
    ] {
        assert!(parse(invalid, true).is_err());
    }
    for error in [
        b"ERROR\r\n".as_slice(),
        b"CLIENT_ERROR private secret\r\n",
        b"SERVER_ERROR private secret\r\n",
    ] {
        let result = row(parse(error, false).unwrap(), Err(Error::InvalidResponse));
        assert_eq!(result.status, "not_assessed");
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private secret")
        );
    }
}
#[test]
fn tcp_metadata_sends_only_two_fixed_commands_and_retains_settings_failure() {
    for settings in [
        Some(SETTINGS),
        Some(b"CLIENT_ERROR private detail\r\n".as_slice()),
        None,
    ] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            use std::io::Write;
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut command = [0; 7];
            socket.read_exact(&mut command).unwrap();
            assert_eq!(&command, b"stats\r\n");
            socket.write_all(STATS).unwrap();
            let mut command = [0; 16];
            socket.read_exact(&mut command).unwrap();
            assert_eq!(&command, b"stats settings\r\n");
            if let Some(settings) = settings {
                socket.write_all(settings).unwrap();
            }
        });
        let result = crate::native_datastore::run(
            address,
            "",
            Duration::from_millis(250),
            "Memcached",
            "localhost",
            false,
            || true,
        )
        .remove(0);
        assert!(
            crate::native_datastore::run(
                address,
                "",
                Duration::from_millis(1),
                "SSH",
                "localhost",
                false,
                || true
            )
            .is_empty()
        );
        server.join().unwrap();
        assert_eq!(result.status, "risk_indicator");
        assert!(
            result.details["Statistics"]
                .iter()
                .any(|line| line == "version: 1.6.33")
        );
        if settings.is_none() {
            assert!(result.details.contains_key("Settings assessment"));
        }
        assert!(
            !serde_json::to_string(&result)
                .unwrap()
                .contains("private detail")
        );
        assert!(crate::protocol_checks::validate(&[result]));
    }
}
fn fragment(id: u16, sequence: u16, total: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(id.to_be_bytes());
    bytes.extend(sequence.to_be_bytes());
    bytes.extend(total.to_be_bytes());
    bytes.extend([0, 0]);
    bytes.extend(body);
    bytes
}
#[test]
fn udp_reassembly_requires_matching_consistent_complete_bounded_fragments() {
    let mut pending = Fragments::default();
    assert!(
        pending
            .accept(7, &fragment(8, 0, 1, b"unrelated"))
            .unwrap()
            .is_none()
    );
    assert!(
        pending
            .accept(7, &fragment(7, 1, 2, b"second"))
            .unwrap()
            .is_none()
    );
    assert!(
        pending
            .accept(7, &fragment(7, 1, 2, b"second"))
            .unwrap()
            .is_none()
    );
    assert_eq!(
        pending
            .accept(7, &fragment(7, 0, 2, b"first"))
            .unwrap()
            .unwrap(),
        b"firstsecond"
    );
    for bytes in [
        fragment(7, 0, 0, b""),
        fragment(7, 32, 32, b""),
        fragment(7, 0, 33, b""),
        {
            let mut p = fragment(7, 0, 1, b"");
            p[7] = 1;
            p
        },
    ] {
        assert!(Fragments::default().accept(7, &bytes).is_err());
    }
    let mut pending = Fragments::default();
    pending.accept(7, &fragment(7, 0, 2, b"first")).unwrap();
    assert!(pending.accept(7, &fragment(7, 0, 2, b"different")).is_err());
    assert!(
        pending
            .accept(7, &fragment(7, 1, 3, b"other total"))
            .is_err()
    );
    assert_eq!(
        Fragments::default().accept(7, &fragment(7, 0, 1, &vec![0; LIMIT + 1])),
        Err(Error::ByteLimit)
    );
}
#[test]
fn udp_inventory_correlates_reordered_fragments_and_separate_command_ids() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    let address = socket.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut bytes = [0; 128];
        let (size, peer) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[2..8], &[0, 0, 0, 1, 0, 0]);
        assert_eq!(&bytes[8..size], b"stats\r\n");
        let id = u16::from_be_bytes([bytes[0], bytes[1]]);
        socket
            .send_to(&fragment(id.wrapping_add(2), 0, 1, b"wrong ID"), peer)
            .unwrap();
        let middle = STATS.len() / 2;
        socket
            .send_to(&fragment(id, 1, 2, &STATS[middle..]), peer)
            .unwrap();
        socket
            .send_to(&fragment(id, 0, 2, &STATS[..middle]), peer)
            .unwrap();
        let (size, next_peer) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(peer, next_peer);
        assert_eq!(&bytes[8..size], b"stats settings\r\n");
        let next = u16::from_be_bytes([bytes[0], bytes[1]]);
        assert_eq!(next, id.wrapping_add(1));
        socket
            .send_to(&fragment(next, 0, 1, SETTINGS), peer)
            .unwrap();
    });
    let result = udp(endpoint(address), Duration::from_millis(500), &mut || true);
    server.join().unwrap();
    assert_eq!(result.status, "responded");
    assert!(
        result
            .records
            .iter()
            .any(|r| r.value == "auth_enabled_sasl: no")
    );
    assert!(
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![result],
            ..Default::default()
        })
        .is_ok()
    );
}
#[test]
fn cancellation_sends_no_memcached_request() {
    let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    socket.set_nonblocking(true).unwrap();
    let result = udp(
        endpoint(socket.local_addr().unwrap()),
        Duration::from_millis(1),
        &mut || false,
    );
    assert_eq!(result.status, "unknown");
    assert!(socket.recv_from(&mut [0; 8]).is_err());
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    assert_eq!(
        tcp(
            endpoint(listener.local_addr().unwrap()),
            Duration::from_millis(1),
            &mut || false
        )
        .status,
        "not_assessed"
    );
    assert!(listener.accept().is_err());
}
#[test]
fn tcp_block_reads_preserve_fragmented_terminators_and_reject_oversized_inventory() {
    for oversized in [false, true] {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            use std::io::Write;
            let (mut socket, _) = listener.accept().unwrap();
            socket.set_nodelay(true).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut command = [0; 7];
            socket.read_exact(&mut command).unwrap();
            assert_eq!(&command, b"stats\r\n");
            let mut body = b"STAT version 1.6.33\r\n".to_vec();
            for index in 0..if oversized { 180 } else { 120 } {
                body.extend(format!("STAT extra_{index} {}\r\n", "x".repeat(200)).as_bytes());
            }
            body.extend(b"END\r\n");
            if oversized {
                let _ = socket.write_all(&body);
                return;
            }
            let end = body.len() - 1;
            socket.write_all(&body[..end]).unwrap();
            std::thread::sleep(Duration::from_millis(2));
            socket.write_all(&body[end..]).unwrap();
            let mut command = [0; 16];
            socket.read_exact(&mut command).unwrap();
            assert_eq!(&command, b"stats settings\r\n");
            socket.write_all(b"END\r\n").unwrap();
        });
        let result = tcp(endpoint(address), Duration::from_millis(500), &mut || true);
        server.join().unwrap();
        assert_eq!(
            result.status,
            if oversized {
                "not_assessed"
            } else {
                "risk_indicator"
            }
        );
        assert!(!serde_json::to_string(&result).unwrap().contains("extra_"));
        assert!(crate::protocol_checks::validate(&[result]));
    }
}
#[test]
#[ignore = "requires openssl, python3 and a loopback TLS socket"]
fn memcached_tls_block_reads_preserve_separate_record_boundaries_without_authentication() {
    use std::{
        io::BufRead,
        process::{Command, Stdio},
    };
    let program = r#"
import socket,ssl,subprocess,tempfile,os
with tempfile.TemporaryDirectory(prefix='cumo-memcached-tls-') as d:
 subprocess.run(['openssl','req','-x509','-newkey','ec','-pkeyopt','ec_paramgen_curve:prime256v1','-nodes','-days','1','-subj','/CN=localhost','-keyout',os.path.join(d,'key.pem'),'-out',os.path.join(d,'cert.pem')],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
 c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.load_cert_chain(os.path.join(d,'cert.pem'),os.path.join(d,'key.pem'))
 s=socket.socket();s.bind(('127.0.0.1',0));s.listen(1);s.settimeout(5);print(s.getsockname()[1],flush=True)
 x,_=s.accept();x.settimeout(3)
 with c.wrap_socket(x,server_side=True) as t:
  def receive(n):
   b=b''
   while len(b)<n:
    part=t.recv(n-len(b));assert part,'truncated command';b+=part
   return b
  assert receive(7)==b'stats\r\n'
  t.sendall(b'STAT version 1.6.33\r\nEND\r');t.sendall(b'\n')
  assert receive(16)==b'stats settings\r\n'
  t.sendall(b'STAT auth_enabled_sasl yes\r\nEND\r\n')
  try: assert t.recv(1)==b'', 'unexpected additional command'
  except (ssl.SSLEOFError,BrokenPipeError,ConnectionResetError): pass
"#;
    let mut child = Command::new("python3")
        .args(["-c", program])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut port = String::new();
    std::io::BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut port)
        .unwrap();
    let address = format!("127.0.0.1:{}", port.trim()).parse().unwrap();
    let result = tcp(
        Endpoint {
            tls: true,
            ..endpoint(address)
        },
        Duration::from_millis(500),
        &mut || true,
    );
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(result.status, "risk_indicator");
    assert!(
        result.details["Settings"]
            .iter()
            .any(|line| line == "auth_enabled_sasl: yes")
    );
    assert!(crate::protocol_checks::validate(&[result]));
}
