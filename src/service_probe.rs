// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded active service identification on the pinned endpoint, including TLS.
use crate::fingerprint::Fingerprint;
use serde::{Deserialize, Serialize};
use std::{
    io::{Read, Write},
    net::SocketAddr,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Detection {
    pub protocol: String,
    pub transport: String,
    pub status: String,
    pub attempts: u8,
    pub evidence: String,
}
pub fn valid(value: &Detection) -> bool {
    ["tcp", "tls"].contains(&value.transport.as_str())
        && ["confirmed", "unknown", "cancelled"].contains(&value.status.as_str())
        && value.protocol.len() <= 40
        && value.evidence.len() <= 500
        && value.attempts <= 8
        && (value.status != "confirmed" || !value.protocol.is_empty())
}
trait Io: Read + Write {}
impl<T: Read + Write> Io for T {}
fn recognized(protocol: &str, product: &str, version: Option<String>) -> Fingerprint {
    Fingerprint {
        service_name: Some(protocol.into()),
        product: Some(product.into()),
        version,
        ..Default::default()
    }
}
pub fn response(bytes: &[u8]) -> Fingerprint {
    if bytes.len() > 32768 {
        return Fingerprint::default();
    }
    let passive = crate::service_detect::greeting(bytes);
    if passive.service_name.is_some() {
        return passive;
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return Fingerprint::default();
    };
    if text.ends_with("\r\n")
        && !text[..text.len() - 2].contains(['\r', '\n'])
        && ["-NOAUTH ", "-NOPERM ", "-DENIED "]
            .iter()
            .any(|prefix| text.starts_with(prefix))
    {
        return Fingerprint {
            service_name: Some("RESP".into()),
            ..Default::default()
        };
    }
    if let Some(first) = text.strip_prefix('$').and_then(|s| s.split_once("\r\n"))
        && let Ok(length) = first.0.parse::<usize>()
        && length <= 16384
        && first.1.len() == length + 2
        && first.1.ends_with("\r\n")
    {
        let body = &first.1[..length];
        if body.lines().any(|line| line == "# Server") {
            let mut versions = body
                .lines()
                .filter_map(|line| line.strip_prefix("redis_version:"));
            if let Some(version) = versions.next().and_then(version_token)
                && versions.next().is_none()
            {
                return recognized("Redis", "Redis", Some(version));
            }
        }
    }
    if let Some(version) = text
        .strip_prefix("VERSION ")
        .and_then(|s| s.strip_suffix("\r\n"))
        .and_then(version_token)
    {
        return recognized("Memcached", "Memcached", Some(version));
    }
    Fingerprint::default()
}
fn version_token(value: &str) -> Option<String> {
    (!value.is_empty()
        && value.len() <= 80
        && value.as_bytes()[0].is_ascii_digit()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b)))
    .then(|| value.into())
}
pub fn run(
    address: SocketAddr,
    host: &str,
    interface: &str,
    timeout: Duration,
    known: &Fingerprint,
    mut active: impl FnMut() -> bool,
) -> Fingerprint {
    let mut result = Fingerprint::default();
    let prior_transport = if known
        .service_detection
        .as_ref()
        .is_some_and(|d| d.transport == "tls")
    {
        "tls"
    } else {
        "tcp"
    };
    if let Some(protocol) = &known.service_name {
        result.service_detection = Some(Detection {
            protocol: protocol.clone(),
            transport: prior_transport.into(),
            status: "confirmed".into(),
            attempts: 0,
            evidence:
                "Validated passive protocol greeting; no further identification requests sent"
                    .into(),
        });
        return result;
    }
    if matches!(
        address.port(),
        79 | 524
            | 1883
            | 8883
            | 102
            | 1049
            | 1050
            | 1433
            | 111
            | 113
            | 135
            | 2049
            | 2404
            | 2809
            | 3205
            | 3260
            | 5094
            | 5666
            | 20000
    ) {
        result.service_detection=Some(Detection {transport:prior_transport.into(),status:"unknown".into(),evidence:"Generic application requests skipped for the selected native protocol candidate port; identity requires a supported native protocol response".into(),..Default::default()});
        return result;
    }
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut certificate = None;
    let mut detection=Detection {transport:"tcp".into(), status:"unknown".into(), evidence:"No supported response confirmed protocol identity; port convention is not protocol evidence".into(),..Default::default()};
    // A fresh connection isolates each diagnostic. No key/value reads, credentials or writes.
    let redis = b"*2\r\n$4\r\nINFO\r\n$6\r\nserver\r\n".as_slice();
    let memcached = b"version\r\n".as_slice();
    if host.contains(['\r', '\n']) {
        return result;
    }
    let head = format!(
        "HEAD / HTTP/1.1\r\nHost: {}:{}\r\nConnection: close\r\nUser-Agent: Cumo/0.1\r\n\r\n",
        crate::targets::authority(host),
        address.port()
    );
    let requests = match address.port() {
        11211 => [memcached, redis, head.as_bytes()],
        6379 => [redis, memcached, head.as_bytes()],
        _ => [head.as_bytes(), redis, memcached],
    };
    for secure in [true, false] {
        for request in [
            None,
            Some(requests[0]),
            Some(requests[1]),
            Some(requests[2]),
        ] {
            if !secure && request.is_none() {
                continue;
            }
            if !active() {
                detection.status = "cancelled".into();
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            let budget = timeout
                .min(Duration::from_millis(300))
                .min(deadline.saturating_duration_since(Instant::now()))
                .max(Duration::from_millis(1));
            detection.attempts += 1;
            let Ok(socket) = crate::net_policy::tcp_connect(address, budget, interface) else {
                continue;
            };
            if socket
                .set_read_timeout(Some(budget.min(Duration::from_millis(100))))
                .is_err()
                || socket.set_write_timeout(Some(budget)).is_err()
            {
                continue;
            }
            let mut io: Box<dyn Io> = if secure {
                match crate::tls::TlsStream::wrap_socket_cancellable(
                    socket,
                    host,
                    (Instant::now() + budget).min(deadline),
                    &mut active,
                ) {
                    Ok(tls) => {
                        detection.transport = "tls".into();
                        certificate = tls.peer_certificate(host).map(|value| value.inventory());
                        Box::new(tls)
                    }
                    Err(_) => break,
                }
            } else {
                Box::new(socket)
            };
            if !active() {
                detection.status = "cancelled".into();
                break;
            }
            if let Some(request) = request
                && io.write_all(request).is_err()
            {
                continue;
            }
            let until = (Instant::now() + budget).min(deadline);
            let mut bytes = Vec::new();
            let mut chunk = [0u8; 2048];
            while Instant::now() < until && bytes.len() < 32768 && active() {
                let size = chunk.len().min(32768 - bytes.len());
                match io.read(&mut chunk[..size]) {
                    Ok(0) => break,
                    Ok(n) => bytes.extend_from_slice(&chunk[..n]),
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::TimedOut
                                | std::io::ErrorKind::WouldBlock
                                | std::io::ErrorKind::Interrupted
                        ) =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
                let recognized = response(&bytes);
                if let Some(protocol) = &recognized.service_name {
                    detection.protocol = protocol.clone();
                    detection.transport = if secure { "tls" } else { "tcp" }.into();
                    detection.status = "confirmed".into();
                    detection.evidence="Validated native response framing and protocol fields; raw replies and session identifiers discarded. TLS trust was not assessed".into();
                    result = recognized;
                    result.certificate = certificate;
                    result.service_detection = Some(detection);
                    return result;
                }
            }
        }
        if detection.status == "cancelled" {
            break;
        }
    }
    result.service_detection = Some(detection);
    result.certificate = certificate;
    result
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn custom_port_recognition_stops_after_memcached_identity() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let mut connections = 0;
            for _ in 0..4 {
                let (mut socket, _) = listener.accept().unwrap();
                connections += 1;
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut first = [0];
                if socket.read(&mut first).unwrap() == 0 {
                    continue;
                }
                if first[0] == 0x16 {
                    socket.write_all(b"ERROR\r\n").unwrap();
                    continue;
                }
                let mut rest = [0; 7];
                socket.read_exact(&mut rest).unwrap();
                if first[0] == b'v' && rest == *b"ersion\r" {
                    socket.write_all(b"VERSION 1.6.33\r\n").unwrap();
                } else {
                    socket.write_all(b"ERROR\r\n").unwrap();
                }
            }
            connections
        });
        let result = run(
            address,
            "localhost",
            "",
            Duration::from_millis(200),
            &Fingerprint::default(),
            || true,
        );
        assert_eq!(server.join().unwrap(), 4);
        assert_eq!(result.service_name.as_deref(), Some("Memcached"));
        let detection = result.service_detection.unwrap();
        assert_eq!(detection.transport, "tcp");
        assert_eq!(detection.attempts, 4);
        assert!(valid(&detection));
    }
    #[test]
    fn datastore_frames_require_identity_and_complete_length() {
        let body = "# Server\r\nredis_version:7.4.1\r\nrun_id:DISCARD\r\n";
        let wire = format!("${}\r\n{body}\r\n", body.len());
        let result = response(wire.as_bytes());
        assert_eq!(result.service_name.as_deref(), Some("Redis"));
        assert_eq!(result.version.as_deref(), Some("7.4.1"));
        assert!(!serde_json::to_string(&result).unwrap().contains("DISCARD"));
        for length in 0..wire.len() {
            assert!(response(&wire.as_bytes()[..length]).service_name.is_none());
        }
        assert!(response(b"+PONG\r\n").service_name.is_none());
        let protected = response(b"-NOAUTH Authentication required\r\n");
        assert_eq!(protected.service_name.as_deref(), Some("RESP"));
        assert!(protected.product.is_none());
        assert_eq!(
            response(b"VERSION 1.6.33\r\n").service_name.as_deref(),
            Some("Memcached")
        );
    }
    #[test]
    fn selected_industrial_storage_profiles_skip_generic_application_writes_without_claiming_identity()
     {
        for port in [
            79, 102, 111, 113, 135, 1049, 1050, 1433, 2049, 2404, 2809, 3205, 3260, 5094, 5666,
            20000,
        ] {
            let result = run(
                format!("127.0.0.1:{port}").parse().unwrap(),
                "localhost",
                "",
                Duration::from_secs(1),
                &Fingerprint::default(),
                || panic!("selected native profile must not start generic transport requests"),
            );
            assert!(result.service_name.is_none());
            let detection = result.service_detection.unwrap();
            assert!(valid(&detection));
            assert_eq!(detection.attempts, 0);
            assert_eq!(detection.status, "unknown");
            assert!(detection.protocol.is_empty());
        }
    }
    #[test]
    fn native_profile_and_known_identity_preserve_previously_observed_tls_without_plaintext_fallback()
     {
        for protocol in [None, Some("iSCSI")] {
            let known = Fingerprint {
                service_name: protocol.map(str::to_string),
                service_detection: Some(Detection {
                    transport: "tls".into(),
                    status: "unknown".into(),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let result = run(
                "127.0.0.1:3260".parse().unwrap(),
                "localhost",
                "",
                Duration::from_secs(1),
                &known,
                || panic!("prior TLS metadata must not start generic plaintext requests"),
            );
            let detection = result.service_detection.unwrap();
            assert_eq!(detection.transport, "tls");
            assert_eq!(detection.attempts, 0);
            assert_eq!(detection.protocol, protocol.unwrap_or(""));
        }
    }
    #[test]
    fn cancelled_probe_and_confirmed_greeting_send_no_requests() {
        let result = run(
            "127.0.0.1:1".parse().unwrap(),
            "localhost",
            "",
            Duration::from_millis(10),
            &Fingerprint::default(),
            || false,
        );
        assert_eq!(result.service_detection.unwrap().attempts, 0);
        let known = crate::service_detect::greeting(b"SSH-2.0-OpenSSH_9.9\r\n");
        let result = run(
            "127.0.0.1:1".parse().unwrap(),
            "localhost",
            "",
            Duration::from_millis(10),
            &known,
            || true,
        );
        let detection = result.service_detection.unwrap();
        assert!(valid(&detection));
        assert_eq!(detection.protocol, "SSH");
        assert_eq!(detection.attempts, 0);
    }
}
