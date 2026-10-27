// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded datastore metadata checks; no keys, values, credentials or writes.
use crate::protocol_checks::ResultRow;
use std::{
    io::{Read, Write},
    net::SocketAddr,
    time::{Duration, Instant},
};

fn row(status: &str, evidence: String) -> ResultRow {
    ResultRow {
        id: "native-redis-metadata".into(),
        title: "Redis unauthenticated metadata access".into(),
        status: status.into(),
        severity: if status == "risk_indicator" { "low" } else { "info" }.into(),
        evidence,
        recommendation: "Restrict datastore network access and require appropriate authentication; review data permissions separately".into(),
        details: Default::default(),
    }
}
fn version(value: &str) -> Option<&str> {
    (!value.is_empty()
        && value.len() <= 80
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._+-".contains(&b))
        && value.bytes().any(|b| b.is_ascii_digit()))
    .then_some(value)
}
fn interpret(bytes: &[u8]) -> Option<ResultRow> {
    if bytes.len() > 32768 {
        return None;
    }
    let text = std::str::from_utf8(bytes).ok()?;
    let end = bytes.windows(2).position(|w| w == b"\r\n")?;
    let first = &text[..end];
    if first.starts_with('-') && end + 2 == bytes.len() {
        let reason = if first.starts_with("-NOAUTH ") {
            "The endpoint required authentication for INFO default"
        } else if first.starts_with("-NOPERM ") {
            "The endpoint denied permission for INFO default"
        } else if first.starts_with("-DENIED ") {
            "The endpoint denied the diagnostic request under its access policy"
        } else {
            return None;
        };
        return Some(row(
            "observed",
            format!("{reason}; no credentials or data commands were sent"),
        ));
    }
    let length = first.strip_prefix('$')?.parse::<usize>().ok()?;
    if length > 16384 || bytes.len() != end + 2 + length + 2 || !bytes.ends_with(b"\r\n") {
        return None;
    }
    let body = &text[end + 2..end + 2 + length];
    let mut lines = body
        .lines()
        .filter_map(|line| line.strip_prefix("redis_version:"));
    let server_version = version(lines.next()?)?;
    if lines.next().is_some() || !body.lines().any(|line| line == "# Server") {
        return None;
    }
    let mut result = row(
        "risk_indicator",
        format!(
            "INFO default returned Redis version {server_version} without supplied credentials; server/operational statistics are advertisements. Key/value access, configuration, writes and CVE applicability were not tested"
        ),
    );
    let mut seen = std::collections::BTreeSet::new();
    // Keep operational inventory; omit run IDs, executable/config paths, client
    // addresses, replica peers, modules and arbitrary extension sections.
    const FIELDS: &[&str] = &[
        "redis_version",
        "redis_mode",
        "os",
        "arch_bits",
        "multiplexing_api",
        "gcc_version",
        "process_id",
        "tcp_port",
        "uptime_in_seconds",
        "uptime_in_days",
        "hz",
        "configured_hz",
        "lru_clock",
        "connected_clients",
        "blocked_clients",
        "maxclients",
        "used_memory",
        "used_memory_human",
        "used_memory_rss",
        "used_memory_peak",
        "maxmemory",
        "maxmemory_policy",
        "mem_fragmentation_ratio",
        "loading",
        "rdb_changes_since_last_save",
        "rdb_last_save_time",
        "rdb_last_bgsave_status",
        "aof_enabled",
        "aof_last_bgrewrite_status",
        "total_connections_received",
        "total_commands_processed",
        "instantaneous_ops_per_sec",
        "rejected_connections",
        "expired_keys",
        "evicted_keys",
        "keyspace_hits",
        "keyspace_misses",
        "role",
        "connected_slaves",
        "master_link_status",
        "master_sync_in_progress",
        "used_cpu_sys",
        "used_cpu_user",
        "cluster_enabled",
    ];
    for line in body.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let keyspace = key.strip_prefix("db").is_some_and(|index| {
            !index.is_empty() && index.len() <= 5 && index.bytes().all(|byte| byte.is_ascii_digit())
        }) && value.split(',').all(|field| {
            field.split_once('=').is_some_and(|(name, number)| {
                matches!(name, "keys" | "expires" | "avg_ttl" | "subexpiry")
                    && number.parse::<u64>().is_ok()
            })
        });
        if !FIELDS.contains(&key) && !keyspace {
            continue;
        }
        if !seen.insert(key)
            || value.is_empty()
            || value.len() > 200
            || value.chars().any(char::is_control)
        {
            return None;
        }
        result
            .details
            .entry("Server and operational inventory".into())
            .or_default()
            .push(format!("{key}: {value}"));
    }
    Some(result)
}

pub fn run(
    address: SocketAddr,
    interface: &str,
    timeout: Duration,
    identified_protocol: &str,
    host: &str,
    secure: bool,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    match identified_protocol {
        "Memcached" => {
            return vec![crate::native_memcached::tcp(
                crate::native_wire::Endpoint {
                    address,
                    host,
                    interface,
                    tls: secure,
                },
                timeout,
                &mut active,
            )];
        }
        "Redis" | "RESP" => {}
        "" if address.port() == 11211 => {
            return vec![crate::native_memcached::tcp(
                crate::native_wire::Endpoint {
                    address,
                    host,
                    interface,
                    tls: secure,
                },
                timeout,
                &mut active,
            )];
        }
        "" if address.port() == 6379 => {}
        _ => return vec![],
    }
    exchange(address, interface, timeout, (host, secure), &mut active)
}

trait Io: Read + Write {}
impl<T: Read + Write> Io for T {}
fn exchange(
    address: SocketAddr,
    interface: &str,
    timeout: Duration,
    transport: (&str, bool),
    active: &mut impl FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    let timeout = timeout
        .min(Duration::from_millis(650))
        .max(Duration::from_millis(1));
    let deadline = Instant::now() + timeout;
    let result = (|| {
        let stream = crate::net_policy::tcp_connect(address, timeout, interface).ok()?;
        if !active() || Instant::now() >= deadline {
            return None;
        }
        stream
            .set_write_timeout(Some(
                deadline
                    .saturating_duration_since(Instant::now())
                    .max(Duration::from_millis(1)),
            ))
            .ok()?;
        stream.set_read_timeout(Some(timeout)).ok()?;
        let mut stream: Box<dyn Io> = if transport.1 {
            Box::new(
                crate::tls::TlsStream::wrap_socket_cancellable(
                    stream,
                    transport.0,
                    deadline,
                    &mut *active,
                )
                .ok()?,
            )
        } else {
            Box::new(stream)
        };
        stream.write_all(b"*1\r\n$4\r\nINFO\r\n").ok()?;
        let mut bytes = Vec::new();
        let mut block = [0u8; 2048];
        while bytes.len() < 32768 && Instant::now() < deadline && active() {
            let limit = block.len().min(32768 - bytes.len());
            match stream.read(&mut block[..limit]) {
                Ok(0) => break,
                Ok(n) => bytes.extend_from_slice(&block[..n]),
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => break,
            }
            if let Some(result) = interpret(&bytes) {
                return Some(result);
            }
        }
        None
    })();
    vec![result.unwrap_or_else(|| row("not_assessed","No complete supported metadata response within the configured time/byte budget; this does not establish authentication, product identity or secure configuration".into()))]
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redis_requires_complete_frame_and_discards_sensitive_fields() {
        let body = "# Server\r\nredis_version:7.4.1\r\nrun_id:session-secret\r\nconfig_file:/private/file\r\n";
        let response = format!("${}\r\n{body}\r\n", body.len());
        let result = interpret(response.as_bytes()).unwrap();
        assert_eq!(result.status, "risk_indicator");
        assert!(result.evidence.contains("7.4.1"));
        assert!(
            !result.evidence.contains("session-secret") && !result.evidence.contains("/private")
        );
        for len in 0..response.len() {
            assert!(interpret(&response.as_bytes()[..len]).is_none());
        }
        assert!(interpret(b"$18446744073709551615\r\n").is_none());
    }
    #[test]
    fn redis_access_denials_are_observations_without_raw_error_text() {
        for response in [
            "-NOAUTH private detail\r\n",
            "-NOPERM private detail\r\n",
            "-DENIED private detail\r\n",
        ] {
            let result = interpret(response.as_bytes()).unwrap();
            assert_eq!(result.status, "observed");
            assert!(!result.evidence.contains("private detail"));
        }
        assert!(interpret(b"+PONG\r\n").is_none());
    }
    #[test]
    fn cancelled_datastore_check_never_connects() {
        assert!(
            run(
                "127.0.0.1:6379".parse().unwrap(),
                "",
                Duration::from_millis(100),
                "",
                "localhost",
                false,
                || false
            )
            .is_empty()
        );
    }
    #[test]
    fn loopback_uses_only_fixed_metadata_request() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let expected = b"*1\r\n$4\r\nINFO\r\n";
            let mut request = vec![0; expected.len()];
            stream.read_exact(&mut request).unwrap();
            assert_eq!(request, expected);
            stream
                .write_all(b"-NOAUTH Authentication required\r\n")
                .unwrap();
        });
        let rows = exchange(
            address,
            "",
            Duration::from_millis(650),
            ("localhost", false),
            &mut || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].status, "observed");
        assert!(crate::protocol_checks::validate(&rows));
    }
    #[test]
    fn redis_info_projects_operational_fields_and_counts_but_no_peers_or_paths() {
        let body = "# Server\r\nredis_version:7.4.1\r\nos:Linux fixture\r\n# Clients\r\nconnected_clients:3\r\n# Memory\r\nused_memory:1024\r\n# Persistence\r\naof_enabled:1\r\n# Stats\r\ntotal_commands_processed:200\r\n# Replication\r\nrole:master\r\nmaster_host:private-peer\r\n# CPU\r\nused_cpu_sys:1.25\r\n# Keyspace\r\ndb0:keys=10,expires=2,avg_ttl=300\r\nconfig_file:/private/redis.conf\r\n";
        let packet = format!("${}\r\n{body}\r\n", body.len());
        let row = interpret(packet.as_bytes()).unwrap();
        let json = serde_json::to_string(&row).unwrap();
        for expected in [
            "connected_clients: 3",
            "used_memory: 1024",
            "aof_enabled: 1",
            "total_commands_processed: 200",
            "role: master",
            "used_cpu_sys: 1.25",
            "db0: keys=10",
        ] {
            assert!(json.contains(expected));
        }
        assert!(!json.contains("private-peer"));
        assert!(!json.contains("redis.conf"));
        let duplicate = body.replace(
            "connected_clients:3",
            "connected_clients:3\r\nconnected_clients:5",
        );
        assert!(interpret(format!("${}\r\n{duplicate}\r\n", duplicate.len()).as_bytes()).is_none());
    }
}
