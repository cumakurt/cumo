// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit, bounded SRVSVC session advertisements and server counters.
use crate::{
    auth::AuditConfig,
    native_smb_rpc::{Ndr, Rpc, words},
    native_smb_session::Smb,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
const SRVSVC: [u8; 16] = [
    0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 1, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1, 0x88,
];
const IDS: [&str; 2] = ["native-smb-enum-sessions", "native-smb-server-stats"];
pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    ids: &[&str],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut rows = ids
        .iter()
        .filter(|id| IDS.contains(id))
        .map(|id| {
            let stats = *id == IDS[1];
            ResultRow {
                id: (*id).into(),
                title: if stats {
                    "SMB server statistics"
                } else {
                    "SMB file-share session advertisements"
                }
                .into(),
                status: "not_assessed".into(),
                severity: "info".into(),
                evidence: if stats {
                    "Explicit signed SMB SRVSVC NetrServerStatisticsGet was unavailable, denied, unsupported on this peer (including Samba op-range faults), malformed, cancelled or outside the shared budget; Windows-compatible statistics remain fixture-proven only and no Samba interoperability or vulnerability conclusion is claimed."
                } else {
                    "Explicit signed SMB SRVSVC query unavailable, denied, unsupported, malformed, cancelled or outside the shared budget; no inventory or vulnerability conclusion."
                }
                .into(),
                ..Default::default()
            }
        })
        .collect::<Vec<_>>();
    if rows.is_empty() {
        return rows;
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    let Ok(mut smb) = Smb::connect(endpoint, audit, deadline, active) else {
        return rows;
    };
    for row in &mut rows {
        let mut phase = "RPC bind";
        let result = (|| {
            let mut rpc = Rpc::bind(&mut smb, endpoint.host, "srvsvc", SRVSVC, 3)?;
            if row.id == IDS[0] {
                // NULL server/client/user filters address the bound server only.
                phase = "Session enumeration";
                let mut response = rpc.call(
                    12,
                    &words(&[0, 0, 0, 10, 10, 0x20000, 0, 0, 4096, 0x20004, 0]),
                )?;
                if unsupported_session_level(&response, 10) {
                    response = rpc.call(
                        12,
                        &words(&[0, 0, 0, 1, 1, 0x20000, 0, 0, 4096, 0x20004, 0]),
                    )?;
                }
                sessions(&response)
            } else {
                let mut request = words(&[0, 0x20000]);
                let service = "LanmanServer"
                    .encode_utf16()
                    .chain(Some(0))
                    .collect::<Vec<_>>();
                request.extend(words(&[service.len() as u32, 0, service.len() as u32]));
                request.extend(service.iter().flat_map(|v| v.to_le_bytes()));
                while !request.len().is_multiple_of(4) {
                    request.push(0)
                }
                request.extend(words(&[0, 0]));
                phase = "Server statistics";
                let response = rpc.call(24, &request)?;
                statistics(&response)
            }
        })();
        if let Ok(values) = result {
            row.status = "observed".into();
            row.evidence=if row.id==IDS[0]{"One bounded SRVSVC NetrSessionEnum level-10 page, with level-1 fallback only after a complete unsupported-level response, authenticated by the configured pair and signed SMB2. At most 64 file-share connection advertisements; paging may omit further sessions. These are SMB sessions, not physical logins or complete interactive-user inventory. Returned clients are never contacted."}else{"SRVSVC NetrServerStatisticsGet level 0 for the fixed LanmanServer service, options zero, over authenticated signed SMB2. Raw server-reported counters describe this service only; they do not establish whole-host uptime, performance, security or complete activity."}.into();
            row.details = BTreeMap::from([(
                "Server-reported metadata".into(),
                values.into_iter().map(|v| redact(v, audit)).collect(),
            )]);
        } else if let Err(error) = result {
            let reason = error.reason();
            row.details
                .insert("Assessment".into(), vec![format!("{phase}: {reason}")]);
            if row.id == IDS[1] {
                row.evidence = format!(
                    "NetrServerStatisticsGet did not complete ({phase}: {reason}). Independent NDR fixtures prove the Windows-compatible level-0 layout; Samba peers commonly return op-range/unsupported faults and stay not_assessed without an interoperability claim."
                );
            }
        }
        smb.disconnect();
    }
    smb.logout();
    crate::protocol_checks::bound(&mut rows);
    rows
}
fn redact(mut v: String, audit: &AuditConfig) -> String {
    for secret in audit.passwords.iter().filter(|s| !s.is_empty()) {
        v = v.replace(secret, "[REDACTED]")
    }
    if v.len() > 500 {
        let mut at = 500;
        while !v.is_char_boundary(at) {
            at -= 1
        }
        v.truncate(at)
    }
    v
}
fn unsupported_session_level(bytes: &[u8], level: u32) -> bool {
    let result = (|| {
        let mut n = Ndr::new(bytes);
        if n.word()? != level
            || n.word()? != level
            || n.word()? == 0
            || n.word()? != 0
            || n.word()? != 0
        {
            return Err(Error::InvalidResponse);
        }
        n.word()?;
        if n.word()? != 0 {
            n.word()?;
        }
        if n.word()? != 124 {
            return Err(Error::InvalidResponse);
        }
        n.finish()
    })();
    result.is_ok()
}
fn sessions(bytes: &[u8]) -> Result<Vec<String>, Error> {
    let mut n = Ndr::new(bytes);
    let level = n.word()?;
    if ![1, 10].contains(&level) || n.word()? != level || n.word()? == 0 {
        return Err(Error::InvalidResponse);
    }
    let count = n.word()? as usize;
    let pointer = n.word()?;
    if count > 64 {
        return Err(Error::ByteLimit);
    }
    if count > 0 && pointer == 0 {
        return Err(Error::InvalidResponse);
    }
    let mut fixed = vec![];
    if pointer != 0 {
        if n.word()? as usize != count {
            return Err(Error::InvalidResponse);
        }
        for _ in 0..count {
            let client = n.word()?;
            let user = n.word()?;
            let opens = if level == 1 { Some(n.word()?) } else { None };
            let age = n.word()?;
            let idle = n.word()?;
            let flags = if level == 1 { Some(n.word()?) } else { None };
            fixed.push((client, user, age, idle, opens, flags));
        }
    }
    let mut values = vec![];
    for (client, user, age, idle, opens, flags) in fixed {
        let client = if client != 0 {
            n.string()?
        } else {
            String::new()
        };
        let user = if user != 0 {
            n.string()?
        } else {
            String::new()
        };
        let mut value = format!(
            "client={client} | user={user} | connected_seconds={age} | idle_seconds={idle}"
        );
        if let (Some(opens), Some(flags)) = (opens, flags) {
            value.push_str(&format!(" | open_files={opens} | flags=0x{flags:08x}"));
        }
        values.push(value);
    }
    let total = n.word()?;
    let resume = n.word()?;
    if resume != 0 {
        n.word()?;
    }
    let status = n.word()?;
    if ![0, 234].contains(&status) {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    values.insert(
        0,
        format!(
            "returned={count} | server_total={total} | more_data={}",
            status == 234
        ),
    );
    Ok(values)
}
/// Independent NDR level-0 statistics parser used by production and offline fixtures.
pub(crate) fn statistics_fixture(bytes: &[u8]) -> Result<Vec<String>, Error> {
    statistics(bytes)
}

fn statistics(bytes: &[u8]) -> Result<Vec<String>, Error> {
    let mut n = Ndr::new(bytes);
    if n.word()? == 0 {
        return Err(Error::InvalidResponse);
    }
    let labels = [
        "collection_start_unix_seconds",
        "file_opens",
        "device_opens",
        "jobs_queued",
        "session_opens",
        "sessions_timed_out",
        "sessions_error_out",
        "password_errors",
        "permission_errors",
        "system_errors",
        "bytes_sent_low",
        "bytes_sent_high",
        "bytes_received_low",
        "bytes_received_high",
        "average_response_milliseconds",
        "request_buffer_shortages",
        "big_buffer_shortages",
    ];
    let mut values = vec![];
    for label in labels {
        values.push(format!("{label}={}", n.word()?));
    }
    if n.word()? != 0 {
        return Err(Error::InvalidResponse);
    }
    n.finish()?;
    Ok(values)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn session_level_fallback_requires_exact_unsupported_empty_page() {
        let packet = words(&[10, 10, 1, 0, 0, 0, 1, 0, 124]);
        assert!(unsupported_session_level(&packet, 10));
        for status in [0, 5, 87] {
            let mut bad = packet.clone();
            bad[32..36].copy_from_slice(&u32::to_le_bytes(status));
            assert!(!unsupported_session_level(&bad, 10));
        }
        let mut bad = packet.clone();
        bad.push(0);
        assert!(!unsupported_session_level(&bad, 10));
        let mut page = words(&[1, 1, 1, 1, 2, 1, 3, 4, 7, 60, 2, 8, 2, 0, 2]);
        page.extend([65, 0, 0, 0]);
        page.extend(words(&[2, 0, 2]));
        page.extend([85, 0, 0, 0]);
        page.extend(words(&[1, 0, 0]));
        let values = sessions(&page).unwrap();
        assert!(values[1].contains("open_files=7"));
        assert!(values[1].contains("flags=0x00000008"));
    }
    #[test]
    fn independent_session_page_has_qualified_counters_and_strings() {
        let mut p = words(&[10, 10, 1, 1, 2, 1, 3, 4, 60, 2, 2, 0, 2]);
        p.extend([65, 0, 0, 0]);
        p.extend(words(&[2, 0, 2]));
        p.extend([85, 0, 0, 0]);
        p.extend(words(&[5, 1, 99, 234]));
        let values = sessions(&p).unwrap();
        assert_eq!(values[0], "returned=1 | server_total=5 | more_data=true");
        assert_eq!(
            values[1],
            "client=A | user=U | connected_seconds=60 | idle_seconds=2"
        );
        p[12..16].copy_from_slice(&65u32.to_le_bytes());
        assert!(sessions(&p).is_err());
    }
    #[test]
    fn statistics_require_complete_successful_fixed_structure() {
        let mut p = words(&[1]);
        p.extend(words(&(0..17).collect::<Vec<_>>()));
        p.extend(words(&[0]));
        assert_eq!(statistics(&p).unwrap().len(), 17);
        p.pop();
        assert!(statistics(&p).is_err());
        p.push(1);
        assert!(statistics(&p).is_err());
    }
    #[test]
    fn cancelled_server_inventory_stays_unassessed() {
        let endpoint = Endpoint {
            address: std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            host: "127.0.0.1",
            interface: "",
            tls: false,
        };
        let rows = run(
            endpoint,
            &AuditConfig::default(),
            &IDS,
            Duration::from_secs(1),
            &mut || false,
        );
        assert_eq!(rows.len(), 2);
        assert!(
            rows.iter()
                .all(|r| r.status == "not_assessed" && r.details.is_empty())
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod service_fixture {
    use super::*;
    use std::{
        io::{BufRead, BufReader},
        os::unix::process::CommandExt,
        process::{Child, Stdio},
    };
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    struct Fixture(Child);
    impl Drop for Fixture {
        fn drop(&mut self) {
            drop(self.0.stdin.take());
            let deadline = Instant::now() + Duration::from_secs(2);
            while Instant::now() < deadline && self.0.try_wait().ok().flatten().is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
            unsafe {
                kill(-(self.0.id() as i32), 15);
            }
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline && self.0.try_wait().ok().flatten().is_none() {
                std::thread::sleep(Duration::from_millis(10));
            }
            unsafe {
                kill(-(self.0.id() as i32), 9);
            }
            let _ = self.0.wait();
        }
    }
    /// A real private Samba instance, with ephemeral mode-0600 credentials and
    /// subordinate user/group mappings; no system accounts or configuration change.
    #[test]
    #[ignore = "requires Linux Samba and root or unshare subordinate uid/gid mappings"]
    fn private_signed_samba_server_inventory() {
        let mut running = None;
        // This test needs the builtin Administrators -> root mapping, so a
        // fixture shared through CUMO_SMB_FIXTURE_CONFIG is only reused when it
        // was started with --server-admin.
        let shared = std::env::var("CUMO_SMB_FIXTURE_CONFIG")
            .ok()
            .filter(|path| {
                std::fs::read(path)
                    .ok()
                    .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
                    .and_then(|config| config["server_admin"].as_bool())
                    .unwrap_or(false)
            });
        let path = if let Some(path) = shared {
            path
        } else {
            let child = crate::test_peer::command("smb")
                .arg("--serve")
                .arg("--server-admin")
                .process_group(0)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::inherit())
                .spawn()
                .expect("private Samba fixture prerequisites");
            running = Some(Fixture(child));
            let mut path = String::new();
            BufReader::new(running.as_mut().unwrap().0.stdout.take().unwrap())
                .read_line(&mut path)
                .expect("private fixture handshake");
            assert!(
                !path.trim().is_empty(),
                "private Samba fixture did not become ready"
            );
            path.trim().to_owned()
        };
        let config: serde_json::Value =
            serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        let port = config["port"].as_u64().unwrap() as u16;
        let audit = AuditConfig {
            enabled: true,
            factory_defaults: false,
            usernames: vec![config["username"].as_str().unwrap().into()],
            passwords: vec![config["password"].as_str().unwrap().into()],
            domain: config["domain"].as_str().unwrap().into(),
            ..Default::default()
        };
        let endpoint = Endpoint {
            address: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            host: "127.0.0.1",
            interface: "",
            tls: false,
        };
        let rows = run(
            endpoint,
            &audit,
            &[IDS[0]],
            Duration::from_secs(5),
            &mut || true,
        );
        assert_eq!(rows.len(), 1);
        for row in &rows {
            assert_eq!(row.status, "observed", "{}: {}", row.id, row.evidence);
        }
        assert!(
            rows[0]
                .details
                .values()
                .flatten()
                .any(|v| v.starts_with("returned="))
        );
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains(&audit.passwords[0]));
        drop(running);
    }
}
