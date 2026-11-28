// SPDX-License-Identifier: AGPL-3.0-only
//! Explicitly opted-in SMB share advertisements and one selected directory page.
use crate::{
    auth::AuditConfig,
    native_smb_session::{Smb, decode_utf16},
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
fn component(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && !value
            .chars()
            .any(|c| c.is_control() || "\\/:*?\"<>|".contains(c))
        && value != "."
        && value != ".."
}
pub fn valid_scope(share: &str, path: &str) -> bool {
    component(share)
        && !share.eq_ignore_ascii_case("IPC$")
        && path.len() <= 512
        && !path.starts_with(['\\', '/'])
        && !path.contains('/')
        && (path.is_empty() || path.split('\\').all(component))
}
fn base(id: &str) -> ResultRow {
    ResultRow{id:id.into(),title:if id=="native-smb-ls"{"SMB selected directory metadata"}else{"SMB share name advertisements"}.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"Explicit SMB metadata session unavailable, rejected, unsupported, cancelled or outside its shared budget; no vulnerability conclusion.".into(),..Default::default()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    audit: &AuditConfig,
    share: &str,
    path: &str,
    ids: &[&str],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut rows = ids
        .iter()
        .filter(|id| ["native-smb-enum-shares", "native-smb-ls"].contains(id))
        .map(|id| base(id))
        .collect::<Vec<_>>();
    if rows.is_empty() {
        return rows;
    }
    let deadline = Instant::now() + timeout.min(Duration::from_secs(5));
    let Ok(mut smb) = Smb::connect(endpoint, audit, deadline, active) else {
        return rows;
    };
    for row in &mut rows {
        let result = if row.id == "native-smb-ls" {
            if !valid_scope(share, path) {
                continue;
            }
            list(&mut smb, endpoint.host, share, path)
        } else {
            shares(&mut smb, endpoint.host)
        };
        match result {
            Ok(values) => {
                row.status = "observed".into();
                row.evidence=if row.id=="native-smb-ls" {"One bounded directory metadata page on the explicitly selected share and directory, authenticated by the single configured pair and SMB2 HMAC-SHA256 signatures. At most 64 entries; the page may omit further entries. Names, advertised sizes and attributes describe only current account visibility. No recursion, referrals, file-content reads, writes or returned-host follow-up."}else{"Bounded SRVSVC NetrShareEnum level-0 requests through the canonical IPC$/srvsvc pipe, protected by authenticated SMB2 HMAC-SHA256 signatures. At most 4096 share names; a list beyond that cap is reported as truncated. Returned names are advertisements and never followed. No share access checks, file-content reads, writes or returned-host follow-up."}.into();
                row.details = BTreeMap::from([(
                    "Returned metadata advertisements".into(),
                    values.into_iter().map(|v| redact(v, audit)).collect(),
                )]);
            }
            Err(_) => {
                row.evidence="Selected metadata operation denied, malformed, unsupported or interrupted; no complete result retained. This does not establish complete inventory, account privileges or secure configuration.".into();
            }
        }
        smb.disconnect();
    }
    smb.logout();
    rows
}
fn redact(mut value: String, audit: &AuditConfig) -> String {
    for secret in audit.passwords.iter().filter(|s| !s.is_empty()) {
        value = value.replace(secret, "[REDACTED]")
    }
    if value.len() > 500 {
        let mut boundary = 500;
        while !value.is_char_boundary(boundary) {
            boundary -= 1;
        }
        value.truncate(boundary);
    }
    value
}
fn list(smb: &mut Smb<'_>, host: &str, share: &str, path: &str) -> Result<Vec<String>, Error> {
    smb.tree_connect(host, share)?;
    let file = smb.open(path, true)?;
    let result = smb.list(file);
    smb.close(file);
    result
}
fn rpc(kind: u8, id: u32, body: &[u8]) -> Vec<u8> {
    let mut p = vec![5, 0, kind, 3, 0x10, 0, 0, 0];
    p.extend(((body.len() + 16) as u16).to_le_bytes());
    p.extend([0, 0]);
    p.extend(id.to_le_bytes());
    p.extend(body);
    p
}
fn rpc_body(bytes: &[u8], kind: u8, id: u32) -> Result<&[u8], Error> {
    if bytes.len() < 16
        || bytes[..8] != [5, 0, kind, 3, 0x10, 0, 0, 0]
        || u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize != bytes.len()
        || bytes[10..12] != [0, 0]
        || bytes[12..16] != id.to_le_bytes()
    {
        return Err(Error::InvalidResponse);
    }
    Ok(&bytes[16..])
}
fn bind() -> Vec<u8> {
    let mut b = vec![0xb8, 0x10, 0xb8, 0x10, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0];
    b.extend([
        0xc8, 0x4f, 0x32, 0x4b, 0x70, 0x16, 0xd3, 0x01, 0x12, 0x78, 0x5a, 0x47, 0xbf, 0x6e, 0xe1,
        0x88,
    ]);
    b.extend([3, 0, 0, 0]);
    b.extend([
        4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48, 0x60, 2,
        0, 0, 0,
    ]);
    rpc(11, 1, &b)
}
fn bind_accepted(packet: &[u8]) -> Result<(), Error> {
    let b = rpc_body(packet, 12, 1)?;
    if b.len() < 10 {
        return Err(Error::InvalidResponse);
    }
    let address = u16::from_le_bytes([b[8], b[9]]) as usize;
    let at = (10 + address + 3) & !3;
    let result = b.get(at..at + 28).ok_or(Error::InvalidResponse)?;
    if result[..8] != [1, 0, 0, 0, 0, 0, 0, 0]
        || result[8..]
            != [
                4, 0x5d, 0x88, 0x8a, 0xeb, 0x1c, 0xc9, 0x11, 0x9f, 0xe8, 8, 0, 0x2b, 0x10, 0x48,
                0x60, 2, 0, 0, 0,
            ]
    {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
/// Upper bound on advertised share names retained for one host.
const MAX_SHARES: usize = 4096;
/// NetrShareEnum pages requested before an unfinished list is reported truncated.
const MAX_ENUM_PAGES: usize = 64;
/// PreferedMaximumLength for one NetrShareEnum page.
const ENUM_PAGE_BYTES: u32 = 65536;
/// Transport allowance for one srvsvc conversation: every page or descriptor.
const SRVSVC_BUDGET: usize = 4 * 1024 * 1024;
/// Largest reassembled DCE/RPC response stub.
const MAX_STUB: usize = 2 * 1024 * 1024;
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_MORE_DATA: u32 = 234;

/// Advertised share names; `truncated` is set when the server still reported
/// more entries after the page or name cap.
pub(crate) struct ShareList {
    pub names: Vec<String>,
    pub truncated: bool,
}

/// Share-level (not NTFS) security descriptor from NetrShareGetInfo level 502.
pub(crate) enum ShareSecurity {
    Descriptor(Vec<u8>),
    /// Level 502 requires administrative rights on the server.
    Denied,
    Unsupported,
}

/// SRVSVC NetrShareEnum level-0 advertisement names for one session.
pub(crate) fn shares(smb: &mut Smb<'_>, host: &str) -> Result<Vec<String>, Error> {
    share_list(smb, host).map(|list| list.names)
}

/// Paged SRVSVC NetrShareEnum level 0, following the resume handle while the
/// server answers ERROR_MORE_DATA.
pub(crate) fn share_list(smb: &mut Smb<'_>, host: &str) -> Result<ShareList, Error> {
    with_srvsvc(smb, host, |smb, file| {
        let mut list = ShareList {
            names: vec![],
            truncated: false,
        };
        let mut seen = std::collections::BTreeSet::new();
        let mut resume = 0u32;
        for page in 0..MAX_ENUM_PAGES {
            // NULL ServerName refers to the bound server. Level zero returns names only.
            let stub = [0u32, 0, 0, 0x20000, 0, 0, ENUM_PAGE_BYTES, 0x20004, resume]
                .into_iter()
                .flat_map(u32::to_le_bytes)
                .collect::<Vec<_>>();
            let body = call(smb, file, 2 + page as u32, 15, &stub)?;
            let (names, next, status) = parse_shares(&body)?;
            for name in names {
                if list.names.len() >= MAX_SHARES {
                    list.truncated = true;
                    return Ok(list);
                }
                if seen.insert(name.to_lowercase()) {
                    list.names.push(name);
                }
            }
            if status != ERROR_MORE_DATA {
                return Ok(list);
            }
            if next == 0 || next == resume {
                break;
            }
            resume = next;
        }
        list.truncated = true;
        Ok(list)
    })
}

/// NetrShareGetInfo level 502 for each named share. The first denial ends the
/// queries: the right is server-wide, so later shares are denied as well.
pub(crate) fn share_security(
    smb: &mut Smb<'_>,
    host: &str,
    names: &[String],
) -> Result<BTreeMap<String, ShareSecurity>, Error> {
    with_srvsvc(smb, host, |smb, file| {
        let mut result = BTreeMap::new();
        for (index, name) in names.iter().enumerate() {
            let mut stub = vec![0u8; 4];
            let units = name.encode_utf16().count() + 1;
            for word in [units as u32, 0, units as u32] {
                stub.extend(word.to_le_bytes());
            }
            stub.extend(crate::native_smb_session::utf16(name));
            stub.extend([0, 0]);
            while !stub.len().is_multiple_of(4) {
                stub.push(0);
            }
            stub.extend(502u32.to_le_bytes());
            let body = call(smb, file, 2 + index as u32, 16, &stub)?;
            let security = parse_share_info_502(&body)?;
            let denied = matches!(security, ShareSecurity::Denied);
            result.insert(name.clone(), security);
            if denied {
                for rest in &names[index + 1..] {
                    result.insert(rest.clone(), ShareSecurity::Denied);
                }
                break;
            }
        }
        Ok(result)
    })
}

fn with_srvsvc<T>(
    smb: &mut Smb<'_>,
    host: &str,
    run: impl FnOnce(&mut Smb<'_>, [u8; 16]) -> Result<T, Error>,
) -> Result<T, Error> {
    smb.reserve(SRVSVC_BUDGET, SRVSVC_BUDGET)?;
    smb.tree_connect(host, "IPC$")?;
    let file = smb.open("srvsvc", false)?;
    let result = (|| {
        let bound = smb.pipe_transceive(file, &bind())?;
        bind_accepted(&bound)?;
        run(smb, file)
    })();
    smb.close(file);
    smb.disconnect();
    result
}

/// One srvsvc request; returns the response stub reassembled from every
/// fragment. The bind negotiates 4280-byte fragments, so larger answers span
/// several PDUs, and one PDU may itself exceed a single pipe transfer.
fn call(
    smb: &mut Smb<'_>,
    file: [u8; 16],
    id: u32,
    opnum: u16,
    stub: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut b = vec![];
    b.extend((stub.len() as u32).to_le_bytes());
    b.extend([0, 0]);
    b.extend(opnum.to_le_bytes());
    b.extend(stub);
    let mut pending = smb.pipe_transceive(file, &rpc(0, id, &b))?;
    let mut result = vec![];
    let mut first = true;
    loop {
        while pending.len() < 16 {
            pending.extend(smb.pipe_read(file, 8192)?);
        }
        let flags = pending[3];
        if pending[..3] != [5, 0, 2]
            || pending[4..8] != [0x10, 0, 0, 0]
            || pending[10..12] != [0, 0]
            || pending[12..16] != id.to_le_bytes()
            || (flags & 1 != 0) != first
            || flags & !3 != 0
        {
            return Err(Error::InvalidResponse);
        }
        let length = u16::from_le_bytes([pending[8], pending[9]]) as usize;
        if length < 24 {
            return Err(Error::InvalidResponse);
        }
        while pending.len() < length {
            pending.extend(smb.pipe_read(file, (length - pending.len()).min(8192))?);
        }
        // Presentation context zero, no cancels, reserved byte.
        if pending[20..24] != [0, 0, 0, 0] || result.len() + length - 24 > MAX_STUB {
            return Err(Error::InvalidResponse);
        }
        result.extend_from_slice(&pending[24..length]);
        pending.drain(..length);
        first = false;
        if flags & 2 != 0 {
            return if pending.is_empty() {
                Ok(result)
            } else {
                Err(Error::InvalidResponse)
            };
        }
    }
}
struct Ndr<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl Ndr<'_> {
    fn word(&mut self) -> Result<u32, Error> {
        let end = self.at.checked_add(4).ok_or(Error::InvalidResponse)?;
        let result = u32::from_le_bytes(
            self.bytes
                .get(self.at..end)
                .ok_or(Error::InvalidResponse)?
                .try_into()
                .unwrap(),
        );
        self.at = end;
        Ok(result)
    }
    fn string(&mut self) -> Result<String, Error> {
        self.bounded_string(257)
    }
    fn bounded_string(&mut self, limit: usize) -> Result<String, Error> {
        let maximum = self.word()? as usize;
        let offset = self.word()?;
        let actual = self.word()? as usize;
        if offset != 0 || actual == 0 || actual > limit || actual > maximum || maximum > 65536 {
            return Err(Error::InvalidResponse);
        }
        let end = self.at + actual * 2;
        let bytes = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        if bytes[bytes.len() - 2..] != [0, 0] {
            return Err(Error::InvalidResponse);
        }
        let result = decode_utf16(&bytes[..bytes.len() - 2])?;
        self.align(end)?;
        Ok(result)
    }
    fn align(&mut self, end: usize) -> Result<(), Error> {
        self.at = (end + 3) & !3;
        if self.at > self.bytes.len() {
            return Err(Error::InvalidResponse);
        }
        Ok(())
    }
}
/// One NetrShareEnum page: names, the next resume handle and the WERROR.
fn parse_shares(bytes: &[u8]) -> Result<(Vec<String>, u32, u32), Error> {
    let mut n = Ndr { bytes, at: 0 };
    if n.word()? != 0 || n.word()? != 0 || n.word()? == 0 {
        return Err(Error::InvalidResponse);
    }
    let count = n.word()? as usize;
    let pointer = n.word()?;
    if count > MAX_SHARES || count > 0 && pointer == 0 {
        return Err(Error::ByteLimit);
    }
    let mut result = vec![];
    if pointer != 0 {
        if n.word()? as usize != count {
            return Err(Error::InvalidResponse);
        }
        for _ in 0..count {
            if n.word()? == 0 {
                return Err(Error::InvalidResponse);
            }
        }
        for _ in 0..count {
            result.push(n.string()?);
        }
    }
    let _total = n.word()?;
    let mut resume = 0;
    if n.word()? != 0 {
        resume = n.word()?;
    }
    let status = n.word()?;
    if ![0, ERROR_MORE_DATA].contains(&status) || n.at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok((result, resume, status))
}
/// NetrShareGetInfo level 502 response (MS-SRVS 2.2.4.26): the share's own
/// security descriptor, not the NTFS ACL of its root folder.
fn parse_share_info_502(bytes: &[u8]) -> Result<ShareSecurity, Error> {
    let mut n = Ndr { bytes, at: 0 };
    if n.word()? != 502 {
        return Err(Error::InvalidResponse);
    }
    if n.word()? == 0 {
        let status = n.word()?;
        if n.at != bytes.len() {
            return Err(Error::InvalidResponse);
        }
        return Ok(match status {
            ERROR_ACCESS_DENIED => ShareSecurity::Denied,
            _ => ShareSecurity::Unsupported,
        });
    }
    let mut fields = [0u32; 10];
    for field in &mut fields {
        *field = n.word()?;
    }
    // netname, remark, path and passwd follow as deferred strings in order.
    for pointer in [fields[0], fields[2], fields[6], fields[7]] {
        if pointer != 0 {
            n.bounded_string(4096)?;
        }
    }
    let size = fields[8] as usize;
    let descriptor = if fields[9] == 0 {
        None
    } else {
        if n.word()? as usize != size || size > 65536 {
            return Err(Error::InvalidResponse);
        }
        let end = n.at + size;
        let descriptor = bytes.get(n.at..end).ok_or(Error::InvalidResponse)?.to_vec();
        n.align(end)?;
        Some(descriptor)
    };
    let status = n.word()?;
    if n.at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(match (status, descriptor) {
        (0, Some(descriptor)) if !descriptor.is_empty() => ShareSecurity::Descriptor(descriptor),
        (ERROR_ACCESS_DENIED, _) => ShareSecurity::Denied,
        _ => ShareSecurity::Unsupported,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_scope_rejects_referrals_traversal_and_wildcards() {
        for (s, p) in [
            ("IPC$", ""),
            ("share", ".."),
            ("share", "\\remote\\x"),
            ("share", "x/y"),
            ("share", "x\\.."),
            ("share", "*"),
        ] {
            assert!(!valid_scope(s, p));
        }
        assert!(valid_scope("Selected", ""));
        assert!(valid_scope("Selected", "reports\\annual"));
    }
    #[test]
    fn cancellation_does_not_open_a_session_or_report_observations() {
        let audit = AuditConfig {
            enabled: true,
            usernames: vec!["placeholder".into()],
            passwords: vec![String::new()],
            ..Default::default()
        };
        let endpoint = Endpoint {
            address: std::net::SocketAddr::from(([127, 0, 0, 1], 9)),
            host: "127.0.0.1",
            interface: "",
            tls: false,
        };
        let mut checks = 0;
        let rows = run(
            endpoint,
            &audit,
            "Selected",
            "",
            &["native-smb-enum-shares", "native-smb-ls"],
            Duration::from_secs(1),
            &mut || {
                checks += 1;
                false
            },
        );
        assert_eq!(checks, 1);
        assert!(
            rows.iter()
                .all(|row| row.status == "not_assessed" && row.details.is_empty())
        );
    }
    #[test]
    fn redacted_metadata_stays_within_utf8_byte_budget() {
        let audit = AuditConfig {
            passwords: vec!["a".into()],
            ..Default::default()
        };
        let value = redact("éa".repeat(130), &audit);
        assert!(value.len() <= 500);
        assert!(!value.contains('a'));
        assert!(std::str::from_utf8(value.as_bytes()).is_ok());
    }
    #[test]
    fn independent_ndr_share_fixture() {
        let mut p = [0u32, 0, 0x20000, 1, 0x20004, 1, 0x20008, 2, 0, 2]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        p.extend([b'A', 0, 0, 0]);
        for word in [1u32, 0, 0] {
            p.extend(word.to_le_bytes())
        }
        assert_eq!(parse_shares(&p).unwrap(), (vec!["A".to_string()], 0, 0));
        p[12..16].copy_from_slice(&65u32.to_le_bytes());
        assert!(parse_shares(&p).is_err());
        p[12..16].copy_from_slice(&4097u32.to_le_bytes());
        assert_eq!(parse_shares(&p).err(), Some(Error::ByteLimit));
    }
    #[test]
    fn more_data_page_returns_resume_handle_and_status() {
        let mut p = [0u32, 0, 0x20000, 1, 0x20004, 1, 0x20008, 2, 0, 2]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        p.extend([b'A', 0, 0, 0]);
        for word in [3u32, 0x2000c, 7, ERROR_MORE_DATA] {
            p.extend(word.to_le_bytes())
        }
        assert_eq!(
            parse_shares(&p).unwrap(),
            (vec!["A".to_string()], 7, ERROR_MORE_DATA)
        );
        let end = p.len();
        p[end - 4..].copy_from_slice(&5u32.to_le_bytes());
        assert!(parse_shares(&p).is_err());
    }
    fn ndr_string(value: &str) -> Vec<u8> {
        let units = value.encode_utf16().count() as u32 + 1;
        let mut out = [units, 0, units]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        out.extend(crate::native_smb_session::utf16(value));
        out.extend([0, 0]);
        while out.len() % 4 != 0 {
            out.push(0);
        }
        out
    }
    #[test]
    fn share_info_502_returns_the_share_descriptor_or_denial() {
        let descriptor = [1u8, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 9];
        let mut p = [502u32, 0x20000, 0x20004, 0, 0x20008, 0, 0xffff_ffff, 1, 0x2000c, 0]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        p.extend((descriptor.len() as u32).to_le_bytes());
        p.extend(0x20010u32.to_le_bytes());
        p.extend(ndr_string("Data"));
        p.extend(ndr_string(""));
        p.extend(ndr_string("C:\\Data"));
        p.extend((descriptor.len() as u32).to_le_bytes());
        p.extend(descriptor);
        p.extend([0, 0, 0]);
        p.extend(0u32.to_le_bytes());
        assert!(
            matches!(parse_share_info_502(&p), Ok(ShareSecurity::Descriptor(bytes)) if bytes == descriptor)
        );
        let denied = [502u32, 0, ERROR_ACCESS_DENIED]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect::<Vec<_>>();
        assert!(matches!(
            parse_share_info_502(&denied),
            Ok(ShareSecurity::Denied)
        ));
        p.push(0);
        assert!(parse_share_info_502(&p).is_err());
    }
    #[test]
    fn rpc_rejects_fragment_auth_and_wrong_call() {
        let p = rpc(2, 2, &[0; 8]);
        assert!(rpc_body(&p, 2, 3).is_err());
        let mut q = p.clone();
        q[3] = 1;
        assert!(rpc_body(&q, 2, 2).is_err());
        q = p;
        q[10] = 1;
        assert!(rpc_body(&q, 2, 2).is_err());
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
    fn private_signed_samba_share_and_directory_inventory() {
        let mut running = None;
        let path = if let Ok(path) = std::env::var("CUMO_SMB_FIXTURE_CONFIG") {
            path
        } else {
            let child = crate::test_peer::command("smb")
                .arg("--serve")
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
            "Selected",
            "",
            &["native-smb-enum-shares", "native-smb-ls"],
            Duration::from_secs(5),
            &mut || true,
        );
        assert_eq!(rows.len(), 2);
        for row in &rows {
            assert_eq!(row.status, "observed", "{}: {}", row.id, row.evidence);
        }
        assert!(rows[0].details.values().flatten().any(|v| v == "Selected"));
        assert!(
            rows[1]
                .details
                .values()
                .flatten()
                .any(|v| v.starts_with("metadata-only.txt | bytes="))
        );
        let encoded = serde_json::to_string(&rows).unwrap();
        assert!(!encoded.contains(&audit.passwords[0]));
        drop(running);
    }
}
