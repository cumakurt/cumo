// SPDX-License-Identifier: AGPL-3.0-only
//! Minimal MIT credential-cache reader.
//!
//! Only the FILE cache format is read: it is the portable output of `kinit`
//! and of the reference implementation. Keyring, KCM, DIR collections and the
//! API cache are refused explicitly instead of being silently misinterpreted.
//! Ticket bytes stay opaque; nothing here validates or decrypts them.

use std::path::{Path, PathBuf};

/// Upper bound on a credential cache. A cache holding a Windows PAC is a few
/// kilobytes; this bound keeps a hostile or corrupt file from being slurped.
const MAX_CCACHE_BYTES: usize = 1024 * 1024;
const MAX_COMPONENTS: usize = 16;
const MAX_CREDENTIALS: usize = 256;
const MAX_TICKET_BYTES: usize = 256 * 1024;
const MAX_KEY_BYTES: usize = 64;
const MAX_ADDRESSES: usize = 64;
const MAX_AUTHDATA: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    pub name_type: u32,
    pub components: Vec<String>,
    pub realm: String,
}

impl Principal {
    /// `krbtgt/REALM@REALM` marks a ticket-granting ticket.
    pub fn is_tgt(&self) -> bool {
        self.components.len() == 2
            && self.components[0].eq_ignore_ascii_case("krbtgt")
            && self.components[1].eq_ignore_ascii_case(&self.realm)
    }

    /// Service principal for a host, e.g. `cifs/fileserver.example@REALM`.
    pub fn matches_service(&self, service: &str, host: &str) -> bool {
        self.components.len() == 2
            && self.components[0].eq_ignore_ascii_case(service)
            && self.components[1].eq_ignore_ascii_case(host)
    }
}

/// One cached credential. The session key is secret and is cleared on drop.
pub struct Credential {
    pub client: Principal,
    pub server: Principal,
    pub key_type: u16,
    pub key: Vec<u8>,
    pub authtime: u32,
    pub starttime: u32,
    pub endtime: u32,
    pub ticket: Vec<u8>,
}

impl Drop for Credential {
    fn drop(&mut self) {
        self.key.fill(0);
    }
}

impl Credential {
    /// A cached credential is usable only inside its validity window.
    pub fn is_valid_at(&self, now: u32) -> bool {
        let start = if self.starttime == 0 {
            self.authtime
        } else {
            self.starttime
        };
        now >= start && now < self.endtime
    }
}

pub struct CcFile {
    pub principal: Principal,
    pub credentials: Vec<Credential>,
}

impl CcFile {
    pub fn tgt(&self) -> Option<&Credential> {
        self.credentials.iter().find(|credential| {
            credential.server.is_tgt()
                && credential
                    .client
                    .realm
                    .eq_ignore_ascii_case(&self.principal.realm)
                && credential.client.components == self.principal.components
        })
    }

    /// Cached service ticket for `cifs/host`, if one was already obtained.
    pub fn service(&self, host: &str) -> Option<&Credential> {
        self.credentials
            .iter()
            .find(|credential| credential.server.matches_service("cifs", host))
    }
}

/// Credential cache named by the environment, as MIT tools resolve it.
pub fn default_path() -> Result<PathBuf, String> {
    match std::env::var("KRB5CCNAME") {
        Ok(value) if !value.trim().is_empty() => path_from_ccname(value.trim()),
        _ => {
            #[cfg(unix)]
            {
                // SAFETY: geteuid has no preconditions and no failure mode.
                let uid = unsafe { geteuid() };
                Ok(PathBuf::from(format!("/tmp/krb5cc_{uid}")))
            }
            #[cfg(not(unix))]
            {
                Err("KRB5CCNAME must name a FILE credential cache".into())
            }
        }
    }
}

#[cfg(unix)]
unsafe extern "C" {
    fn geteuid() -> u32;
}

/// Resolve a `KRB5CCNAME` value. Bare paths are treated as `FILE:`.
pub fn path_from_ccname(value: &str) -> Result<PathBuf, String> {
    let trimmed = value.trim();
    if let Some(path) = trimmed.strip_prefix("FILE:") {
        if path.is_empty() {
            return Err("KRB5CCNAME names an empty credential cache path".into());
        }
        return Ok(PathBuf::from(path));
    }
    if let Some(kind) = trimmed.split(':').next()
        && matches!(
            kind,
            "DIR" | "KEYRING" | "KCM" | "API" | "MEMORY" | "MSLSA" | "RKEY"
        )
    {
        return Err(format!(
            "Unsupported credential cache type {kind}: only FILE caches are read"
        ));
    }
    if trimmed.is_empty() {
        return Err("KRB5CCNAME is empty".into());
    }
    Ok(PathBuf::from(trimmed))
}

pub fn load(path: &Path) -> Result<CcFile, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|_| format!("Cannot read Kerberos credential cache {}", path.display()))?;
    if !metadata.is_file() || metadata.len() as usize > MAX_CCACHE_BYTES {
        return Err(format!(
            "Kerberos credential cache {} is not a bounded regular file",
            path.display()
        ));
    }
    let bytes = std::fs::read(path)
        .map_err(|_| format!("Cannot read Kerberos credential cache {}", path.display()))?;
    parse(&bytes)
}

pub fn parse(bytes: &[u8]) -> Result<CcFile, String> {
    let mut reader = Reader { bytes, offset: 0 };
    let version = reader.u16()?;
    // Versions 1-3 use host byte order for integers and predate extended
    // attributes. They are not produced by any supported kinit, so they are
    // refused rather than decoded with the wrong endianness.
    if version != 0x0504 {
        return Err(format!("Unsupported credential cache version {version}"));
    }
    let tag_length = reader.u16()? as usize;
    reader.skip(tag_length)?;
    let principal = reader.principal()?;
    // Every cached credential is keyed by the cache's client principal; only
    // the first copy is needed and later ones are parsed for structure.
    let mut credentials = Vec::new();
    while reader.remaining() > 0 {
        if credentials.len() >= MAX_CREDENTIALS {
            return Err("Credential cache holds too many credentials".into());
        }
        let client = reader.principal()?;
        let server = reader.principal()?;
        let key_type = reader.u16()?;
        let key_length = reader.u32()? as usize;
        if key_length > MAX_KEY_BYTES {
            return Err("Credential cache holds an invalid key length".into());
        }
        let key = reader.take(key_length)?.to_vec();
        let authtime = reader.u32()?;
        let starttime = reader.u32()?;
        let endtime = reader.u32()?;
        let _renew_till = reader.u32()?;
        let _is_skey = reader.u8()?;
        let _ticket_flags = reader.u32()?;
        let address_count = reader.u32()? as usize;
        if address_count > MAX_ADDRESSES {
            return Err("Credential cache holds too many addresses".into());
        }
        for _ in 0..address_count {
            let _kind = reader.u16()?;
            let length = reader.u32()? as usize;
            if length > 64 {
                return Err("Credential cache holds an invalid address".into());
            }
            reader.skip(length)?;
        }
        let authdata_count = reader.u32()? as usize;
        if authdata_count > MAX_AUTHDATA {
            return Err("Credential cache holds too many authorization entries".into());
        }
        for _ in 0..authdata_count {
            let _kind = reader.u16()?;
            let length = reader.u32()? as usize;
            if length > 4096 {
                return Err("Credential cache holds an oversized authorization entry".into());
            }
            reader.skip(length)?;
        }
        let ticket_length = reader.u32()? as usize;
        if ticket_length > MAX_TICKET_BYTES {
            return Err("Credential cache holds an invalid ticket length".into());
        }
        let ticket = reader.take(ticket_length)?.to_vec();
        let second_length = reader.u32()? as usize;
        if second_length > MAX_TICKET_BYTES {
            return Err("Credential cache holds an invalid second ticket length".into());
        }
        reader.skip(second_length)?;
        // MIT stores cache configuration (for example "fast_avail") as
        // credentials in the reserved X-CACHECONF: realm with no key or
        // ticket. They are metadata, not usable tickets, so they are skipped.
        if server.realm == "X-CACHECONF:" {
            continue;
        }
        if key.is_empty() || ticket.is_empty() {
            return Err("Credential cache holds a credential without key material".into());
        }
        // A FILE cache belongs to one client; a credential for another
        // identity would otherwise be attributed to the wrong account.
        if client != principal {
            return Err("Credential cache mixes credentials for multiple clients".into());
        }
        credentials.push(Credential {
            client,
            server,
            key_type,
            key,
            authtime,
            starttime,
            endtime,
            ticket,
        });
    }
    if credentials.is_empty() {
        return Err("Credential cache holds no credentials".into());
    }
    Ok(CcFile {
        principal,
        credentials,
    })
}

struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> Reader<'a> {
    fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.offset)
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], String> {
        let end = self
            .offset
            .checked_add(length)
            .filter(|end| *end <= self.bytes.len())
            .ok_or("Truncated credential cache")?;
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn skip(&mut self, length: usize) -> Result<(), String> {
        self.take(length).map(|_| ())
    }

    fn u8(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn principal(&mut self) -> Result<Principal, String> {
        let name_type = self.u32()?;
        let count = self.u32()? as usize;
        // The FILE format writes the realm before the component list.
        let realm_length = self.u32()? as usize;
        if realm_length == 0 || realm_length > 1024 {
            return Err("Credential cache holds an invalid realm".into());
        }
        let realm = std::str::from_utf8(self.take(realm_length)?)
            .map_err(|_| "Credential cache realm is not valid UTF-8")?
            .to_string();
        if realm.chars().any(char::is_control) {
            return Err("Credential cache realm contains control characters".into());
        }
        if count == 0 || count > MAX_COMPONENTS {
            return Err("Credential cache holds an invalid principal".into());
        }
        let mut components = Vec::with_capacity(count);
        for _ in 0..count {
            let length = self.u32()? as usize;
            if length == 0 || length > 1024 {
                return Err("Credential cache holds an invalid principal component".into());
            }
            let raw = self.take(length)?;
            let value = std::str::from_utf8(raw)
                .map_err(|_| "Credential cache principal is not valid UTF-8")?;
            if value.chars().any(char::is_control) {
                return Err("Credential cache principal contains control characters".into());
            }
            components.push(value.to_string());
        }
        Ok(Principal {
            name_type,
            components,
            realm,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &[u8] = include_bytes!("../resources/kerberos/test.ccache");

    #[test]
    fn parses_a_real_mit_credential_cache() {
        // Generated with MIT kinit and kvno against a throwaway test realm.
        let cache = parse(FIXTURE).expect("fixture cache parses");
        assert_eq!(cache.principal.realm, "CUMO.TEST");
        assert_eq!(cache.principal.components, vec!["analyst".to_string()]);
        assert_eq!(cache.credentials.len(), 2);

        let tgt = cache.tgt().expect("TGT present");
        assert_eq!(tgt.server.components[0], "krbtgt");
        assert_eq!(tgt.server.realm, "CUMO.TEST");
        assert_eq!(tgt.key_type, 17, "fixture realm issues aes128 keys");
        assert_eq!(tgt.key.len(), 16);
        assert!(!tgt.ticket.is_empty());
        assert!(tgt.is_valid_at(tgt.authtime));

        let service = cache.service("localhost").expect("cached cifs ticket");
        assert_eq!(service.server.components, vec!["cifs", "localhost"]);
        assert_eq!(service.key_type, 17);
        assert!(cache.service("elsewhere.example").is_none());

        // The TGT is not a service ticket for the file server.
        assert!(cache.service("CUMO.TEST").is_none());
    }

    #[test]
    fn validity_window_is_enforced() {
        let cache = parse(FIXTURE).unwrap();
        let tgt = cache.tgt().unwrap();
        assert!(
            !tgt.is_valid_at(0),
            "a ticket is not valid before it starts"
        );
        assert!(tgt.is_valid_at(tgt.starttime));
        assert!(!tgt.is_valid_at(tgt.endtime));
        assert!(tgt.endtime > tgt.starttime);
    }

    #[test]
    fn malformed_caches_are_rejected_without_panicking() {
        assert!(parse(&[]).is_err());
        assert!(parse(&[0x05, 0x05]).is_err(), "unknown version");
        assert!(parse(&[0x05, 0x04, 0xff, 0xff]).is_err(), "oversized tag");
        // Truncating inside the last credential must fail, never panic.
        for cut in 1..=200 {
            assert!(
                parse(&FIXTURE[..FIXTURE.len() - cut]).is_err(),
                "truncated by {cut} bytes was accepted"
            );
        }
        // Any prefix parses or fails cleanly; it must never panic.
        for length in 0..FIXTURE.len() {
            let _ = parse(&FIXTURE[..length]);
        }
        // A single flipped trailing byte still parses or fails cleanly.
        let mut corrupt = FIXTURE.to_vec();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 0xff;
        let _ = parse(&corrupt);
    }

    #[test]
    fn ccname_resolution_rejects_unsupported_cache_types() {
        assert_eq!(
            path_from_ccname("FILE:/tmp/krb5cc_1000").unwrap(),
            PathBuf::from("/tmp/krb5cc_1000")
        );
        assert_eq!(
            path_from_ccname("/tmp/krb5cc_1000").unwrap(),
            PathBuf::from("/tmp/krb5cc_1000")
        );
        assert!(path_from_ccname("DIR:/run/user/1000/krb5cc").is_err());
        assert!(path_from_ccname("KEYRING:persistent:1000").is_err());
        assert!(path_from_ccname("KCM:1000").is_err());
        assert!(path_from_ccname("FILE:").is_err());
        assert!(path_from_ccname("   ").is_err());
    }
}
