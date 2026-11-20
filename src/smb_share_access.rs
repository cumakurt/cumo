// SPDX-License-Identifier: AGPL-3.0-only
//! Share-level access analysis: ACCESS_MASK decoding, security-descriptor
//! parsing and risk classification.
//!
//! Everything here is pure so the interpretation of remote bytes can be tested
//! without a server. Two independent sources feed it:
//!
//! * the `MaximalAccess` returned by SMB2 TREE_CONNECT, which is what the
//!   server says the *current* account may do on that share;
//! * the share's security descriptor, when the account holds `READ_CONTROL`,
//!   which is what the *configured DACL* grants to every principal.
//!
//! Neither source describes NTFS permissions on the underlying files, so a
//! permissive share is a real exposure while a restrictive one never proves the
//! files are protected.
use serde::{Deserialize, Serialize};

/// Named ACCESS_MASK rights that matter for a share review.
pub const FILE_READ_DATA: u32 = 0x0000_0001;
pub const FILE_WRITE_DATA: u32 = 0x0000_0002;
pub const FILE_APPEND_DATA: u32 = 0x0000_0004;
pub const FILE_EXECUTE: u32 = 0x0000_0020;
pub const FILE_DELETE_CHILD: u32 = 0x0000_0040;
pub const DELETE: u32 = 0x0001_0000;
pub const READ_CONTROL: u32 = 0x0002_0000;
pub const WRITE_DAC: u32 = 0x0004_0000;
pub const WRITE_OWNER: u32 = 0x0008_0000;
pub const ACCESS_SYSTEM_SECURITY: u32 = 0x0100_0000;
pub const MAXIMUM_ALLOWED: u32 = 0x0200_0000;
pub const GENERIC_ALL: u32 = 0x1000_0000;
pub const GENERIC_EXECUTE: u32 = 0x2000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const GENERIC_READ: u32 = 0x8000_0000;

/// Decoded rights; generic bits are reported separately because a server maps
/// them to concrete bits only after the ACL is evaluated.
#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct AccessRights {
    pub read_data: bool,
    pub write_data: bool,
    pub append_data: bool,
    pub execute: bool,
    pub delete_child: bool,
    pub delete: bool,
    pub read_control: bool,
    pub write_dac: bool,
    pub write_owner: bool,
    pub system_security: bool,
    pub maximum_allowed: bool,
    pub generic_all: bool,
    pub generic_read: bool,
    pub generic_write: bool,
    pub generic_execute: bool,
}

impl AccessRights {
    pub fn decode(mask: u32) -> Self {
        Self {
            read_data: mask & FILE_READ_DATA != 0,
            write_data: mask & FILE_WRITE_DATA != 0,
            append_data: mask & FILE_APPEND_DATA != 0,
            execute: mask & FILE_EXECUTE != 0,
            delete_child: mask & FILE_DELETE_CHILD != 0,
            delete: mask & DELETE != 0,
            read_control: mask & READ_CONTROL != 0,
            write_dac: mask & WRITE_DAC != 0,
            write_owner: mask & WRITE_OWNER != 0,
            system_security: mask & ACCESS_SYSTEM_SECURITY != 0,
            maximum_allowed: mask & MAXIMUM_ALLOWED != 0,
            generic_all: mask & GENERIC_ALL != 0,
            generic_read: mask & GENERIC_READ != 0,
            generic_write: mask & GENERIC_WRITE != 0,
            generic_execute: mask & GENERIC_EXECUTE != 0,
        }
    }

    pub fn can_read(&self) -> bool {
        self.read_data || self.generic_read || self.generic_all || self.maximum_allowed
    }

    pub fn can_write(&self) -> bool {
        self.write_data
            || self.append_data
            || self.generic_write
            || self.generic_all
            || self.maximum_allowed
    }

    pub fn can_delete(&self) -> bool {
        self.delete || self.delete_child || self.generic_all || self.maximum_allowed
    }

    /// Re-labelled names for the report, in a stable order.
    pub fn labels(&self) -> Vec<&'static str> {
        let mut labels = Vec::new();
        for (flag, label) in [
            (self.read_data, "read"),
            (self.write_data, "write"),
            (self.append_data, "append"),
            (self.execute, "execute"),
            (self.delete_child, "delete_child"),
            (self.delete, "delete"),
            (self.read_control, "read_control"),
            (self.write_dac, "write_dac"),
            (self.write_owner, "write_owner"),
            (self.system_security, "system_security"),
            (self.maximum_allowed, "maximum_allowed"),
            (self.generic_all, "generic_all"),
            (self.generic_read, "generic_read"),
            (self.generic_write, "generic_write"),
            (self.generic_execute, "generic_execute"),
        ] {
            if flag {
                labels.push(label);
            }
        }
        labels
    }
}

/// An access-control entry limited to what a share review needs.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Ace {
    /// Canonical `S-1-...` representation.
    pub sid: String,
    /// Human label for well-known SIDs, empty otherwise.
    pub principal: String,
    pub mask: u32,
    pub allow: bool,
    pub inherited: bool,
}

impl Ace {
    pub fn rights(&self) -> AccessRights {
        AccessRights::decode(self.mask)
    }
}

const ACE_ACCESS_ALLOWED: u8 = 0x00;
const ACE_ACCESS_DENIED: u8 = 0x01;
const ACE_ACCESS_ALLOWED_OBJECT: u8 = 0x05;
const ACE_ACCESS_DENIED_OBJECT: u8 = 0x06;
const ACE_INHERITED: u8 = 0x10;

/// Well-known principals that make a permissive share noteworthy. The list is
/// intentionally short: an unrecognised SID is reported verbatim rather than
/// guessed.
fn well_known(sid: &str) -> Option<&'static str> {
    Some(match sid {
        "S-1-1-0" => "Everyone",
        "S-1-5-7" => "Anonymous",
        "S-1-5-11" => "Authenticated Users",
        "S-1-5-32-544" => "Administrators",
        "S-1-5-32-545" => "Users",
        "S-1-5-32-546" => "Guests",
        "S-1-5-32-547" => "Power Users",
        "S-1-5-32-548" => "Account Operators",
        "S-1-5-32-549" => "Server Operators",
        "S-1-5-32-550" => "Print Operators",
        "S-1-5-32-551" => "Backup Operators",
        "S-1-5-32-555" => "Remote Desktop Users",
        "S-1-5-32-562" => "Distributed COM Users",
        _ => return None,
    })
}

fn sid_string(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 8 {
        return None;
    }
    let revision = bytes[0];
    let count = bytes[1] as usize;
    if count > 15 || bytes.len() < 8 + count * 4 {
        return None;
    }
    let authority = u64::from_be_bytes([
        0, 0, bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]);
    let mut value = format!("S-{revision}-{authority}");
    for index in 0..count {
        let start = 8 + index * 4;
        let sub = u32::from_le_bytes(bytes[start..start + 4].try_into().ok()?);
        value.push('-');
        value.push_str(&sub.to_string());
    }
    Some(value)
}

/// Parse the self-relative security descriptor's DACL into ACEs.
///
/// Returns `None` when the descriptor is malformed or carries no DACL, which
/// the caller must report as unassessed rather than as a clean result.
pub fn parse_security_descriptor(bytes: &[u8]) -> Option<Vec<Ace>> {
    if bytes.len() < 20 || bytes[0] != 1 {
        return None;
    }
    let word = |at: usize| -> Option<u32> {
        Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
    };
    let dacl_offset = word(16)? as usize;
    if dacl_offset == 0 {
        // A null DACL grants full access to everyone; report it as such instead
        // of pretending no decision was made.
        return Some(vec![Ace {
            sid: "S-1-1-0".into(),
            principal: "Everyone".into(),
            mask: GENERIC_ALL,
            allow: true,
            inherited: false,
        }]);
    }
    if dacl_offset + 8 > bytes.len() {
        return None;
    }
    let acl = &bytes[dacl_offset..];
    let acl_size = u16::from_le_bytes([acl[2], acl[3]]) as usize;
    let ace_count = u16::from_le_bytes([acl[4], acl[5]]) as usize;
    if acl_size < 8 || acl_size > acl.len() || ace_count > 512 {
        return None;
    }
    let mut position = 8usize;
    let mut result = Vec::new();
    for _ in 0..ace_count {
        let header = acl.get(position..position + 4)?;
        let ace_type = header[0];
        let ace_flags = header[1];
        let size = u16::from_le_bytes([header[2], header[3]]) as usize;
        if size < 8 || position + size > acl_size {
            return None;
        }
        let body = acl.get(position + 4..position + size)?;
        let (allow, mask, sid_bytes) = match ace_type {
            ACE_ACCESS_ALLOWED => (
                true,
                u32::from_le_bytes(body.get(..4)?.try_into().ok()?),
                body.get(4..)?,
            ),
            ACE_ACCESS_DENIED => (
                false,
                u32::from_le_bytes(body.get(..4)?.try_into().ok()?),
                body.get(4..)?,
            ),
            // Object ACEs carry a GUID header before the SID; the SID is still
            // resolvable and the mask still applies, but the GUID scope is not
            // interpreted here, so the SID is taken from the tail.
            ACE_ACCESS_ALLOWED_OBJECT | ACE_ACCESS_DENIED_OBJECT => {
                let flags = u32::from_le_bytes(body.get(..4)?.try_into().ok()?);
                let mask = u32::from_le_bytes(body.get(4..8)?.try_into().ok()?);
                let mut at = 8usize;
                if flags & 0x1 != 0 {
                    at += 16;
                }
                if flags & 0x2 != 0 {
                    at += 16;
                }
                let allow = ace_type == ACE_ACCESS_ALLOWED_OBJECT;
                (allow, mask, body.get(at..)?)
            }
            // Unknown ACE types are skipped without inventing a decision.
            _ => {
                position += size;
                continue;
            }
        };
        let Some(sid) = sid_string(sid_bytes) else {
            position += size;
            continue;
        };
        result.push(Ace {
            principal: well_known(&sid).unwrap_or("").to_string(),
            sid,
            mask,
            allow,
            inherited: ace_flags & ACE_INHERITED != 0,
        });
        position += size;
    }
    Some(result)
}

/// A share access finding. Kept separate from file findings so the two never
/// mix in the report or in a query filter.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccessFinding {
    pub id: String,
    pub severity: String,
    pub title: String,
    pub evidence: String,
}

/// Principals whose grant turns a share into a broad exposure.
fn broad_principal(ace: &Ace) -> bool {
    matches!(
        ace.sid.as_str(),
        "S-1-1-0" | "S-1-5-7" | "S-1-5-11" | "S-1-5-32-545" | "S-1-5-32-546"
    )
}

fn principal_label(ace: &Ace) -> String {
    if !ace.principal.is_empty() {
        return ace.principal.clone();
    }
    let tail = ace.sid.rsplit('-').next().unwrap_or("");
    if let Ok(number) = tail.parse::<u32>() {
        format!("SID {number}")
    } else {
        ace.sid.clone()
    }
}

/// Read/write exposure as seen by the session's own account.
pub fn session_findings(rights: &AccessRights, guest_session: bool) -> Vec<AccessFinding> {
    let mut findings = Vec::new();
    if rights.can_write() {
        findings.push(AccessFinding {
            id: "smb-share-write-access".into(),
            severity: if guest_session { "high" } else { "medium" }.into(),
            title: if guest_session {
                "Anonymous session can write to this share".into()
            } else {
                "Authenticated account can write to this share".into()
            },
            evidence: format!(
                "TREE_CONNECT MaximalAccess grants {}.",
                rights.labels().join(", ")
            ),
        });
    }
    if rights.can_delete() {
        findings.push(AccessFinding {
            id: "smb-share-delete-access".into(),
            severity: "high".into(),
            title: "Share access includes delete rights".into(),
            evidence: "TREE_CONNECT MaximalAccess includes delete or delete-child.".into(),
        });
    }
    if rights.write_owner || rights.write_dac || rights.system_security {
        findings.push(AccessFinding {
            id: "smb-share-permission-rights".into(),
            severity: "high".into(),
            title: "Share access includes permission or ownership change rights".into(),
            evidence: format!(
                "TREE_CONNECT MaximalAccess includes {}.",
                rights.labels().join(", ")
            ),
        });
    }
    findings
}

/// DACL exposure for every principal, not just the current account.
pub fn acl_findings(aces: &[Ace]) -> Vec<AccessFinding> {
    let mut findings = Vec::new();
    for ace in aces.iter().filter(|ace| ace.allow && broad_principal(ace)) {
        let rights = ace.rights();
        if rights.write_owner || rights.write_dac {
            findings.push(AccessFinding {
                id: "smb-acl-permission-change".into(),
                severity: "critical".into(),
                title: format!("{} can change share permissions", principal_label(ace)),
                evidence: format!(
                    "DACL allows {} mask {:#010x} ({}). Share-level server configuration and NTFS permissions may restrict this further.",
                    principal_label(ace),
                    ace.mask,
                    rights.labels().join(", ")
                ),
            });
            continue;
        }
        if rights.can_write() {
            findings.push(AccessFinding {
                id: "smb-acl-world-writable".into(),
                severity: if ace.inherited { "high" } else { "critical" }.into(),
                title: format!("Share grants write access to {}", principal_label(ace)),
                evidence: format!(
                    "DACL allows {} mask {:#010x} ({}).{} Share-level server configuration and NTFS permissions may restrict this further.",
                    principal_label(ace),
                    ace.mask,
                    rights.labels().join(", "),
                    if ace.inherited { " Inherited ACE." } else { "" }
                ),
            });
        } else if rights.can_delete() {
            findings.push(AccessFinding {
                id: "smb-acl-world-delete".into(),
                severity: "high".into(),
                title: format!("Share grants delete access to {}", principal_label(ace)),
                evidence: format!(
                    "DACL allows {} mask {:#010x} with delete rights. Share-level server configuration and NTFS permissions may restrict this further.",
                    principal_label(ace),
                    ace.mask
                ),
            });
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn descriptor(dacl: Option<&[u8]>, control: u16) -> Vec<u8> {
        let dacl_offset = dacl.map(|_| 20u32).unwrap_or(0);
        let mut bytes = Vec::new();
        bytes.extend([1, 0]);
        bytes.extend(control.to_le_bytes());
        bytes.extend(0u32.to_le_bytes()); // owner
        bytes.extend(0u32.to_le_bytes()); // group
        bytes.extend(0u32.to_le_bytes()); // sacl
        bytes.extend(dacl_offset.to_le_bytes());
        if let Some(dacl) = dacl {
            bytes.extend_from_slice(dacl);
        }
        bytes
    }

    fn allowed(mask: u32, sid: &[u8], flags: u8) -> Vec<u8> {
        let size = 4 + 4 + sid.len();
        let mut ace = vec![ACE_ACCESS_ALLOWED, flags];
        ace.extend((size as u16).to_le_bytes());
        ace.extend(mask.to_le_bytes());
        ace.extend_from_slice(sid);
        ace
    }

    fn acl(aces: &[Vec<u8>]) -> Vec<u8> {
        let body: Vec<u8> = aces.iter().flatten().copied().collect();
        let size = 8 + body.len();
        let mut bytes = vec![2, 0];
        bytes.extend((size as u16).to_le_bytes());
        bytes.extend((aces.len() as u16).to_le_bytes());
        bytes.extend([0, 0]);
        bytes.extend_from_slice(&body);
        bytes
    }

    const EVERYONE: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
    const ANONYMOUS: [u8; 12] = [1, 1, 0, 0, 0, 0, 0, 5, 7, 0, 0, 0];
    const USERS_ALIAS: [u8; 16] = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x21, 0x02, 0, 0];

    #[test]
    fn access_mask_decoding_is_exact() {
        let rights = AccessRights::decode(FILE_READ_DATA | FILE_WRITE_DATA | DELETE);
        assert!(rights.can_read());
        assert!(rights.can_write());
        assert!(rights.can_delete());
        assert!(!rights.write_dac);
        assert_eq!(rights.labels(), vec!["read", "write", "delete"]);

        assert!(AccessRights::decode(GENERIC_ALL).can_write());
        assert!(AccessRights::decode(MAXIMUM_ALLOWED).can_read());
        assert!(!AccessRights::decode(READ_CONTROL).can_read());
        assert!(AccessRights::decode(0).labels().is_empty());
    }

    #[test]
    fn well_known_and_custom_sids_are_parsed() {
        assert_eq!(sid_string(&EVERYONE).as_deref(), Some("S-1-1-0"));
        assert_eq!(sid_string(&ANONYMOUS).as_deref(), Some("S-1-5-7"));
        assert_eq!(sid_string(&USERS_ALIAS).as_deref(), Some("S-1-5-32-545"));
        assert!(sid_string(&[1, 0]).is_none());
        assert!(sid_string(&[1, 16]).is_none(), "over-long SID count");
    }

    #[test]
    fn dacl_parsing_reports_world_write() {
        let dacl = acl(&[
            allowed(FILE_READ_DATA, &EVERYONE, 0),
            allowed(FILE_WRITE_DATA, &USERS_ALIAS, 0),
        ]);
        let aces = parse_security_descriptor(&descriptor(Some(&dacl), 0x8004)).expect("descriptor");
        assert_eq!(aces.len(), 2);
        assert_eq!(aces[0].sid, "S-1-1-0");
        assert_eq!(aces[0].principal, "Everyone");
        assert!(!aces[0].rights().can_write());
        assert!(aces[1].rights().can_write());

        let findings = acl_findings(&aces);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "critical");
        assert!(findings[0].title.contains("Users"));
    }

    #[test]
    fn inherited_permission_change_is_critical() {
        let dacl = acl(&[allowed(WRITE_DAC, &EVERYONE, ACE_INHERITED)]);
        let aces = parse_security_descriptor(&descriptor(Some(&dacl), 0x8004)).unwrap();
        let findings = acl_findings(&aces);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].id, "smb-acl-permission-change");
        assert_eq!(findings[0].severity, "critical");
    }

    #[test]
    fn denied_aces_and_narrow_principals_do_not_produce_findings() {
        let mut deny = vec![ACE_ACCESS_DENIED, 0];
        deny.extend((20u16).to_le_bytes());
        deny.extend(FILE_WRITE_DATA.to_le_bytes());
        deny.extend_from_slice(&EVERYONE);
        let dacl = acl(&[
            deny,
            allowed(FILE_WRITE_DATA, &[1, 1, 0, 0, 0, 0, 0, 5, 21, 0, 0, 0], 0),
        ]);
        let aces = parse_security_descriptor(&descriptor(Some(&dacl), 0x8004)).unwrap();
        assert_eq!(aces.len(), 2);
        assert!(!aces[0].allow);
        assert!(
            acl_findings(&aces).is_empty(),
            "a deny ACE and a machine-local SID must not raise a share finding"
        );
    }

    #[test]
    fn null_dacl_is_reported_as_everyone_full_control() {
        let aces = parse_security_descriptor(&descriptor(None, 0x8004)).expect("null dacl");
        assert_eq!(aces.len(), 1);
        assert_eq!(aces[0].sid, "S-1-1-0");
        assert!(aces[0].rights().generic_all);
        let findings = acl_findings(&aces);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "critical");
    }

    #[test]
    fn malformed_descriptors_are_rejected() {
        assert!(parse_security_descriptor(b"").is_none());
        assert!(parse_security_descriptor(&[1, 0, 0, 0]).is_none());
        let mut bad = descriptor(Some(&acl(&[])), 0x8004);
        bad[0] = 2;
        assert!(
            parse_security_descriptor(&bad).is_none(),
            "unknown revision"
        );
        // DACL offset beyond the buffer.
        let mut out_of_range = descriptor(Some(&acl(&[])), 0x8004);
        out_of_range[16..20].copy_from_slice(&9999u32.to_le_bytes());
        assert!(parse_security_descriptor(&out_of_range).is_none());
    }

    #[test]
    fn session_findings_escalate_for_guest_sessions() {
        let rights = AccessRights::decode(FILE_READ_DATA | FILE_WRITE_DATA);
        let guest = session_findings(&rights, true);
        let authenticated = session_findings(&rights, false);
        assert_eq!(guest.len(), 1);
        assert_eq!(guest[0].severity, "high");
        assert_eq!(authenticated[0].severity, "medium");
        assert!(session_findings(&AccessRights::decode(FILE_READ_DATA), false).is_empty());
    }
}
