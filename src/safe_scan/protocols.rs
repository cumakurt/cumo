// SPDX-License-Identifier: AGPL-3.0-only
//! Independent bounded protocol parsers. Input is transient wire data, output is minimal evidence.
use super::*;
fn verified(o: &mut Observation, name: &str) {
    o.protocol = name.into();
    o.verification = "protocol_verified".into();
}
fn text(bytes: &[u8]) -> Result<&str, String> {
    std::str::from_utf8(bytes).map_err(|_| "Invalid protocol text".into())
}
fn token(s: &str) -> Option<String> {
    let value = s
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || "._-".contains(*c))
        .take(50)
        .collect::<String>();
    (!value.is_empty()).then_some(value)
}
pub fn parse(p: Protocol, port: u16, w: &Wire, o: &mut Observation) -> Result<(), String> {
    match p {
        Protocol::Ftp => ftp(w, o),
        Protocol::Ssh => ssh(w, o),
        Protocol::Ldap | Protocol::Ldaps => ldap(w, o),
        Protocol::Wmi => rpc_wmi(w, o),
        Protocol::Nfs | Protocol::NfsMount => nfs(p, port, w, o),
        Protocol::Smb => smb(w, o),
        Protocol::Rdp => rdp(w, o),
        Protocol::Vnc => vnc(w, o),
        Protocol::Winrm => winrm(port, w, o),
        Protocol::Mssql => mssql(w, o),
        Protocol::Unknown => {
            if w.first.starts_with(b"SSH-") {
                ssh(w, o)
            } else if w.first.starts_with(b"RFB ") {
                vnc(w, o)
            } else if w.first.starts_with(b"220")
                && text(&w.first)?.to_ascii_lowercase().contains("ftp")
            {
                ftp(w, o)
            } else {
                Err("No supported protocol identification".into())
            }
        }
    }
}
pub fn ftp(w: &Wire, o: &mut Observation) -> Result<(), String> {
    let greeting = text(&w.first)?;
    if !greeting.starts_with("220")
        || (!greeting.to_ascii_lowercase().contains("ftp")
            && !w.second.starts_with(b"211")
            && !w.second.starts_with(b"215"))
    {
        return Err("FTP greeting not verified".into());
    }
    verified(o, "FTP");
    let feat = text(&w.second).unwrap_or("").to_ascii_uppercase();
    let tls = feat.contains("AUTH TLS") || feat.contains("AUTH SSL");
    check(
        o,
        "ftp_tls",
        "FTP TLS advertisement",
        if tls { "observed" } else { "not_assessed" },
        "info",
        if tls {
            "FTP FEAT advertises AUTH TLS; mandatory encryption was not tested"
        } else {
            "TLS support/enforcement was not established from bounded FEAT response"
        },
    );
    if o.tls != "verified_tls" {
        check(
            o,
            "ftp_cleartext",
            "FTP plaintext transport available",
            "risk_indicator",
            "medium",
            "An unencrypted FTP greeting was observed; authentication was not attempted and TLS enforcement remains unknown",
        );
    }
    check(
        o,
        "ftp_anonymous",
        "FTP anonymous access configuration",
        "not_assessed",
        "info",
        "Anonymous login was not attempted; authorized server configuration is required",
    );
    Ok(())
}
fn ssh_names<'a>(input: &mut &'a [u8]) -> Result<&'a str, String> {
    if input.len() < 4 {
        return Err("SSH name list truncated".into());
    }
    let n = u32::from_be_bytes(input[..4].try_into().unwrap()) as usize;
    *input = &input[4..];
    if n > 2048 || input.len() < n {
        return Err("SSH list exceeds limit".into());
    }
    let result = text(&input[..n])?;
    *input = &input[n..];
    if !result
        .bytes()
        .all(|b| b.is_ascii_graphic() && !b"\"<>".contains(&b))
    {
        return Err("SSH algorithm name invalid".into());
    }
    Ok(result)
}
pub fn ssh(w: &Wire, o: &mut Observation) -> Result<(), String> {
    let banner = text(&w.first)?
        .lines()
        .find(|l| l.starts_with("SSH-"))
        .ok_or("SSH identification absent")?;
    if banner.len() > 255 || !banner.starts_with("SSH-2.0-") {
        return Err("Unsupported SSH identification".into());
    }
    verified(o, "SSH");
    if let Some(version) = banner.strip_prefix("SSH-2.0-OpenSSH_") {
        o.version = token(version);
    }
    let packet = &w.second;
    if packet.len() < 22 {
        check(
            o,
            "ssh_algorithms",
            "SSH algorithm/host-key policy",
            "not_assessed",
            "info",
            "KEXINIT was not available; no authentication or key exchange completion was attempted",
        );
        return Ok(());
    }
    let length = u32::from_be_bytes(packet[..4].try_into().unwrap()) as usize;
    let padding = packet[4] as usize;
    if length + 4 > packet.len()
        || padding < 4
        || padding + 2 > length
        || 4 + length - padding < 22
        || packet[5] != 20
    {
        return Err("Invalid SSH KEXINIT framing".into());
    }
    let mut lists = &packet[22..4 + length - padding];
    let mut weak = Vec::new();
    let mut hostkeys = Vec::new();
    for index in 0..10 {
        let names = ssh_names(&mut lists)?;
        if index < 8 {
            for name in names.split(',').take(100) {
                if [
                    "diffie-hellman-group1-sha1",
                    "diffie-hellman-group14-sha1",
                    "ssh-dss",
                    "3des-cbc",
                    "arcfour",
                    "aes128-cbc",
                    "aes256-cbc",
                    "hmac-md5",
                ]
                .contains(&name)
                {
                    weak.push(name.to_string());
                }
                if index == 1 {
                    hostkeys.push(name.to_string());
                }
            }
        }
    }
    if !weak.is_empty() {
        weak.sort();
        weak.dedup();
        check(
            o,
            "ssh_legacy",
            "Legacy SSH algorithms advertised",
            "risk_indicator",
            "medium",
            &format!(
                "KEXINIT advertised: {}; no algorithm was negotiated",
                weak.join(", ")
            ),
        );
    }
    check(
        o,
        "ssh_host_key",
        "SSH host-key information",
        "observed",
        "info",
        &format!(
            "Host-key algorithms advertised: {}. Actual host-key fingerprint and trust were not established",
            hostkeys
                .iter()
                .take(12)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        ),
    );
    Ok(())
}
pub fn ldap(w: &Wire, o: &mut Observation) -> Result<(), String> {
    let root = crate::ad_transport::root_summary(&w.first)?;
    verified(
        o,
        if o.tls == "verified_tls" {
            "LDAPS"
        } else {
            "LDAP"
        },
    );
    if let Some(dn) = root.get("defaultnamingcontext").and_then(|v| v.first()) {
        let parts = dn
            .split(',')
            .filter_map(|s| s.strip_prefix("DC=").or_else(|| s.strip_prefix("dc=")))
            .collect::<Vec<_>>();
        let name = parts.join(".");
        if crate::targets::valid_host(&name).is_ok() {
            o.domain = name;
        }
    }
    let ad = root
        .get("supportedcapabilities")
        .is_some_and(|v| v.iter().any(|c| c == "1.2.840.113556.1.4.800"));
    o.ad_controller = ad;
    check(
        o,
        "ldap_rootdse",
        "LDAP RootDSE configuration",
        "observed",
        "info",
        &format!(
            "RootDSE base search completed; AD DS capability={ad}; domain={}. LDAP v3 capabilities were read without a credential bind",
            o.domain
        ),
    );
    if o.tls != "verified_tls" {
        check(
            o,
            "ldap_plaintext",
            "LDAP without TLS reachable",
            "risk_indicator",
            "low",
            "Anonymous RootDSE was readable over plaintext LDAP; credential encryption and signing enforcement were not tested",
        );
    }
    check(
        o,
        "ldap_signing",
        "LDAP signing and channel binding enforcement",
        "not_assessed",
        "info",
        "RootDSE/TLS capability does not prove signing or channel binding policy; authorized effective-policy evidence is required",
    );
    Ok(())
}
pub fn rpc_wmi(w: &Wire, o: &mut Observation) -> Result<(), String> {
    let p = &w.first;
    if p.len() < 32
        || p[0] != 5
        || p[2] != 12
        || p[4] != 0x10
        || u16::from_le_bytes([p[8], p[9]]) as usize > p.len()
        || p[12..16] != 1u32.to_le_bytes()
    {
        return Err("RPC bind acknowledgment invalid".into());
    }
    let secondary = u16::from_le_bytes([p[24], p[25]]) as usize;
    let at = (26 + secondary + 3) & !3;
    if p.len() < at + 8 || p[at] == 0 || p[at + 4..at + 6] != [0, 0] {
        return Err("RPC interface bind not accepted".into());
    }
    o.protocol = "RPC / WMI possible".into();
    o.verification = "protocol_indicator".into();
    check(
        o,
        "wmi_access",
        "WMI read-only connectivity",
        "not_assessed",
        "info",
        "DCE/RPC endpoint-mapper interface accepted a bind. This is RPC evidence, not proof of WMI; an authorized WMI read adapter is required and no remote command or credential bind was attempted",
    );
    Ok(())
}
pub fn rpc_result(p: &[u8]) -> Result<&[u8], String> {
    if p.len() < 28
        || p[..4] != 0x43554d4fu32.to_be_bytes()
        || p[4..8] != 1u32.to_be_bytes()
        || p[8..12] != [0; 4]
    {
        return Err("RPC reply correlation failed".into());
    }
    let n = u32::from_be_bytes(p[16..20].try_into().unwrap()) as usize;
    let at = 20 + ((n + 3) & !3);
    if n > 400 || p.get(at..at + 4) != Some([0u8; 4].as_slice()) {
        return Err("RPC accepted reply missing".into());
    }
    Ok(&p[at + 4..])
}
pub fn nfs(p: Protocol, port: u16, w: &Wire, o: &mut Observation) -> Result<(), String> {
    let body = rpc_result(&w.first)?;
    if port == 111 {
        let mapped = body.get(..4).ok_or("Portmapper result missing")?;
        let target = u32::from_be_bytes(mapped.try_into().unwrap());
        if target == 0 || target > 65535 {
            return Err("No NFS program mapping".into());
        }
        o.protocol = "RPC / NFS registration".into();
        o.verification = "protocol_indicator".into();
        check(
            o,
            "nfs_mapping",
            "NFS RPC registration",
            "observed",
            "info",
            &format!(
                "Portmapper returned NFS program TCP port {target}; no dynamic-port connection was made"
            ),
        );
    } else if p == Protocol::NfsMount {
        verified(o, "NFS mount exports");
        let mut data = body;
        let mut total = 0;
        let mut world = 0;
        fn word(data: &mut &[u8]) -> Result<u32, String> {
            let bytes = data.get(..4).ok_or("XDR word truncated")?;
            let n = u32::from_be_bytes(bytes.try_into().unwrap());
            *data = &data[4..];
            Ok(n)
        }
        fn list_flag(data: &mut &[u8]) -> Result<bool, String> {
            match word(data)? {
                0 => Ok(false),
                1 => Ok(true),
                _ => Err("Invalid XDR list boolean".into()),
            }
        }
        fn export_string(data: &mut &[u8]) -> Result<String, String> {
            let n = word(data)? as usize;
            if n > 1024 || data.len() < ((n + 3) & !3) {
                return Err("XDR string exceeds bound".into());
            }
            let value = std::str::from_utf8(&data[..n]).map_err(|_| "Invalid XDR export text")?;
            if value.is_empty() || value.chars().any(char::is_control) {
                return Err("Invalid XDR export text".into());
            }
            let value = value.to_owned();
            *data = &data[(n + 3) & !3..];
            Ok(value)
        }
        let mut exports = Vec::new();
        while list_flag(&mut data)? {
            total += 1;
            if total > 100 {
                return Err("Export list exceeds 100 entries".into());
            }
            let path = export_string(&mut data)?;
            let mut policies = Vec::new();
            let mut clients = 0;
            let mut wildcard = false;
            while list_flag(&mut data)? {
                clients += 1;
                if clients > 100 {
                    return Err("Export client list exceeds bound".into());
                }
                let client = export_string(&mut data)?;
                wildcard |= client == "*";
                policies.push(client);
            }
            if clients == 0 || wildcard {
                world += 1;
            }
            if exports.len() < 16 {
                exports.push(format!(
                    "{path}: {}",
                    if policies.is_empty() {
                        "(everyone)".into()
                    } else {
                        policies.join(", ")
                    }
                ));
            }
        }
        if !data.is_empty() {
            return Err("Trailing XDR export data".into());
        }
        let mut shown = exports.join("; ");
        while shown.len() > 3000 {
            shown.pop();
        }
        check(
            o,
            "nfs_exports",
            "NFS export visibility",
            if world > 0 {
                "risk_indicator"
            } else {
                "observed"
            },
            if world > 0 { "medium" } else { "info" },
            &format!(
                "Mount EXPORT returned {total} export(s), {world} without client restrictions in the export list. Export paths/client policies (at most first 16, bounded display): {shown}. These are advertisements, not effective authorization proof; no share was mounted and no file was read"
            ),
        );
    } else {
        verified(o, "NFS");
        check(
            o,
            "nfs_exports",
            "NFS export restrictions",
            "not_assessed",
            "info",
            "NFS NULL procedure completed. Mount daemon port/export policy was not queried outside the selected port scope; no file operation was sent",
        );
    }
    Ok(())
}
pub fn smb(w: &Wire, o: &mut Observation) -> Result<(), String> {
    let p = if w.first.len() > 4 && w.first[0] == 0 {
        &w.first[4..]
    } else {
        &w.first
    };
    let old = if w.second.len() > 4 && w.second[0] == 0 {
        &w.second[4..]
    } else {
        &w.second
    };
    let legacy = old.len() >= 69
        && old.starts_with(b"\xffSMB")
        && old[4] == 0x72
        && old[5..9] == [0; 4]
        && old[32] == 17
        && old[9] & 0x80 != 0
        && old[30..32] == [1, 0]
        && old[33..35] == [0, 0]
        && old.len() >= 69 + usize::from(u16::from_le_bytes([old[67], old[68]]));
    let modern = crate::ad_transport::smb_mode(p).ok();
    if modern.is_none() && !legacy {
        return Err("No valid SMB negotiation response".into());
    }
    verified(o, "SMB");
    if let Some(required) = modern {
        o.version = Some(format!("SMB {:04x}", u16::from_le_bytes([p[68], p[69]])));
        check(
            o,
            "smb_signing",
            "SMB signing requirement",
            if required {
                "observed"
            } else {
                "confirmed_misconfiguration"
            },
            if required { "info" } else { "medium" },
            if required {
                "SMB2/3 NEGOTIATE requires signing"
            } else {
                "SMB2/3 NEGOTIATE securityMode does not require signing; no session setup was sent"
            },
        );
    } else {
        o.version = Some("SMB1".into());
        check(
            o,
            "smb_signing",
            "SMB signing requirement",
            "not_assessed",
            "info",
            "SMB2/3 negotiation was not available; SMB1 signing enforcement was not assessed",
        );
    }
    if legacy {
        check(
            o,
            "smb1",
            "SMB1 negotiation accepted",
            "confirmed_misconfiguration",
            "high",
            "The server accepted an SMB1 NT LM 0.12 negotiate request; no session setup or share access was attempted",
        );
    } else {
        check(
            o,
            "smb1",
            "SMB1 availability",
            "not_assessed",
            "info",
            "A valid SMB1 response was not observed; failure does not prove SMB1 is disabled",
        );
    }
    check(
        o,
        "smb_guest",
        "SMB guest/anonymous access",
        "not_assessed",
        "info",
        "Guest/anonymous sessions were not attempted; authorized effective policy review is required",
    );
    Ok(())
}

pub fn rdp(w: &Wire, o: &mut Observation) -> Result<(), String> {
    let negotiation = crate::native_rdp::negotiation(&w.first, 3)
        .map_err(|_| "Invalid X.224 negotiation".to_string())?;
    verified(o, "RDP");
    check(
        o,
        "rdp_certificate",
        "RDP TLS/certificate validation",
        if o.tls == "verified_tls" {
            "observed"
        } else {
            "not_assessed"
        },
        "info",
        if o.tls == "verified_tls" {
            "TLS negotiation passed the local trust, identity and certificate validity checks; no CredSSP/desktop session was started"
        } else {
            "Verified TLS/certificate state could not be established from this negotiation"
        },
    );
    let (value, selected) = match negotiation {
        crate::native_rdp::Negotiation::Selected { protocol, .. } => (protocol, true),
        crate::native_rdp::Negotiation::Legacy => (0, true),
        crate::native_rdp::Negotiation::Rejected(code) => (code, false),
    };
    if selected && matches!(value, 0 | 1) {
        check(
            o,
            "rdp_nla",
            "RDP selected security without CredSSP",
            "risk_indicator",
            "medium",
            &format!(
                "X.224 selected security protocol {value}; effective logon/NLA enforcement was not tested. No CredSSP authentication or desktop session was attempted"
            ),
        );
    } else {
        check(
            o,
            "rdp_nla",
            "RDP NLA enforcement",
            "not_assessed",
            "info",
            &format!(
                "X.224 negotiation result {value}; selection/failure alone does not establish mandatory NLA policy"
            ),
        );
    }
    Ok(())
}
pub fn vnc(w: &Wire, o: &mut Observation) -> Result<(), String> {
    let banner = &w.first;
    if banner.len() < 12
        || !banner.starts_with(b"RFB 003.")
        || banner[11] != b'\n'
        || !banner[8..11].iter().all(u8::is_ascii_digit)
    {
        return Err("Invalid RFB version".into());
    }
    verified(o, "VNC");
    o.version = Some(String::from_utf8_lossy(&banner[4..11]).into());
    let list = &w.second;
    let minor = std::str::from_utf8(&banner[8..11])
        .ok()
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let none = if minor <= 3 {
        list.get(..4).is_some_and(|v| v == [0, 0, 0, 1])
    } else {
        list.first().is_some_and(|n| {
            *n > 0 && list.len() > *n as usize && list[1..1 + *n as usize].contains(&1)
        })
    };
    if none {
        check(
            o,
            "vnc_none",
            "VNC advertises no-authentication mode",
            "risk_indicator",
            "high",
            "RFB security type None was advertised; it was not selected and no framebuffer or session was requested",
        );
    } else {
        check(
            o,
            "vnc_security",
            "VNC security requirements",
            "not_assessed",
            "info",
            "RFB security list was not sufficient to establish TLS requirements or effective authentication policy; no method was selected",
        );
    }
    Ok(())
}
pub fn winrm(port: u16, w: &Wire, o: &mut Observation) -> Result<(), String> {
    let head = text(&w.first)?;
    let status = head.lines().next().ok_or("HTTP status missing")?;
    if !status.starts_with("HTTP/1.")
        || !status.split_whitespace().nth(1).is_some_and(|s| {
            s.len() == 3 && s.parse::<u16>().is_ok_and(|n| (100..600).contains(&n))
        })
    {
        return Err("HTTP response invalid".into());
    }
    let lower = head.to_ascii_lowercase();
    let marker = lower.contains("server: microsoft-httpapi/")
        && (lower.contains("www-authenticate: negotiate")
            || lower.contains("www-authenticate: kerberos"));
    verified(
        o,
        if marker {
            "HTTP / WinRM possible"
        } else {
            "HTTP"
        },
    );
    if marker {
        o.verification = "protocol_indicator".into();
    }
    if lower.contains("www-authenticate: basic") && o.tls != "verified_tls" {
        check(
            o,
            "winrm_basic",
            "Basic authentication advertised without verified TLS",
            "risk_indicator",
            "medium",
            "HEAD /wsman returned a Basic challenge over an unverified/plain transport; no credentials or WSMan command were sent",
        );
    }
    check(
        o,
        "winrm_access",
        "WinRM/WSMan identity and permissions",
        "not_assessed",
        "info",
        &format!(
            "HTTP HEAD /wsman response on port {port}; WinRM indicator={marker}. Read-only authenticated WSMan Identify was not attempted; headers are discarded"
        ),
    );
    Ok(())
}
pub fn mssql(w: &Wire, o: &mut Observation) -> Result<(), String> {
    let p = &w.first;
    if p.len() < 14
        || p[0] != 4
        || p[1] & 1 == 0
        || u16::from_be_bytes([p[2], p[3]]) as usize != p.len()
    {
        return Err("TDS framing invalid".into());
    }
    let body = &p[8..];
    let mut at = 0;
    let mut encryption = None;
    let mut version = None;
    let mut ranges = Vec::new();
    while at < body.len() && body[at] != 0xff {
        if at + 5 > body.len() || ranges.len() > 16 {
            return Err("Pre-login options invalid".into());
        }
        let kind = body[at];
        let offset = u16::from_be_bytes([body[at + 1], body[at + 2]]) as usize;
        let length = u16::from_be_bytes([body[at + 3], body[at + 4]]) as usize;
        let value = body
            .get(offset..offset + length)
            .ok_or("Pre-login option out of bounds")?;
        if ranges
            .iter()
            .any(|(a, b)| offset < *b && offset + length > *a)
        {
            return Err("Pre-login option overlap".into());
        }
        ranges.push((offset, offset + length));
        if kind == 1 && length == 1 {
            encryption = Some(value[0]);
        }
        if kind == 0 && length == 6 {
            version = Some(format!(
                "{}.{}.{}.{}",
                value[0],
                value[1],
                u16::from_be_bytes([value[2], value[3]]),
                u16::from_be_bytes([value[4], value[5]])
            ));
        }
        at += 5;
    }
    if body.get(at) != Some(&0xff)
        || encryption.is_none_or(|e| e > 3)
        || ranges.iter().any(|(start, _)| *start <= at)
    {
        return Err("Pre-login termination/encryption invalid".into());
    }
    verified(o, "MSSQL");
    if let Some(version) = &version {
        check(
            o,
            "mssql_release",
            "SQL Server advertised release",
            "observed",
            "info",
            &format!(
                "TDS version {version}: {}. Mapping is from version advertisement only; installed update and patch verification require authorized inventory",
                crate::native_sql_browser::release(version)
            ),
        );
    }
    o.version = version;
    let mode = encryption.unwrap();
    check(
        o,
        "tds_encryption",
        "SQL Server pre-login encryption",
        if matches!(mode, 0 | 2) {
            "risk_indicator"
        } else {
            "observed"
        },
        if matches!(mode, 0 | 2) {
            "medium"
        } else {
            "info"
        },
        &format!(
            "TDS PRELOGIN encryption value={mode}; no LOGIN7, SQL query or credential was sent. Full TLS/certificate policy was not established"
        ),
    );
    check(
        o,
        "sql_browser",
        "SQL Browser service",
        "not_assessed",
        "info",
        "UDP SQL Browser is queried only when explicitly enabled in the safe scan profile",
    );
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn wrong_ports_and_html_do_not_verify_binary_protocols() {
        for p in [
            Protocol::Ldap,
            Protocol::Smb,
            Protocol::Mssql,
            Protocol::Rdp,
            Protocol::Vnc,
            Protocol::Wmi,
            Protocol::Nfs,
        ] {
            let mut o = Observation::default();
            assert!(
                parse(
                    p,
                    445,
                    &Wire {
                        first: b"HTTP/1.1 200 OK\r\n\r\nsecret".to_vec(),
                        ..Default::default()
                    },
                    &mut o
                )
                .is_err()
            );
            assert_ne!(o.verification, "protocol_verified");
        }
    }
    #[test]
    fn vnc_none_is_only_an_advertisement_and_has_no_screen_data() {
        let mut o = Observation::default();
        vnc(
            &Wire {
                first: b"RFB 003.008\n".to_vec(),
                second: vec![2, 1, 2],
                tls: String::new(),
            },
            &mut o,
        )
        .unwrap();
        assert_eq!(o.checks[0].status, "risk_indicator");
        assert!(!serde_json::to_string(&o).unwrap().contains("RFB 003"));
    }
    #[test]
    fn ftp_response_content_is_not_persisted() {
        let mut o = Observation::default();
        ftp(
            &Wire {
                first: b"220 Example FTP secret-string\r\n".to_vec(),
                second: b"211-Features\r\n AUTH TLS\r\n211 END\r\n".to_vec(),
                tls: String::new(),
            },
            &mut o,
        )
        .unwrap();
        assert!(!serde_json::to_string(&o).unwrap().contains("secret-string"));
        assert!(
            o.checks
                .iter()
                .any(|c| c.id == "ftp_anonymous" && c.status == "not_assessed")
        );
    }
    #[test]
    fn smb1_only_requires_a_complete_correlated_negotiation() {
        let mut legacy = vec![0; 69];
        legacy[..4].copy_from_slice(b"\xffSMB");
        legacy[4] = 0x72;
        legacy[9] = 0x80;
        legacy[30] = 1;
        legacy[32] = 17;
        let w = Wire {
            second: legacy.clone(),
            ..Default::default()
        };
        let mut o = Observation::default();
        smb(&w, &mut o).unwrap();
        assert_eq!(o.version.as_deref(), Some("SMB1"));
        assert!(
            o.checks
                .iter()
                .any(|c| c.id == "smb1" && c.severity == "high")
        );
        legacy.truncate(36);
        assert!(
            smb(
                &Wire {
                    second: legacy,
                    ..Default::default()
                },
                &mut Observation::default()
            )
            .is_err()
        );
    }
    #[test]
    fn nfs_wildcard_export_displays_path_and_client_policy() {
        fn word(b: &mut Vec<u8>, n: u32) {
            b.extend(n.to_be_bytes());
        }
        fn text(b: &mut Vec<u8>, s: &[u8]) {
            word(b, s.len() as u32);
            b.extend(s);
            while !b.len().is_multiple_of(4) {
                b.push(0);
            }
        }
        let mut b = Vec::new();
        for n in [0x43554d4f, 1, 0, 0, 0, 0] {
            word(&mut b, n);
        }
        word(&mut b, 1);
        text(&mut b, b"/private-fixture");
        word(&mut b, 1);
        text(&mut b, b"*");
        for _ in 0..2 {
            word(&mut b, 0);
        }
        let mut o = Observation::default();
        nfs(
            Protocol::NfsMount,
            20048,
            &Wire {
                first: b,
                ..Default::default()
            },
            &mut o,
        )
        .unwrap();
        assert_eq!(o.checks[0].status, "risk_indicator");
        assert!(
            serde_json::to_string(&o)
                .unwrap()
                .contains("private-fixture")
        );
    }
    #[test]
    fn ssh_does_not_promote_a_port_or_an_unrelated_banner() {
        assert!(
            ssh(
                &Wire {
                    first: b"220 SMTP OpenSSH_9.9".to_vec(),
                    ..Default::default()
                },
                &mut Observation::default()
            )
            .is_err()
        );
    }
    #[test]
    fn rdp_layer_selection_is_an_indicator_and_legacy_confirmations_are_supported() {
        for protocol in [0u32, 1] {
            let mut reply = vec![3, 0, 0, 19, 14, 0xd0, 0, 0, 0, 1, 0, 2, 0, 8, 0];
            reply.extend(protocol.to_le_bytes());
            let mut observation = Observation::default();
            rdp(
                &Wire {
                    first: reply.clone(),
                    ..Default::default()
                },
                &mut observation,
            )
            .unwrap();
            let check = observation
                .checks
                .iter()
                .find(|check| check.id == "rdp_nla")
                .unwrap();
            assert_eq!(check.status, "risk_indicator");
            assert!(
                check
                    .evidence
                    .contains("effective logon/NLA enforcement was not tested")
            );
            reply[4] = 16;
            assert!(
                rdp(
                    &Wire {
                        first: reply,
                        ..Default::default()
                    },
                    &mut Observation::default()
                )
                .is_err()
            );
        }
        let mut observation = Observation::default();
        rdp(
            &Wire {
                first: vec![3, 0, 0, 11, 6, 0xd0, 0, 0, 0, 1, 0],
                ..Default::default()
            },
            &mut observation,
        )
        .unwrap();
        assert_eq!(observation.protocol, "RDP");
    }
    #[test]
    fn nfs_export_requires_strict_xdr_booleans_and_complete_client_policy() {
        let header = [0x43554d4fu32, 1, 0, 0, 0, 0]
            .into_iter()
            .flat_map(u32::to_be_bytes)
            .collect::<Vec<_>>();
        for suffix in [
            2u32.to_be_bytes().to_vec(),
            vec![0, 0, 0, 1, 0, 0, 0, 12, b'/', b'x'],
            vec![0, 0, 0, 0, 0, 0, 0, 0],
        ] {
            let mut first = header.clone();
            first.extend(suffix);
            assert!(
                nfs(
                    Protocol::NfsMount,
                    20048,
                    &Wire {
                        first,
                        ..Default::default()
                    },
                    &mut Observation::default()
                )
                .is_err()
            );
        }
    }
    #[test]
    fn tds_prelogin_retains_full_version_revision_and_release_family() {
        // Two option descriptors, terminator, six-byte VERSION and ENCRYPTION.
        let body = [
            0, 0, 11, 0, 6, 1, 0, 17, 0, 1, 255, 13, 0, 0x18, 0x9c, 0, 2, 1,
        ];
        let mut first = vec![4, 1, 0, 26, 0, 0, 1, 0];
        first.extend(body);
        let mut observation = Observation::default();
        mssql(
            &Wire {
                first,
                ..Default::default()
            },
            &mut observation,
        )
        .unwrap();
        assert_eq!(observation.version.as_deref(), Some("13.0.6300.2"));
        let release = observation
            .checks
            .iter()
            .find(|check| check.id == "mssql_release")
            .unwrap();
        assert!(
            release.evidence.contains("SQL Server 2016")
                && release.evidence.contains("SP3 base build")
        );
    }
}
