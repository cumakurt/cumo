// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit authenticated collection. Remote scripts are fixed and never accept commands or paths.
use crate::{
    fingerprint::PackageEvidence,
    inventory::{Inventory, MAX_BYTES, MAX_PACKAGES},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{net::IpAddr, process::Command};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub authorized: bool,
    pub task_id: String,
    pub host: String,
    pub port: u16,
    pub transport: String,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub configuration: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub id: String,
    #[serde(default)]
    pub observed_at: u64,
    pub status: String,
    pub severity: String,
    pub evidence: String,
    pub impact: String,
    pub remediation: String,
}
impl Check {
    pub fn valid(&self) -> bool {
        [
            "confirmed_misconfiguration",
            "risk_indicator",
            "not_assessed",
            "verified",
        ]
        .contains(&self.status.as_str())
            && ["info", "low", "medium", "high"].contains(&self.severity.as_str())
            && [&self.id, &self.evidence, &self.impact, &self.remediation]
                .iter()
                .all(|s| s.len() <= 1000 && !s.chars().any(char::is_control))
    }
}
fn check(id: &str, value: Option<bool>, evidence: &str, impact: &str, remediation: &str) -> Check {
    Check {
        id: id.into(),
        observed_at: crate::store::now(),
        status: match value {
            Some(true) => "risk_indicator",
            Some(false) => "verified",
            None => "not_assessed",
        }
        .into(),
        severity: if value == Some(true) {
            "medium"
        } else {
            "info"
        }
        .into(),
        evidence: evidence.into(),
        impact: impact.into(),
        remediation: remediation.into(),
    }
}
// Package managers read their local databases. The only file sourced is the fixed OS metadata path.
const LINUX: &str = r#"set -eu
. /etc/os-release
printf 'OS\t%s\t%s\n' "$ID" "$VERSION_ID"
if command -v dpkg-query >/dev/null 2>&1; then
 dpkg-query -W -f='DPKG\t${db:Status-Status}\t${binary:Package}\t${Version}\t${source:Package}\t${source:Version}\n'
elif command -v rpm >/dev/null 2>&1; then
 rpm -qa --qf 'PKG\t%{NAME}\t%{VERSION}-%{RELEASE}\n'
else exit 2; fi
"#;
// Effective daemon defaults may differ for Match clauses; report these values as indicators only.
const LINUX_CONFIGURATION: &str = r#"
printf 'CHECK\tsshd\tunknown\n'
if command -v sshd >/dev/null 2>&1; then
 sshd -T 2>/dev/null | awk '$1=="permitrootlogin" || $1=="passwordauthentication" || $1=="permitemptypasswords" { printf "CHECK\t%s\t%s\n", $1, $2 }'
fi
"#;
const WINDOWS: &str = r#"$ErrorActionPreference='Stop'
$r=[Console]::In.ReadToEnd() | ConvertFrom-Json
$o=New-PSSessionOption -OpenTimeout 5000 -OperationTimeout 20000
Invoke-Command -ComputerName $r.address -Port $r.port -UseSSL -Authentication Kerberos -SessionOption $o -ArgumentList ([bool]$r.configuration) -ScriptBlock {
 param($inspect)
 $p=@(Get-ItemProperty 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.DisplayVersion } | Select-Object DisplayName,DisplayVersion)
 $c=@{}
 if($inspect) {
  foreach($k in @(@('smb_signing','HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters','RequireSecuritySignature'),@('rdp_nla','HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp','UserAuthentication'))) {
   try { $v=Get-ItemPropertyValue -LiteralPath $k[1] -Name $k[2] -ErrorAction Stop; if($v -in 0,1) { $c[$k[0]]=[int]$v } } catch { }
  }
 }
 @{packages=$p;checks=$c} | ConvertTo-Json -Depth 4 -Compress
}
"#;
/// Pin to the previously observed address; hostname resolution cannot expand scope here.
pub fn command(r: &Request, address: IpAddr) -> Result<(Command, Vec<u8>), String> {
    if !r.authorized {
        return Err("Confirm authorization for this authenticated endpoint operation".into());
    }
    let host = crate::targets::Target::parse(&r.host)?.host;
    if r.port == 0
        || r.username.len() > 128
        || r.username
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"._-@\\".contains(&b))
    {
        return Err("Invalid remote inventory endpoint or username".into());
    }
    match r.transport.as_str() {
        "ssh" => {
            if r.username.is_empty() {
                return Err("SSH inventory requires an explicit username".into());
            }
            let mut cmd = Command::new("ssh");
            cmd.args([
                "-F",
                "/dev/null",
                "-T",
                "-p",
                &r.port.to_string(),
                "-o",
                "BatchMode=yes",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ConnectTimeout=5",
                "-o",
                "ConnectionAttempts=1",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "PermitLocalCommand=no",
                "-o",
                "ProxyCommand=none",
                "-o",
                "ProxyJump=none",
                "-o",
                "ForwardAgent=no",
                "-o",
                "UpdateHostKeys=no",
                "-o",
                "NumberOfPasswordPrompts=0",
                "-o",
                &format!("HostKeyAlias={host}"),
                "-l",
                &r.username,
                "--",
                &address.to_string(),
                "sh -s",
            ]);
            Ok((
                cmd,
                format!(
                    "{LINUX}{}",
                    if r.configuration {
                        LINUX_CONFIGURATION
                    } else {
                        ""
                    }
                )
                .into_bytes(),
            ))
        }
        "winrm" => {
            if !r.username.is_empty() {
                return Err(
                    "WinRM uses the process Kerberos identity; leave username empty".into(),
                );
            }
            let mut cmd = Command::new("pwsh");
            cmd.args([
                "-NoLogo",
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                WINDOWS,
            ]);
            Ok((cmd,serde_json::to_vec(&serde_json::json!({"address":address.to_string(),"port":r.port,"configuration":r.configuration})).map_err(|_|"Could not encode collector input")?))
        }
        _ => Err("Use ssh or winrm".into()),
    }
}
pub fn collect(r: &Request, address: IpAddr) -> Result<Inventory, String> {
    let (cmd, input) = command(r, address)?;
    let output = crate::inventory::run_bounded(cmd, input, 45, MAX_BYTES)?;
    parse(r, &output)
}
fn parse(r: &Request, bytes: &[u8]) -> Result<Inventory, String> {
    let mut i = Inventory {
        source: format!("{}_authenticated", r.transport),
        observed_at: crate::store::now(),
        ..Default::default()
    };
    if r.transport == "ssh" {
        let text = std::str::from_utf8(bytes).map_err(|_| "Collector returned invalid UTF-8")?;
        let mut lines = text.lines();
        let os: Vec<_> = lines.next().unwrap_or("").split('\t').collect();
        if os.len() != 3 || os[0] != "OS" || os[1].len() > 40 || os[2].len() > 40 {
            return Err("Missing OS inventory metadata".into());
        }
        let ecosystem = if os[1] == "debian" {
            format!("Debian:{}", os[2])
        } else {
            format!("Linux:{}:{}", os[1], os[2])
        };
        let mut values = std::collections::BTreeMap::new();
        for line in lines {
            let row: Vec<_> = line.split('\t').collect();
            let debian_source = if row.first() == Some(&"DPKG") && row.len() == 6 {
                if row[1] != "installed" {
                    continue;
                }
                ecosystem
                    .starts_with("Debian:")
                    .then(|| (row[4].to_owned(), row[5].to_owned()))
            } else {
                None
            };
            let row = if row.first() == Some(&"DPKG") && row.len() == 6 {
                vec!["PKG", row[2], row[3]]
            } else {
                row
            };
            if row.len() != 3 {
                return Err("Malformed collector output".into());
            }
            if row[0] == "PKG" {
                i.packages.push(PackageEvidence {
                    ecosystem: ecosystem.clone(),
                    name: row[1].split(':').next().unwrap_or("").into(),
                    version: row[2].into(),
                    evidence:
                        "Authenticated fixed package-manager inventory; installed state observed"
                            .into(),
                    purl: None,
                    debian_source,
                });
            } else if row[0] == "CHECK" {
                values.insert(row[1], row[2]);
            } else {
                return Err("Unexpected collector record".into());
            }
            if i.packages.len() > MAX_PACKAGES {
                return Err("Collector exceeds 5000 packages".into());
            }
        }
        if r.configuration {
            for (id, impact, fix) in [
                (
                    "permitrootlogin",
                    "Direct root login may increase account compromise impact",
                    "Restrict direct root SSH login according to local policy",
                ),
                (
                    "passwordauthentication",
                    "Password authentication increases exposure to credential attacks",
                    "Prefer managed public-key authentication where operationally appropriate",
                ),
                (
                    "permitemptypasswords",
                    "Empty passwords can permit unauthorized access when other authentication conditions allow it",
                    "Disable PermitEmptyPasswords",
                ),
            ] {
                let value = values.get(id).copied();
                let risk = match (id, value) {
                    (_, Some("yes")) => Some(true),
                    (_, Some("no"))
                    | (
                        "permitrootlogin",
                        Some("prohibit-password" | "without-password" | "forced-commands-only"),
                    ) => Some(false),
                    _ => None,
                };
                i.checks.push(check(id,risk,&format!("Fixed sshd -T whitelist: {}. Match-specific settings and actual authentication were not tested",value.unwrap_or("unavailable")),impact,fix));
            }
        }
    } else {
        let doc: Value =
            serde_json::from_slice(bytes).map_err(|_| "Malformed WinRM inventory JSON")?;
        let packages = doc
            .get("packages")
            .and_then(Value::as_array)
            .ok_or("Missing Windows package array")?;
        if packages.len() > MAX_PACKAGES {
            return Err("Collector exceeds 5000 packages".into());
        }
        for p in packages {
            i.packages.push(PackageEvidence {
                ecosystem: "Windows".into(),
                name: p
                    .get("DisplayName")
                    .and_then(Value::as_str)
                    .ok_or("Missing package name")?
                    .into(),
                version: p
                    .get("DisplayVersion")
                    .and_then(Value::as_str)
                    .ok_or("Missing package version")?
                    .into(),
                evidence:
                    "Authenticated fixed uninstall-registry inventory; OSV mapping unavailable"
                        .into(),
                purl: None,
                debian_source: None,
            });
        }
        if r.configuration {
            for (id, impact, fix) in [
                (
                    "smb_signing",
                    "Optional SMB signing can permit traffic tampering where other protections do not prevent it",
                    "Require SMB server signing using supported domain or local policy",
                ),
                (
                    "rdp_nla",
                    "RDP without NLA expands pre-authentication exposure",
                    "Require Network Level Authentication on the RDP listener",
                ),
            ] {
                let value = doc
                    .get("checks")
                    .and_then(|c| c.get(id))
                    .and_then(Value::as_u64)
                    .filter(|v| *v <= 1);
                i.checks.push(check(id,value.map(|v|v==0),&format!("Fixed registry value: {}. Effective policy and listener behavior require independent verification",value.map_or("unavailable".into(),|v|v.to_string())),impact,fix));
            }
        }
    }
    crate::inventory::validate(&i)?;
    if i.packages.is_empty() && !r.configuration {
        return Err("No installed packages were readable".into());
    }
    Ok(i)
}
#[cfg(test)]
mod tests {
    use super::*;
    fn request(transport: &str) -> Request {
        Request {
            authorized: true,
            task_id: "fixture".into(),
            host: "192.0.2.10".into(),
            port: 22,
            transport: transport.into(),
            username: if transport == "ssh" {
                "operator".into()
            } else {
                String::new()
            },
            configuration: true,
        }
    }
    #[test]
    fn fixed_commands_pin_addresses_and_require_trust() {
        let r = request("ssh");
        let (c, input) = command(&r, "192.0.2.10".parse().unwrap()).unwrap();
        let args = c
            .get_args()
            .map(|s| s.to_string_lossy())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(args.contains("StrictHostKeyChecking=yes"));
        assert!(args.contains("BatchMode=yes"));
        assert!(args.contains("192.0.2.10 sh -s"));
        assert!(!String::from_utf8(input).unwrap().contains("sudo"));
        let mut bad = r;
        bad.username = "operator;id".into();
        assert!(command(&bad, "192.0.2.10".parse().unwrap()).is_err());
        let (c, _) = command(&request("winrm"), "192.0.2.10".parse().unwrap()).unwrap();
        let args = format!("{c:?}");
        assert!(args.contains("-UseSSL -Authentication Kerberos"));
        assert!(!args.contains("SkipCACheck"));
    }
    #[test]
    fn debian_binary_rebuild_keeps_source_revision_and_skips_removed_packages() {
        let inventory=parse(&request("ssh"),b"OS\tdebian\t12\nDPKG\tinstalled\tlibfoo:amd64\t1.0-1+b2\tfoo\t1.0-1\nDPKG\tconfig-files\tremoved\t1\tfoo\t1\n").unwrap();
        assert_eq!(inventory.packages.len(), 1);
        assert_eq!(inventory.packages[0].name, "libfoo");
        assert_eq!(
            inventory.packages[0].debian_source,
            Some(("foo".into(), "1.0-1".into()))
        );
    }
    #[test]
    fn linux_inventory_and_unknown_configuration_do_not_infer_vulnerabilities() {
        let i = parse(
            &request("ssh"),
            b"OS\tdebian\t12\nPKG\topenssl:amd64\t3.0\nCHECK\tpasswordauthentication\tyes\n",
        )
        .unwrap();
        assert_eq!(i.packages[0].ecosystem, "Debian:12");
        assert_eq!(i.packages[0].name, "openssl");
        assert_eq!(i.checks[0].status, "not_assessed");
        assert_eq!(i.checks[1].status, "risk_indicator");
        assert!(
            parse(&request("ssh"), b"secret payload")
                .unwrap_err()
                .contains("metadata")
        );
    }
    #[test]
    fn windows_inventory_masks_unexpected_content_and_denied_values() {
        let i=parse(&request("winrm"),br#"{"packages":[{"DisplayName":"Example","DisplayVersion":"1"}],"checks":{"smb_signing":1},"secret":"DO_NOT_PERSIST"}"#).unwrap();
        assert_eq!(i.checks[0].status, "verified");
        assert_eq!(i.checks[1].status, "not_assessed");
        assert!(
            !serde_json::to_string(&i)
                .unwrap()
                .contains("DO_NOT_PERSIST")
        );
        assert!(parse(&request("winrm"), br#"{"packages":null}"#).is_err());
    }
}
