// SPDX-License-Identifier: AGPL-3.0-only
// Cuma KURT <cumakurt@gmail.com>
//! Exact, protocol-specific reference data. Bundled pairs never become a cross product.
//! A workspace may store a replacement for a profile; the embedded files stay the shipped defaults.
use crate::model::Service;
use std::collections::BTreeMap;

const MAX_DICTIONARY_BYTES: usize = 256 * 1024;
const MAX_DICTIONARY_ROWS: usize = 5000;

struct DictionaryProfile {
    id: &'static str,
    file: &'static str,
    format: &'static str,
    adapter: bool,
}

const PROFILES: &[DictionaryProfile] = &[
    DictionaryProfile {
        id: "ftp",
        file: "ftp_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "mqtt",
        file: "mqtt_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "mssql",
        file: "mssql_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "mysql",
        file: "mysql_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "postgres",
        file: "postgres_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "rdp",
        file: "rdp_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "smb",
        file: "smb_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "snmp",
        file: "snmp_pass.dict",
        format: "password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "ssh",
        file: "ssh_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "tomcat",
        file: "tomcat_user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "generic",
        file: "user_pass.dict",
        format: "username:password-per-line",
        adapter: true,
    },
    DictionaryProfile {
        id: "vnc",
        file: "vnc_user_pass.dict",
        format: "password-per-line",
        adapter: true,
    },
];

fn spec(profile: &str) -> Option<&'static DictionaryProfile> {
    PROFILES.iter().find(|entry| entry.id == profile)
}

pub fn content(profile: &str) -> Option<&'static str> {
    Some(match profile {
        "ftp" => include_str!("../resources/dictionaries/ftp_user_pass.dict"),
        "mqtt" => include_str!("../resources/dictionaries/mqtt_user_pass.dict"),
        "mssql" => include_str!("../resources/dictionaries/mssql_user_pass.dict"),
        "mysql" => include_str!("../resources/dictionaries/mysql_user_pass.dict"),
        "postgres" => include_str!("../resources/dictionaries/postgres_user_pass.dict"),
        "rdp" => include_str!("../resources/dictionaries/rdp_user_pass.dict"),
        "smb" => include_str!("../resources/dictionaries/smb_user_pass.dict"),
        "snmp" => include_str!("../resources/dictionaries/snmp_pass.dict"),
        "ssh" => include_str!("../resources/dictionaries/ssh_user_pass.dict"),
        "tomcat" => include_str!("../resources/dictionaries/tomcat_user_pass.dict"),
        "generic" => include_str!("../resources/dictionaries/user_pass.dict"),
        "vnc" => include_str!("../resources/dictionaries/vnc_user_pass.dict"),
        _ => return None,
    })
}

#[cfg(test)]
pub fn pairs(profile: &str) -> Vec<(&'static str, &'static str)> {
    content(profile)
        .into_iter()
        .flat_map(str::lines)
        .filter_map(|line| line.split_once(':'))
        .collect()
}

pub fn effective<'a>(profile: &str, overrides: &'a BTreeMap<String, String>) -> Option<&'a str> {
    overrides
        .get(profile)
        .map(String::as_str)
        .or_else(|| content(profile))
}

pub fn owned_pairs(profile: &str, overrides: &BTreeMap<String, String>) -> Vec<(String, String)> {
    let Some(text) = effective(profile, overrides) else {
        return Vec::new();
    };
    let Some(entry) = spec(profile) else {
        return Vec::new();
    };
    if entry.format == "password-per-line" {
        // SNMP communities and VNC passwords have no username. Keep one row per secret.
        return text
            .lines()
            .map(|line| (String::new(), line.to_owned()))
            .collect();
    }
    text.lines()
        .filter_map(|line| {
            line.split_once(':')
                .map(|(user, password)| (user.to_owned(), password.to_owned()))
        })
        .collect()
}

/// Canonical row text with no trailing newline. Blank lines and control characters are rejected.
pub fn normalize(profile: &str, raw: &str) -> Result<String, String> {
    let entry = spec(profile).ok_or_else(|| "Unknown credential dictionary".to_string())?;
    if raw.len() > MAX_DICTIONARY_BYTES {
        return Err("Credential dictionary exceeds 256 KiB".into());
    }
    let text = raw
        .strip_prefix('\u{feff}')
        .unwrap_or(raw)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    if text.len() > MAX_DICTIONARY_BYTES {
        return Err("Credential dictionary exceeds 256 KiB".into());
    }
    if text
        .chars()
        .any(|character| character != '\n' && character.is_control())
    {
        return Err("Credential dictionary rows cannot contain control characters".into());
    }
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return Err("Enter at least one credential row".into());
    }
    if lines.len() > MAX_DICTIONARY_ROWS {
        return Err("A credential dictionary can contain at most 5000 rows".into());
    }
    for (index, line) in lines.iter().enumerate() {
        let row = index + 1;
        if line.is_empty() {
            return Err(format!("Row {row} is blank"));
        }
        if entry.format == "password-per-line" {
            if line.len() > 1024 {
                return Err(format!("Row {row} exceeds 1024 characters"));
            }
        } else {
            let Some((user, password)) = line.split_once(':') else {
                return Err(format!("Row {row} must be username:password"));
            };
            if user.is_empty() || user.len() > 256 || password.len() > 1024 {
                return Err(format!(
                    "Row {row} needs a username of 1–256 characters and a password of at most 1024 characters"
                ));
            }
        }
    }
    Ok(lines.join("\n"))
}

pub fn replace(
    overrides: &mut BTreeMap<String, String>,
    profile: &str,
    raw: &str,
) -> Result<bool, String> {
    let canonical = normalize(profile, raw)?;
    let bundled = content(profile).expect("known dictionary profile");
    if normalize(profile, bundled)? == canonical {
        overrides.remove(profile);
        return Ok(false);
    }
    overrides.insert(profile.to_owned(), canonical);
    Ok(true)
}

pub fn reset(overrides: &mut BTreeMap<String, String>, profile: &str) -> Result<(), String> {
    if spec(profile).is_none() {
        return Err("Unknown credential dictionary".into());
    }
    overrides.remove(profile);
    Ok(())
}

pub fn validate_stored(overrides: &BTreeMap<String, String>) -> Result<(), String> {
    for (profile, content) in overrides {
        let canonical = normalize(profile, content)?;
        if &canonical != content {
            return Err(format!(
                "Stored credential dictionary {profile} is not in canonical form"
            ));
        }
    }
    Ok(())
}

pub fn document(
    profile: &str,
    overrides: &BTreeMap<String, String>,
) -> Result<serde_json::Value, String> {
    let entry = spec(profile).ok_or_else(|| "Unknown credential dictionary".to_string())?;
    let bundled = content(profile).expect("known dictionary profile");
    let customized = overrides.contains_key(profile);
    let text = overrides
        .get(profile)
        .map(String::as_str)
        .unwrap_or(bundled);
    Ok(serde_json::json!({
        "profile": entry.id,
        "file": entry.file,
        "format": entry.format,
        "customized": customized,
        "content": text,
    }))
}

pub fn profile(protocol: &str, service: &Service) -> Option<&'static str> {
    match protocol {
        "ssh" => Some("ssh"),
        "rdp" => Some("rdp"),
        "ftp" | "ftps" => Some("ftp"),
        "mysql" => Some("mysql"),
        "postgres" => Some("postgres"),
        "mssql" => Some("mssql"),
        "smb" => Some("smb"),
        "snmp" => Some("snmp"),
        "mqtt" => Some("mqtt"),
        "vnc" => Some("vnc"),
        "http-basic" | "https-basic" => {
            let tomcat = service.name.to_ascii_lowercase().contains("tomcat")
                || service
                    .fingerprint
                    .product
                    .as_deref()
                    .is_some_and(|name| name.to_ascii_lowercase().contains("tomcat"))
                || service
                    .fingerprint
                    .technologies
                    .iter()
                    .any(|technology| technology.name.to_ascii_lowercase().contains("tomcat"));
            Some(if tomcat { "tomcat" } else { "generic" })
        }
        _ => None,
    }
}

pub fn catalog(overrides: &BTreeMap<String, String>) -> serde_json::Value {
    let mut manifest: serde_json::Value =
        serde_json::from_str(include_str!("../resources/dictionaries/manifest.json"))
            .expect("embedded dictionary manifest");
    for entry in manifest["files"].as_array_mut().expect("manifest files") {
        let file = entry["file"].as_str().unwrap_or_default().to_owned();
        let profile = if file == "user_pass.dict" {
            "generic".to_owned()
        } else {
            file.split('_').next().unwrap_or_default().to_owned()
        };
        let executable = spec(&profile).is_some_and(|entry| entry.adapter);
        entry["profile"] = profile.clone().into();
        entry["adapter_available"] = executable.into();
        let customized = overrides.contains_key(&profile);
        if let Some(text) = overrides.get(&profile) {
            entry["lines"] = text.lines().count().into();
            entry["bytes"] = text.len().into();
            entry["sha256"] = sha256_hex(text.as_bytes()).into();
        }
        entry["customized"] = customized.into();
    }
    manifest
}

fn sha256_hex(message: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut state = [
        0x6a09e667u32,
        0xbb67ae85,
        0x3c6ef372,
        0xa54ff53a,
        0x510e527f,
        0x9b05688c,
        0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (message.len() as u64).wrapping_mul(8);
    let mut data = message.to_vec();
    data.push(0x80);
    while data.len() % 64 != 56 {
        data.push(0);
    }
    data.extend(bit_len.to_be_bytes());
    for chunk in data.chunks(64) {
        let mut words = [0u32; 64];
        for index in 0..16 {
            words[index] = u32::from_be_bytes(chunk[index * 4..index * 4 + 4].try_into().unwrap());
        }
        for index in 16..64 {
            let s0 = words[index - 15].rotate_right(7)
                ^ words[index - 15].rotate_right(18)
                ^ (words[index - 15] >> 3);
            let s1 = words[index - 2].rotate_right(17)
                ^ words[index - 2].rotate_right(19)
                ^ (words[index - 2] >> 10);
            words[index] = words[index - 16]
                .wrapping_add(s0)
                .wrapping_add(words[index - 7])
                .wrapping_add(s1);
        }
        let mut working = state;
        for index in 0..64 {
            let s1 = working[4].rotate_right(6)
                ^ working[4].rotate_right(11)
                ^ working[4].rotate_right(25);
            let choice = (working[4] & working[5]) ^ (!working[4] & working[6]);
            let first = working[7]
                .wrapping_add(s1)
                .wrapping_add(choice)
                .wrapping_add(K[index])
                .wrapping_add(words[index]);
            let s0 = working[0].rotate_right(2)
                ^ working[0].rotate_right(13)
                ^ working[0].rotate_right(22);
            let majority =
                (working[0] & working[1]) ^ (working[0] & working[2]) ^ (working[1] & working[2]);
            let second = s0.wrapping_add(majority);
            working[7] = working[6];
            working[6] = working[5];
            working[5] = working[4];
            working[4] = working[3].wrapping_add(first);
            working[3] = working[2];
            working[2] = working[1];
            working[1] = working[0];
            working[0] = first.wrapping_add(second);
        }
        for index in 0..8 {
            state[index] = state[index].wrapping_add(working[index]);
        }
    }
    state.iter().map(|word| format!("{word:08x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_ordered_pairs_and_empty_passwords_are_retained() {
        assert_eq!(pairs("rdp").len(), 1180);
        assert_eq!(pairs("rdp")[0], ("John", "12345"));
        assert_eq!(pairs("mssql")[0], ("sa", ""));
        assert_eq!(pairs("ftp").len(), 4);
        assert_eq!(
            pairs("ssh"),
            [("admin", "admin"), ("root", "123456"), ("root", "password")]
        );
        assert!(pairs("snmp").is_empty());
        assert!(content("smtp").is_none());
    }
    #[test]
    fn profile_selection_keeps_service_dictionaries_separate() {
        let mut service: Service = serde_json::from_value(serde_json::json!({"port":8080,"protocol":"tcp","name":"HTTP","evidence":"","basis":"test"})).unwrap();
        assert_eq!(profile("http-basic", &service), Some("generic"));
        service.fingerprint.product = Some("Apache Tomcat".into());
        assert_eq!(profile("https-basic", &service), Some("tomcat"));
        assert_eq!(profile("ssh", &service), Some("ssh"));
        assert_eq!(profile("smtp-starttls", &service), None);
        assert_eq!(profile("mysql", &service), Some("mysql"));
        assert_eq!(profile("postgres", &service), Some("postgres"));
        assert_eq!(profile("mssql", &service), Some("mssql"));
        assert_eq!(profile("smb", &service), Some("smb"));
        assert_eq!(profile("snmp", &service), Some("snmp"));
        assert_eq!(profile("mqtt", &service), Some("mqtt"));
        assert_eq!(profile("vnc", &service), Some("vnc"));
    }

    #[test]
    fn catalog_preserves_twelve_profiles_without_secret_values() {
        let catalog = catalog(&BTreeMap::new());
        assert_eq!(catalog["files"].as_array().unwrap().len(), 12);
        assert!(!catalog.to_string().contains("Qq123456"));
        let ssh = catalog["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["profile"] == "ssh")
            .unwrap();
        assert_eq!(ssh["customized"], false);
        assert_eq!(ssh["lines"], 3);
    }

    #[test]
    fn workspace_replacements_round_trip_and_reject_malformed_rows() {
        let mut overrides = BTreeMap::new();
        assert!(!replace(&mut overrides, "ssh", content("ssh").unwrap()).unwrap());
        assert!(overrides.is_empty());
        assert!(replace(&mut overrides, "ssh", "admin:admin\nextra:secret-row\n").unwrap());
        assert_eq!(
            owned_pairs("ssh", &overrides),
            vec![
                ("admin".into(), "admin".into()),
                ("extra".into(), "secret-row".into())
            ]
        );
        let listed = catalog(&overrides);
        assert!(!listed.to_string().contains("secret-row"));
        let ssh = listed["files"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["profile"] == "ssh")
            .unwrap();
        assert_eq!(ssh["customized"], true);
        assert_eq!(ssh["lines"], 2);
        assert!(replace(&mut overrides, "ssh", "missing-separator").is_err());
        assert!(replace(&mut overrides, "snmp", "public\nprivate").is_ok());
        assert_eq!(
            owned_pairs("snmp", &overrides),
            vec![
                (String::new(), "public".into()),
                (String::new(), "private".into())
            ]
        );
        assert!(replace(&mut overrides, "ssh", "sa:").is_ok());
        assert_eq!(
            owned_pairs("ssh", &overrides),
            vec![("sa".into(), String::new())]
        );
        reset(&mut overrides, "ssh").unwrap();
        assert!(!overrides.contains_key("ssh"));
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        validate_stored(&overrides).unwrap();
    }
}
