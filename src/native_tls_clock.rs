// SPDX-License-Identifier: AGPL-3.0-only
//! Legacy ServerRandom time candidates are never trusted clock measurements.
use crate::protocol_checks::ResultRow;
use std::collections::BTreeMap;
pub fn assess(protocol: &str, random: Option<&[u8]>, now: u64) -> ResultRow {
    let mut row=ResultRow{id:"native-tls-random-time".into(),title:"Legacy TLS random-prefix time candidate".into(),status:"not_assessed".into(),severity:"info".into(),details:BTreeMap::new(),evidence:"Only the first four public ServerRandom bytes of an already completed legacy TLS handshake may be interpreted as a time candidate. Many implementations use random bytes, so this is never a verified server clock, trustworthy skew, synchronization, freshness, OS, secure-configuration or vulnerability conclusion. No new handshake, application request, key material, master secret, raw random bytes or credential is accessed; candidates are excluded from trusted/saved clock-offset correlation".into(),..Default::default()};
    if !matches!(protocol, "TLSv1" | "TLSv1.1" | "TLSv1.2") {
        row.details.insert("Time assessment".into(),vec!["Not assessed: selected protocol does not expose the supported legacy time-candidate profile; TLS 1.3 random prefixes are not timestamps".into()]);
        return row;
    }
    let Some(random) = random.filter(|r| r.len() == 32) else {
        row.details.insert(
            "Time assessment".into(),
            vec!["Not assessed: no complete 32-byte public handshake random available".into()],
        );
        return row;
    };
    let candidate = u64::from(u32::from_be_bytes(random[..4].try_into().unwrap()));
    if candidate == 0 || candidate == u64::from(u32::MAX) || candidate.abs_diff(now) > 86400 {
        row.details.insert("Time assessment".into(),vec!["Not assessed: prefix is a placeholder or outside the fixed one-day local comparison window; random bytes or a distant clock cannot be distinguished".into()]);
        return row;
    }
    row.status = "observed".into();
    row.details=BTreeMap::from([("Unverified prefix time candidate".into(),vec![format!("{} UTC",crate::time_format::unix_utc(candidate))]),("Candidate interpretation".into(),vec!["Within one day of local observation time; a random coincidence remains possible. This does not establish the peer clock or clock skew".into()])]);
    row
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn plausible_candidate_retains_only_qualified_time_and_never_becomes_a_skew_measurement() {
        let mut random = [0; 32];
        random[..4].copy_from_slice(&1710000000u32.to_be_bytes());
        random[4..11].copy_from_slice(b"PRIVATE");
        let row = assess("TLSv1.2", Some(&random), 1710000030);
        assert_eq!(row.status, "observed");
        let json = serde_json::to_string(&row).unwrap();
        assert!(!json.contains("PRIVATE"));
        assert!(
            !row.details
                .contains_key("Difference from request start seconds")
        );
        assert!(crate::protocol_checks::validate(&[row]));
    }
    #[test]
    fn modern_missing_random_placeholders_and_implausible_prefixes_remain_unassessed() {
        let mut random = [0; 32];
        random[..4].copy_from_slice(&1710000000u32.to_be_bytes());
        for (protocol, bytes, now) in [
            ("TLSv1.3", Some(random.as_slice()), 1710000000),
            ("TLSv1.2", None, 1710000000),
            ("TLSv1.2", Some(&random[..31]), 1710000000),
            ("TLSv1.2", Some(random.as_slice()), 1710200000),
        ] {
            assert_eq!(assess(protocol, bytes, now).status, "not_assessed");
        }
        assert_eq!(assess("TLSv1.2", Some(&[0; 32]), 0).status, "not_assessed");
    }
}
