// SPDX-License-Identifier: AGPL-3.0-only
//! Reviewable links between stable profiles and recorded addresses.
use super::{AssetProfile, Operations, Workspace, event, hash, now, validate};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

const MAX_SHARED_ALIASES: usize = 32;

#[derive(Clone, Copy, PartialOrd, Ord, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Signal {
    SshKey,
    Mac,
    Certificate,
}

impl Signal {
    fn label(self) -> &'static str {
        match self {
            Self::SshKey => "Observed SSH host key",
            Self::Mac => "Observed MAC",
            Self::Certificate => "Shared certificate",
        }
    }

    fn can_link(self) -> bool {
        self != Self::Certificate
    }
}

#[derive(Clone, Serialize)]
struct Sighting<'a> {
    alias: &'a str,
    task_id: &'a str,
    observed_at: u64,
    profile_id: Option<&'a str>,
}

#[derive(Serialize)]
struct Link<'a> {
    alias: &'a str,
    profile_id: &'a str,
    profile_name: &'a str,
    review_id: String,
}

#[derive(Serialize)]
pub(super) struct Suggestion<'a> {
    basis: String,
    signal: Signal,
    aliases: Vec<&'a str>,
    sightings: Vec<Sighting<'a>>,
    links: Vec<Link<'a>>,
    conflicting: bool,
}

type Evidence<'a> = BTreeMap<Signal, BTreeSet<&'a str>>;

fn mac(value: &str) -> bool {
    if value.len() != 17 {
        return false;
    }
    let bytes: Option<Vec<_>> = value
        .split(':')
        .map(|octet| {
            (octet.len() == 2)
                .then(|| u8::from_str_radix(octet, 16).ok())
                .flatten()
        })
        .collect();
    bytes.is_some_and(|b| b.len() == 6 && b[0] & 1 == 0 && b.iter().any(|byte| *byte != 0))
}

fn sha256_fingerprint(value: &str) -> bool {
    value.strip_prefix("SHA256:").is_some_and(|hash| {
        hash.len() == 43
            && hash
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    })
}

fn evidence(asset: &crate::model::Asset) -> Evidence<'_> {
    let mut result = Evidence::new();
    let mut add = |signal, value| {
        result.entry(signal).or_default().insert(value);
    };
    let metadata = asset.discovery.identity_evidence.iter().chain(
        asset
            .services
            .iter()
            .flat_map(|s| &s.fingerprint.identity_evidence),
    );
    for identity in metadata {
        if let Some(value) = identity.mac_address.as_deref().filter(|v| mac(v)) {
            add(Signal::Mac, value);
        }
    }
    if let Some(neighbor) = &asset.discovery.neighbor
        && neighbor.status == "confirmed"
        && let Some(value) = neighbor.mac.as_deref().filter(|v| mac(v))
    {
        add(Signal::Mac, value);
    }
    for service in &asset.services {
        let fingerprint = &service.fingerprint;
        if let Some(value) = fingerprint.mac_address.as_deref().filter(|v| mac(v)) {
            add(Signal::Mac, value);
        }
        if let Some(cert) = &fingerprint.certificate
            && cert.sha256.len() == 64
            && cert.sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            add(Signal::Certificate, &cert.sha256);
        }
        for row in &fingerprint.protocol_checks {
            if row.id == "native-ssh-hostkey"
                && row.status == "observed"
                && let Some(hashes) = row.details.get("SHA-256 fingerprint")
            {
                for value in hashes.iter().filter(|v| sha256_fingerprint(v)) {
                    add(Signal::SshKey, value);
                }
            }
        }
    }
    result
}

struct Observed<'a> {
    sighting: Sighting<'a>,
    evidence: Evidence<'a>,
}

#[derive(Default)]
struct Group<'a> {
    sightings: Vec<Sighting<'a>>,
    too_many: bool,
}

pub(super) fn suggestions(w: &Workspace) -> Vec<Suggestion<'_>> {
    let by_alias: BTreeMap<_, _> = w
        .operations
        .assets
        .iter()
        .flat_map(|p| p.aliases.iter().map(move |alias| (alias.as_str(), p)))
        .collect();
    let profiles: BTreeMap<_, _> = w
        .operations
        .assets
        .iter()
        .map(|p| (p.id.as_str(), p))
        .collect();
    let mut latest = BTreeMap::new();
    let mut tasks: Vec<_> = w.tasks.iter().filter(|t| t.status == "completed").collect();
    tasks.sort_unstable_by_key(|t| (t.finished_at.unwrap_or(t.created_at), &t.id));
    for t in tasks.into_iter().rev() {
        for a in &t.assets {
            latest.entry(a.host.as_str()).or_insert_with(|| Observed {
                sighting: Sighting {
                    alias: &a.host,
                    task_id: &t.id,
                    observed_at: t.finished_at.unwrap_or(t.created_at),
                    profile_id: by_alias.get(a.host.as_str()).map(|p| p.id.as_str()),
                },
                evidence: evidence(a),
            });
        }
    }

    let mut groups: BTreeMap<(Signal, String), Group<'_>> = BTreeMap::new();
    let mut ssh_keys_by_profile: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for observed in latest.values() {
        for (&kind, values) in &observed.evidence {
            for &value in values {
                if kind == Signal::SshKey
                    && let Some(profile_id) = observed.sighting.profile_id
                {
                    ssh_keys_by_profile
                        .entry(profile_id)
                        .or_default()
                        .insert(value);
                }
                let key = if kind == Signal::SshKey {
                    value.to_owned()
                } else {
                    value.to_ascii_lowercase()
                };
                let group = groups.entry((kind, key)).or_default();
                if group
                    .sightings
                    .iter()
                    .any(|s| s.alias == observed.sighting.alias)
                {
                    continue;
                }
                if group.sightings.len() == MAX_SHARED_ALIASES {
                    group.too_many = true;
                } else {
                    group.sightings.push(observed.sighting.clone());
                }
            }
        }
    }
    let mut matches: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for ((kind, _), group) in &groups {
        if kind.can_link() && !group.too_many {
            let owners: BTreeSet<_> = group
                .sightings
                .iter()
                .filter_map(|s| s.profile_id)
                .collect();
            for sighting in group.sightings.iter().filter(|s| s.profile_id.is_none()) {
                matches.entry(sighting.alias).or_default().extend(&owners);
            }
        }
    }

    groups
        .into_iter()
        .filter(|(_, group)| !group.too_many && group.sightings.len() >= 2)
        .filter_map(|((kind, key), Group { sightings, .. })| {
            let owners: BTreeSet<_> = sightings.iter().filter_map(|s| s.profile_id).collect();
            let candidates: Vec<_> = sightings
                .iter()
                .filter(|s| s.profile_id.is_none())
                .collect();
            if owners.len() == 1 && candidates.is_empty() {
                return None;
            }
            let basis = format!("{}: {key}", kind.label());
            let mut links = Vec::new();
            let mut conflicting = owners.len() > 1
                || (owners.is_empty()
                    && candidates.iter().any(|s| {
                        matches
                            .get(s.alias)
                            .is_some_and(|owners| !owners.is_empty())
                    }));
            if kind.can_link() && owners.len() == 1 {
                let profile_id = *owners.first()?;
                let profile = profiles.get(profile_id)?;
                for sighting in candidates {
                    let observed_keys = latest[sighting.alias].evidence.get(&Signal::SshKey);
                    let conflicting_key = ssh_keys_by_profile
                        .get(profile_id)
                        .zip(observed_keys)
                        .is_some_and(|(known, observed)| known.is_disjoint(observed));
                    if matches.get(sighting.alias).is_some_and(|p| p.len() != 1) || conflicting_key
                    {
                        conflicting = true;
                        continue;
                    }
                    let mut review = format!("{basis}\0{profile_id}\0{}", sighting.alias);
                    for source in &sightings {
                        review.push_str(&format!(
                            "\0{}\0{}\0{}",
                            source.alias, source.task_id, source.observed_at
                        ));
                    }
                    links.push(Link {
                        alias: sighting.alias,
                        profile_id,
                        profile_name: &profile.name,
                        review_id: hash(review.as_bytes()),
                    });
                }
            }
            Some(Suggestion {
                basis,
                signal: kind,
                aliases: sightings.iter().map(|s| s.alias).collect(),
                sightings,
                links,
                conflicting,
            })
        })
        .take(100)
        .collect()
}

fn profile_mut<'a>(
    operations: &'a mut Operations,
    id: &str,
) -> Result<&'a mut AssetProfile, String> {
    operations
        .assets
        .iter_mut()
        .find(|p| p.id == id)
        .ok_or_else(|| "Profile not found".into())
}

pub(super) fn link(w: &mut Workspace, review_id: &str) -> Result<(), String> {
    let (profile_id, alias, note) = suggestions(w)
        .into_iter()
        .find_map(|suggestion| {
            let link = suggestion
                .links
                .iter()
                .find(|link| link.review_id == review_id)?;
            let source = suggestion
                .sightings
                .iter()
                .find(|s| s.alias == link.alias)?;
            Some((
                link.profile_id.to_owned(),
                link.alias.to_owned(),
                format!(
                    "Linked {} after review: {} (scan {}, Unix time {})",
                    link.alias, suggestion.basis, source.task_id, source.observed_at
                ),
            ))
        })
        .ok_or("Identity evidence changed or conflicts with a profile; refresh and review again")?;
    let profile = profile_mut(&mut w.operations, &profile_id)?;
    profile.aliases.push(alias);
    profile.aliases.sort();
    event(&mut profile.history, "alias_linked", &note, now());
    validate(&w.operations)
}

pub(super) fn unlink(operations: &mut Operations, id: &str, alias: &str) -> Result<(), String> {
    let profile = profile_mut(operations, id)?;
    if profile.aliases.len() <= 1 || !profile.aliases.iter().any(|a| a == alias) {
        return Err("Choose an alias from a profile with multiple aliases".into());
    }
    profile.aliases.retain(|a| a != alias);
    event(&mut profile.history, "alias_unlinked", alias, now());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{model::Task, operations::profile_for, protocol_checks::ResultRow};

    const OLD: &str = "192.0.2.10";
    const NEW: &str = "192.0.2.20";
    const SHARED_KEY: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const DIFFERENT_KEY: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const MAC: &str = "02:00:00:00:00:42";

    fn profile(id: &str, alias: &str) -> AssetProfile {
        AssetProfile {
            id: id.into(),
            name: id.into(),
            aliases: vec![alias.into()],
            owner: "Network operations".into(),
            environment: "production".into(),
            criticality: "critical".into(),
            exposure: "internal".into(),
            ..Default::default()
        }
    }

    fn ssh(key: &str) -> ResultRow {
        ResultRow {
            id: "native-ssh-hostkey".into(),
            status: "observed".into(),
            details: BTreeMap::from([("SHA-256 fingerprint".into(), vec![key.into()])]),
            ..Default::default()
        }
    }

    fn workspace() -> Workspace {
        let mut w: Workspace =
            serde_json::from_str(include_str!("../../examples/sample-tasks.json")).unwrap();
        w.operations.assets.push(profile("device", OLD));
        for a in &mut w.tasks[0].assets {
            for s in &mut a.services {
                s.fingerprint.protocol_checks.push(ssh(SHARED_KEY));
            }
        }
        w
    }

    #[test]
    fn reviewed_ssh_move_preserves_business_context_and_original_endpoint_records() {
        let mut w = workspace();
        let review = suggestions(&w)[0].links[0].review_id.clone();
        assert!(profile_for(&w.operations, NEW).is_none());
        link(&mut w, &review).unwrap();
        let profile = profile_for(&w.operations, NEW).unwrap();
        assert_eq!(profile.id, "device");
        assert_eq!(profile.owner, "Network operations");
        assert_eq!(profile.history[0].action, "alias_linked");
        assert!(profile.history[0].note.contains("Observed SSH host key"));
        assert!(link(&mut w, &review).is_err());

        let persisted: Operations =
            serde_json::from_slice(&serde_json::to_vec(&w.operations).unwrap()).unwrap();
        assert_eq!(profile_for(&persisted, NEW).unwrap().id, "device");

        unlink(&mut w.operations, "device", NEW).unwrap();
        assert!(profile_for(&w.operations, NEW).is_none());
        assert_eq!(profile_for(&w.operations, OLD).unwrap().id, "device");
        assert!(w.tasks[0].assets.iter().any(|a| a.host == NEW));
        assert!(w.tasks[0].findings.iter().any(|f| f.host == NEW));
        assert!(unlink(&mut w.operations, "device", OLD).is_err());
    }

    #[test]
    fn newest_conflicting_key_invalidates_old_review_and_blocks_matching_mac() {
        let mut w = workspace();
        for a in &mut w.tasks[0].assets {
            a.services[0].fingerprint.mac_address = Some(MAC.into());
        }
        let review = suggestions(&w)[0].links[0].review_id.clone();
        let mut current: Task = w.tasks[0].clone();
        current.id = "new-observation".into();
        current.finished_at = current.finished_at.map(|time| time + 1);
        current.assets.retain(|a| a.host == NEW);
        for s in &mut current.assets[0].services {
            s.fingerprint.protocol_checks = vec![ssh(DIFFERENT_KEY)];
        }
        w.tasks.push(current);
        assert!(link(&mut w, &review).is_err());
        let suggestions = suggestions(&w);
        assert_eq!(suggestions.len(), 1);
        assert!(suggestions[0].signal == Signal::Mac);
        assert!(suggestions[0].conflicting);
        assert!(suggestions[0].links.is_empty());
    }

    #[test]
    fn shared_signals_cannot_merge_existing_profiles_or_link_by_certificate_alone() {
        let mut w = workspace();
        w.operations.assets.push(profile("second-device", NEW));
        assert!(suggestions(&w)[0].conflicting);
        assert!(suggestions(&w)[0].links.is_empty());
        w.operations.assets.pop();
        for a in &mut w.tasks[0].assets {
            for s in &mut a.services {
                s.fingerprint.protocol_checks.clear();
                s.fingerprint.certificate = Some(crate::tls::CertificateInfo {
                    sha256: "ab".repeat(32),
                    ..Default::default()
                });
            }
        }
        let suggestions = suggestions(&w);
        assert_eq!(suggestions.len(), 1);
        assert!(suggestions[0].signal == Signal::Certificate);
        assert!(suggestions[0].links.is_empty());
    }
}
