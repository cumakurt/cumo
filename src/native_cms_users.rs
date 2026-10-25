// SPDX-License-Identifier: AGPL-3.0-only
//! Explicitly selected public CMS metadata only; no ID guessing, login or pagination.
use crate::protocol_checks::ResultRow;
use std::collections::{BTreeMap, BTreeSet};
fn kind(path: &str) -> Option<bool> {
    match path.split('?').next()?.trim_end_matches('/') {
        "/wp-json/wp/v2/users" => Some(true),
        "/jsonapi/user/user" => Some(false),
        _ => None,
    }
}
pub fn selected(path: &str) -> bool {
    kind(path).is_some()
}
pub fn unavailable(path: &str) -> Option<ResultRow> {
    let wp = kind(path)?;
    Some(ResultRow{id:if wp{"native-http-wordpress-users"}else{"native-http-drupal-users"}.into(),title:if wp{"Selected WordPress author-slug advertisements"}else{"Selected Drupal user-name advertisements"}.into(),status:"not_assessed".into(),severity:"info".into(),evidence:"No complete supported explicitly selected CMS user-metadata response; permission denial, missing fields and incomplete data never imply absence or secure configuration".into(),..Default::default()})
}
fn name(value: &str) -> Option<String> {
    (!value.is_empty() && value.len() <= 160 && !value.chars().any(char::is_control))
        .then(|| value.to_owned())
}
fn uuid(value: &str) -> bool {
    value.len() == 36
        && value.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
pub fn assess(path: &str, status: u16, mime: Option<&str>, body: &[u8]) -> Option<ResultRow> {
    let wp = kind(path)?;
    let mut row = unavailable(path)?;
    let result = (|| {
        let mime = mime?.split(';').next()?.trim().to_ascii_lowercase();
        if status != 200
            || !if wp {
                mime == "application/json"
            } else {
                matches!(
                    mime.as_str(),
                    "application/vnd.api+json" | "application/json"
                )
            }
        {
            return None;
        }
        let parsed = crate::native_json::parse(body)?;
        let entries = if wp {
            parsed.as_array()?
        } else {
            if parsed.get("errors").is_some() {
                return None;
            }
            parsed.as_object()?.get("data")?.as_array()?
        };
        if entries.len() > 128 {
            return None;
        }
        let mut identities = BTreeSet::new();
        let mut names = BTreeSet::new();
        for entry in entries {
            let object = entry.as_object()?;
            let identifier = if wp {
                object.get("id")?.as_u64()?.to_string()
            } else {
                if object.get("type")?.as_str()? != "user--user" {
                    return None;
                }
                let id = object.get("id")?.as_str()?;
                if !uuid(id) {
                    return None;
                }
                id.to_string()
            };
            if !identities.insert(identifier) {
                return None;
            }
            let advertised = if wp {
                let slug = object.get("slug")?.as_str()?;
                if slug.len() > 80
                    || !slug
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                {
                    return None;
                }
                name(slug)?
            } else {
                let attributes = object.get("attributes")?.as_object()?;
                name(
                    attributes
                        .get("name")
                        .or_else(|| attributes.get("display_name"))?
                        .as_str()?,
                )?
            };
            if !names.insert(advertised) {
                return None;
            }
        }
        Some((names, entries.len()))
    })();
    if let Some((names, count)) = result {
        row.status = "observed".into();
        row.details = BTreeMap::from([
            (
                "Returned name/slug advertisements".into(),
                names.into_iter().take(16).collect(),
            ),
            (
                "Selected response coverage".into(),
                vec![format!(
                    "{count} returned unique resource advertisements; first16 displayed; no pagination or complete account-inventory claim"
                )],
            ),
        ]);
        row.evidence="One GET of an explicitly selected CMS collection URI, retaining its operator-supplied query on the wire and redacting persisted query values. Complete bounded duplicate-free JSON, typed collection/resource identifiers and unique names/slugs are required. IDs, display profiles, emails, credentials/hashes, links, relationships and unrelated fields are discarded. WordPress author slugs and Drupal name/display-name advertisements do not prove authentication login names, current accounts, privilege, installed version, authorization bypass or a vulnerability. No numeric/user-name guessing, automatic discovery, pagination, follow-up user/profile/link fetch, login, returned target, credential replay or mutation occurs".into();
    }
    Some(row)
}
#[cfg(test)]
#[path = "native_cms_users_tests.rs"]
mod tests;
