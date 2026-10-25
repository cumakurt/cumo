// SPDX-License-Identifier: AGPL-3.0-only
//! Offline historical ASA advisory release relations; never infer effective vulnerability from a banner.
use crate::protocol_checks::ResultRow;
use std::collections::BTreeMap;
const SOURCE: &str = "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-20140409-asa";
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Release([u16; 4]);
fn number(value: &str) -> Option<u16> {
    if value.is_empty()
        || value.len() > 5
        || !value.bytes().all(|b| b.is_ascii_digit())
        || (value.len() > 1 && value.starts_with('0'))
    {
        return None;
    }
    value.parse().ok()
}
fn release(value: &str) -> Option<Release> {
    if value.len() > 48 {
        return None;
    }
    if let Some((branch, rest)) = value.split_once('(') {
        let (inside, tail) = rest.split_once(')')?;
        let (major, minor) = branch.split_once('.')?;
        let (maintenance, interim) = if let Some((maintenance, interim)) = inside.split_once('.') {
            if !tail.is_empty() {
                return None;
            }
            (number(maintenance)?, number(interim)?)
        } else {
            (
                number(inside)?,
                if tail.is_empty() { 0 } else { number(tail)? },
            )
        };
        Some(Release([
            number(major)?,
            number(minor)?,
            maintenance,
            interim,
        ]))
    } else {
        let fields = value.split('.').map(number).collect::<Option<Vec<_>>>()?;
        match fields.as_slice() {
            [major, minor, maintenance] => Some(Release([*major, *minor, *maintenance, 0])),
            [major, minor, maintenance, interim] => {
                Some(Release([*major, *minor, *maintenance, *interim]))
            }
            _ => None,
        }
    }
}
#[derive(Debug, PartialEq, Eq)]
enum Boundary {
    Fixed(u16, u16),
    Unaffected,
    Migration,
    Unknown,
}
fn boundary(cve: u16, major: u16, minor: u16) -> Boundary {
    use Boundary::*;
    // Individual first-fixed rows from the vendor's April 2014 advisory, not its all-fixes recommendation.
    match (cve, major, minor) {
        (2126, 8, 2) => Fixed(5, 47),
        (2126, 8, 4) => Fixed(7, 5),
        (2126, 8, 7) => Fixed(1, 11),
        (2126, 9, 0) => Fixed(3, 10),
        (2126, 9, 1) => Fixed(3, 4),
        (2127, 8, 0 | 1) => Migration,
        (2127, 8, 2) => Fixed(5, 48),
        (2127, 8, 3) => Fixed(2, 40),
        (2127, 8, 4) => Fixed(7, 9),
        (2127, 8, 6) => Fixed(1, 13),
        (2127, 9, 0) => Fixed(4, 1),
        (2127, 9, 1) => Fixed(4, 3),
        (2128, 8, 2) => Fixed(5, 47),
        (2128, 8, 3) => Fixed(2, 40),
        (2128, 8, 4) => Fixed(7, 3),
        (2128, 8, 6) => Fixed(1, 13),
        (2128, 9, 0) => Fixed(3, 8),
        (2128, 9, 1) => Fixed(3, 2),
        (2129, 8, 2) => Fixed(5, 48),
        (2129, 8, 4) => Fixed(6, 5),
        (2129, 9, 0) => Fixed(3, 1),
        (2129, 9, 1) => Fixed(2, 5),
        (2126..=2129, 7, 0..=2) | (2126..=2129, 8, 0..=7) | (2126..=2129, 9, 0..=2) => Unaffected,
        _ => Unknown,
    }
}
fn prerequisite(cve: u16) -> &'static str {
    match cve {
        2126 => {
            "Not assessed: ASDM enabled plus a local privilege-zero user, product identity and effective management authorization"
        }
        2127 => {
            "Not assessed: actual Clientless/AnyConnect SSL VPN configuration, authenticated-user privilege handling, routed/single-context mode and product identity"
        }
        2128 => {
            "Not assessed: actual SSL VPN/tunnel-group authorization-required, pre-8.4 certificate-only/HostScan exceptions, routed/single-context mode and product identity"
        }
        _ => {
            "Not assessed: actual SIP inspection configuration, transit-traffic path, hardware/mode prerequisites and product identity; no SIP or disruption probe sent"
        }
    }
}
pub fn assess(vpn: &ResultRow, asa_marker: bool) -> Vec<ResultRow> {
    if !asa_marker || vpn.id != "native-http-vpn-init" || vpn.status != "observed" {
        return vec![];
    }
    let advertised = vpn
        .details
        .get("Server version advertisement")
        .and_then(|versions| match versions.as_slice() {
            [value] => release(value),
            _ => None,
        });
    (2126..=2129).map(|cve| {
        let mut details=BTreeMap::from([("Related vulnerability".into(),vec![format!("CVE-2014-{cve}; historical release relation only")]),("Vendor advisory".into(),vec![SOURCE.into()]),("Applicability assessment".into(),vec![prerequisite(cve).into()])]);
        let mut complete=false;
        let relation=if let Some(Release([major,minor,maintenance,interim]))=advertised {
            details.insert("Normalized release advertisement".into(),vec![format!("{major}.{minor}({maintenance}.{interim})")]);
            match boundary(cve,major,minor) {
                Boundary::Fixed(fixed_maintenance,fixed_interim)=> {
                    complete=true;
                    details.insert("Historical first-fixed boundary".into(),vec![format!("{major}.{minor}({fixed_maintenance}.{fixed_interim})")]);
                    if (maintenance,interim)<(fixed_maintenance,fixed_interim) { "Below the historical first-fixed boundary; review trusted inventory/configuration; effective vulnerability remains unverified" }
                    else { "At or above the historical first-fixed boundary; installed patch, effective configuration and current security remain unverified" }
                },
                Boundary::Unaffected=> {complete=true;"Historical vendor table lists this branch as unaffected by this advisory only; installed identity and current security remain unverified"},
                Boundary::Migration=> {complete=true;"Historical vendor table calls for migration from this branch; this is not a current upgrade target or proof of exploitability"},
                Boundary::Unknown=>"Not assessed: branch is outside the reviewed historical table; later/unknown releases are not guessed as patched or vulnerable",
            }
        } else {"Not assessed: a single supported attributed ASA release advertisement is unavailable; client/echoed, malformed and ambiguous versions are not used"};
        details.insert("Release relation".into(),vec![relation.into()]);
        ResultRow {id:format!("native-http-asa-cve2014-{cve}"),title:format!("ASA historical CVE-2014-{cve} release relation"),status:if complete {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
            evidence:"Offline per-advisory comparison of an explicitly attributed initial VPN server release, gated by the current selected successful TLS HEAD's exact ASA-family marker. Canonical maintenance/interim components are compared as integers against the vendor's individual historical first-fixed rows; branches outside that table stay unassessed. The marker/version are advertisements, not trusted installed-product inventory. Release relation, applicability and configuration prerequisites remain separate; no vulnerability/risk finding, patch-state or current-support claim is inferred. No additional request, forged cookie, authentication, privilege escalation, configuration/CLI access, SIP, tunnel or DoS probe occurs. Historical fix boundaries are not current upgrade recommendations".into(),
            recommendation:"Validate product/release and per-advisory configuration using trusted device inventory, then consult current vendor maintenance guidance; never use a historical boundary alone as an upgrade target".into() }
    }).collect()
}
#[cfg(test)]
#[path = "native_asa_advisory_tests.rs"]
mod tests;
