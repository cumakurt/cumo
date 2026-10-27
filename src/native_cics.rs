// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only CICS identification from the initial TN3270 display.
//!
//! The reference `cics-info` workflow reaches a CICS region by typing a VTAM
//! logon command, signs a session off with CESF and then issues several CEMT
//! transactions. Those steps change session state and the reference also offers
//! a CESN credential path, so they are out of scope for this credential-free,
//! read-only check. This module derives fixed CICS markers from the existing
//! confirmed TN3270 initial-display projection, without another connection or
//! request and without retaining the display text.
use crate::protocol_checks::ResultRow;
use std::collections::BTreeMap;

const ID: &str = "native-cics-info";
const TITLE: &str = "CICS transaction server display identification";
const TN3270_SCREEN: &str = "Visible initial screen";
const SCOPE: &str = "The existing confirmed classic IBM-3278-2 TN3270 initial-display projection is inspected without any additional connection or request. The row is observed only when CICS-specific display markers (DFHCE message prefix, CESN/CESL sign-on transaction, or CICS with sign-on wording) are present. No AID/Enter/PF/CLEAR key, VTAM logon command, CICS transaction (including CEMT INQUIRE), CESN credential, CESF sign-off or returned-target request is sent. CICS and z/OS versions, APPLID, datasets, libraries, users and transaction/program inventory are therefore not collected: the reference workflow needs interactive CEMT transactions and possibly sign-on credentials, which are out of scope for a read-only credential-free check. Markers are unverified display advertisements; non-display fields are suppressed by the display projection";
const RECOMMENDATION: &str = "Review intended unauthenticated TN3270 display disclosure and independently validate CICS region access policy";

fn indicators(screen: &[String]) -> Vec<String> {
    let text = screen.join("\n").to_ascii_uppercase();
    let has = |needle: &str| text.contains(needle);
    let signon = has("SIGNON") || has("SIGN-ON") || has("SIGN ON");
    // A bare product name can appear in a VTAM application list, so it is only
    // treated as identification together with sign-on wording.
    let strong = has("DFHCE") || has("CESN") || has("CESL") || (has("CICS") && signon);
    if !strong {
        return Vec::new();
    }
    let mut markers = Vec::new();
    if has("DFHCE") {
        markers.push("DFHCE CICS message identifier prefix".to_owned());
    }
    if has("CESN") {
        markers.push("CESN sign-on transaction identifier".to_owned());
    }
    if has("CESL") {
        markers.push("CESL sign-on transaction identifier".to_owned());
    }
    if has("CICS") {
        markers.push("CICS product name".to_owned());
    }
    if signon {
        markers.push("sign-on panel wording".to_owned());
    }
    markers
}

fn observed(markers: Vec<String>) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([
            ("CICS display indicators".into(), markers),
            (
                "Terminal profile".into(),
                vec!["IBM-3278-2; 24 rows by 80 columns; classic TN3270 initial display only".into()],
            ),
            (
                "Workflow scope".into(),
                vec![
                    "Initial display only; no AID/Enter/PF/CLEAR key, VTAM logon command, CICS transaction, credential or session command was sent".into(),
                ],
            ),
            (
                "Unsupported inventory".into(),
                vec![
                    "CICS and z/OS versions, APPLID, datasets, libraries, users and transaction/program inventory from CEMT INQUIRE are not collected; the reference workflow requires interactive transactions and possibly sign-on credentials".into(),
                ],
            ),
            (
                "Assessment basis".into(),
                vec!["Marker detection on the projected initial display; unverified display advertisement".into()],
            ),
        ]),
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

/// Only the current successful display projection can supply CICS markers.
/// Failed or unrelated protocol result rows cannot supply this context.
pub fn from_screen(screen: &ResultRow) -> Option<ResultRow> {
    if screen.id != "native-tn3270-initial-screen" || screen.status != "observed" {
        return None;
    }
    let markers = indicators(screen.details.get(TN3270_SCREEN)?);
    (!markers.is_empty()).then(|| observed(markers))
}

/// Explicit opt-in session inventory; credentials are single supplied values.
pub fn configured(
    endpoint: crate::native_wire::Endpoint<'_>,
    credentials: Option<(&str, &str)>,
    timeout: std::time::Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, crate::native_wire::Error> {
    crate::native_tn3270::cics_inventory(endpoint, credentials, timeout, active)
}

#[cfg(test)]
#[path = "native_cics_tests.rs"]
mod tests;
