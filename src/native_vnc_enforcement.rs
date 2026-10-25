// SPDX-License-Identifier: AGPL-3.0-only
//! RFB 3.8 unoffered-None enforcement check; never send ClientInit or access a desktop.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
pub fn candidate(base: &ResultRow) -> bool {
    base.id == "native-vnc-info"
        && base.status == "observed"
        && base
            .details
            .get("Negotiated RFB version")
            .is_some_and(|v| v == &["3.8"])
        && base
            .details
            .get("Security type advertisements")
            .is_some_and(|v| v == &["2: VNC Authentication"])
}
fn row(details: BTreeMap<String, Vec<String>>, accepted: bool, complete: bool) -> ResultRow {
    ResultRow {id:"native-vnc-unoffered-none".into(),title:"VNC unoffered authentication method acceptance".into(),status:if accepted {"risk_indicator"}else if complete {"observed"}else{"not_assessed"}.into(),severity:if accepted {"high"}else{"info"}.into(),details,
        evidence:"A prior supported RFB 3.8 password-only advertisement permits one fresh pinned exchange sharing the inventory deadline. The current peer must again advertise exact RFB 3.8 and only VNC Authentication before one unoffered None selector is sent. A four-byte successful SecurityResult plus a bounded quiet/EOF check is a negotiation risk indicator associated with CVE-2006-2369; immediate extra bytes, unsupported framing, silence or cancellation cannot confirm it. A rejection describes this exchange only, not secure configuration or patch state. No challenge response, credential, ClientInit, exclusive/shared desktop request, ServerInit/name, framebuffer, clipboard, input or follow-on exploitation is sent. TLS remains pinned. Product/version, installed-CVE applicability and usable desktop access remain unverified; delayed nonconforming challenge data can limit a wire-level indicator".into(),
        recommendation:"Restrict VNC exposure, investigate acceptance of unoffered security types and verify server maintenance and effective authentication with trusted inventory".into() }
}
pub fn run(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut details = BTreeMap::new();
    let result = (|| {
        if !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut session = Session::connect(endpoint, deadline, active)?;
        if session.exact(12)? != b"RFB 003.008\n" {
            return Err(Error::InvalidResponse);
        }
        session.send(b"RFB 003.008\n")?;
        let count = usize::from(session.exact(1)?[0]);
        if !(1..=64).contains(&count) {
            return Err(Error::InvalidResponse);
        }
        let types = session.exact(count)?;
        if types != [2] {
            details.insert("Selection assessment".into(),vec![if types.contains(&1) {"Not assessed: None is now explicitly advertised; no unoffered selector sent"}else{"Not assessed: current security profile changed or is unsupported; no selector sent"}.into()]);
            return Ok((false, false));
        }
        details.insert(
            "Current security profile".into(),
            vec!["RFB 3.8; only VNC Authentication advertised".into()],
        );
        session.send(&[1])?;
        let status = u32::from_be_bytes(session.exact(4)?.try_into().unwrap());
        details.insert(
            "Unoffered None result code".into(),
            vec![status.to_string()],
        );
        match status {
            0 => {
                session.expect_quiet(Duration::from_millis(100))?;
                details.insert("Enforcement assessment".into(),vec!["Risk indicator: successful SecurityResult for an unoffered None selector; no immediate extra data; desktop access not attempted or established".into()]);
                details.insert("Related vulnerability".into(),vec!["CVE-2006-2369 behavior association; actual product/version and installed-CVE applicability unverified".into()]);
                Ok((true, true))
            }
            1 => {
                let size = u32::from_be_bytes(session.exact(4)?.try_into().unwrap()) as usize;
                if size > 1024 {
                    return Err(Error::ByteLimit);
                }
                session.exact(size)?;
                details.insert("Enforcement assessment".into(),vec!["Unoffered None was explicitly rejected in this complete exchange; reason discarded; no general authentication or patch-state conclusion".into()]);
                Ok((false, true))
            }
            _ => Err(Error::InvalidResponse),
        }
    })();
    match result {
        Ok((accepted, complete)) => row(details, accepted, complete),
        Err(error) => {
            details.insert("Enforcement assessment".into(),vec![format!("Not assessed: {}; earlier capability inventory preserved; no desktop initialization sent",error.reason())]);
            row(details, false, false)
        }
    }
}
#[cfg(test)]
#[path = "native_vnc_enforcement_tests.rs"]
mod tests;
