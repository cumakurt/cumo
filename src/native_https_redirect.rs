// SPDX-License-Identifier: AGPL-3.0-only
//! Same-endpoint redirect advertisements with a separate pinned TLS handshake.
use crate::{
    native_wire::{Endpoint, Session},
    protocol_checks::ResultRow,
    targets::Target,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
fn same_endpoint(endpoint: Endpoint<'_>, status: u16, location: &str) -> bool {
    if !matches!(status, 301 | 302 | 303 | 307 | 308) {
        return false;
    }
    let Ok(target) = Target::parse(location) else {
        return false;
    };
    target.scheme.as_deref() == Some("https")
        && target.port.unwrap_or(443) == endpoint.address.port()
        && (target.host.eq_ignore_ascii_case(endpoint.host)
            || target.host == endpoint.address.ip().to_string())
}
pub fn assess(
    endpoint: Endpoint<'_>,
    status: u16,
    location: &str,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Option<ResultRow> {
    if endpoint.tls || !same_endpoint(endpoint, status, location) {
        return None;
    }
    let mut details = BTreeMap::from([(
        "Redirect advertisement".into(),
        vec![format!(
            "HTTP {status} advertises HTTPS on the same selected host and TCP port"
        )],
    )]);
    let tls_deadline = deadline.min(Instant::now() + Duration::from_millis(650));
    let secure = Endpoint {
        tls: true,
        ..endpoint
    };
    let assessment=match Session::connect(secure,tls_deadline,active){
        Ok(_)=>"Completed a separate TLS handshake on the original pinned endpoint; no HTTP request sent over it".into(),
        Err(error)=>format!("TLS not assessed: {}; the redirect alone does not prove TLS availability",error.reason()),
    };
    details.insert("Pinned TLS assessment".into(), vec![assessment]);
    Some(ResultRow{id:"native-https-redirect".into(),title:"Same-port HTTPS redirect and TLS assessment".into(),status:"observed".into(),severity:"info".into(),details,evidence:"A validated plaintext HTTP redirect advertises HTTPS on the same selected host or already pinned IP and the same TCP port. A separate cancellable TLS handshake uses only that original pinned endpoint and shares the HTTP batch deadline, with an additional cap of 650 ms. Returned paths, queries and URLs are discarded; no redirect is followed, no name resolved and no returned target contacted. TLS completion is reported separately from the redirect advertisement and does not evaluate certificate trust, application behavior, policy enforcement, OS or CVE exposure. Existing service identity is preserved".into(),recommendation:"Review redirect behavior and independently validate intended TLS application, certificate trust and access policy".into()})
}
#[cfg(test)]
#[path = "native_https_redirect_tests.rs"]
mod tests;
