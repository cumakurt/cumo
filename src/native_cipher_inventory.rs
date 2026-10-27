// SPDX-License-Identifier: AGPL-3.0-only
//! Credential-free per-suite handshakes over the pinned selected TLS endpoint.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
    tls::{CipherProfile, TlsStream},
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
fn version_name(version: u16) -> &'static str {
    match version {
        0x0301 => "TLSv1",
        0x0302 => "TLSv1.1",
        0x0303 => "TLSv1.2",
        0x0304 => "TLSv1.3",
        _ => "unsupported",
    }
}
fn enumerate(
    endpoint: Endpoint<'_>,
    deadline: Instant,
    profiles: &[CipherProfile],
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut accepted = BTreeMap::<u16, Vec<String>>::new();
    let mut attempted = 0usize;
    let mut failed = 0usize;
    let mut stopped = "candidate universe exhausted";
    for profile in profiles {
        if !active() {
            stopped = "cancelled";
            break;
        }
        if Instant::now() >= deadline {
            stopped = "deadline expired";
            break;
        }
        let until = (Instant::now() + Duration::from_millis(300)).min(deadline);
        attempted += 1;
        let result = (|| {
            let budget = until.checked_duration_since(Instant::now())?;
            let socket =
                crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface)
                    .ok()?;
            let selection = if profile.version == 0x0304 {
                profile.name.clone()
            } else {
                format!("{}:@SECLEVEL=0", profile.name)
            };
            let tls = TlsStream::wrap_socket_profile_cancellable(
                socket,
                endpoint.host,
                profile.version,
                &selection,
                until,
                &mut *active,
            )
            .ok()?;
            let (version, cipher) = tls.description();
            if version != version_name(profile.version) || cipher != profile.name {
                return None;
            }
            Some(cipher)
        })();
        if let Some(cipher) = result {
            accepted.entry(profile.version).or_default().push(cipher);
        } else {
            failed += 1;
        }
    }
    let positive = accepted.values().map(Vec::len).sum::<usize>();
    let weak = accepted.iter().any(|(version, ciphers)| {
        *version < 0x0303 && !ciphers.is_empty()
            || ciphers.iter().any(|name| {
                name.contains("NULL")
                    || name.contains("RC4")
                    || name.contains("DES")
                    || name.starts_with("EXP-")
            })
    });
    let mut details=BTreeMap::from([
        ("Candidate coverage".into(),vec![format!("attempted={attempted}; candidates={}; completed_handshakes={positive}; inconclusive_handshakes={failed}; stop={stopped}",profiles.len())]),
        ("Enumeration universe".into(),vec!["All deduplicated cipher/version pairs available from the installed OpenSSL provider with ALL:eNULL and diagnostic security level 0; TLS 1.0, 1.1, 1.2 and 1.3. SSLv2/SSLv3 and unavailable provider algorithms are explicitly outside this local universe".into()]),
    ]);
    for (version, ciphers) in accepted {
        for (page, chunk) in ciphers.chunks(128).enumerate() {
            details.insert(
                format!(
                    "Accepted {} suites page {}",
                    version_name(version),
                    page + 1
                ),
                chunk.to_vec(),
            );
        }
    }
    ResultRow { id:"native-ssl-enum-ciphers".into(),title:"TLS cipher-suite enumeration".into(),
        status:if weak {"risk_indicator"} else if positive>0 {"observed"} else {"not_assessed"}.into(),
        severity:if weak {"medium"} else {"info"}.into(),details,
        evidence:"Each candidate uses a fresh selected-address/interface-pinned connection, exact TLS version and single cipher offer, under one cancellable absolute deadline. Only completed handshakes whose selected version and cipher exactly match the offer establish acceptance. Incomplete handshakes remain inconclusive: no negative support or secure-policy claim is derived. Provider-unavailable suites, PSK/SRP/client-certificate credentials, certificate trust, compression, exhaustive remote algorithm universes and CVE applicability are not established. No application data is sent".into(),
        recommendation:"Disable accepted obsolete protocol/cipher profiles after compatibility review; assess trust and provider-unavailable algorithms independently".into() }
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !endpoint.is_unicast() {
        return vec![crate::native_wire::failed(
            "native-ssl-enum-ciphers",
            "TLS cipher-suite enumeration",
            Error::InvalidResponse,
        )];
    }
    let deadline = crate::native_wire::deadline(timeout);
    match crate::tls::cipher_profiles() {
        Ok(profiles) => vec![enumerate(endpoint, deadline, &profiles, active)],
        Err(_) => vec![crate::native_wire::failed(
            "native-ssl-enum-ciphers",
            "TLS cipher-suite enumeration",
            Error::Crypto,
        )],
    }
}
#[cfg(test)]
#[path = "native_cipher_inventory_tests.rs"]
mod tests;
