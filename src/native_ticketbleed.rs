// SPDX-License-Identifier: AGPL-3.0-only
//! Ticketbleed (CVE-2016-9244) is deferred: the verified reference workflow
//! needs a server-issued session ticket from a completed handshake, which this
//! bounded one-handshake/no-key contract cannot obtain. No probe is sent.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::time::Duration;

const EVIDENCE: &str = "Deferred by design. The verified Ticketbleed workflow (filippo.io/Ticketbleed, RFC 5077) needs a server-issued Session Ticket from one completed handshake, then a second ClientHello that replays that ticket with a 16-byte Session ID so a vulnerable F5 stack echoes a 32-byte, zero/uninitialized-padded Session ID. Obtaining an accepted ticket requires completing the handshake with key exchange, ChangeCipherSpec and Finished, and the ticket is only accepted if genuine. The current bounded one-handshake adapter cannot obtain that ticket, so no verified trigger exists. No connection, record, ticket or session identifier was sent or retained. This row is not evidence of absence or presence of CVE-2016-9244.";

const RECOMMENDATION: &str = "Assess Ticketbleed with a maintained scanner or the vendor-provided test; this tool intentionally performs no Ticketbleed probe.";

/// The deferral row is produced without opening a transport. Scope rejection
/// keeps the shared adapter contract: non-unicast peers and non-TLS endpoints
/// are never reported as assessed.
pub fn run(
    endpoint: Endpoint<'_>,
    _timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    if !active() {
        return Err(Error::Cancelled);
    }
    Ok(ResultRow {
        id: "native-tls-ticketbleed".into(),
        title: "Ticketbleed (CVE-2016-9244) not assessed".into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details: Default::default(),
    })
}

#[cfg(test)]
#[path = "native_ticketbleed_tests.rs"]
mod tests;
