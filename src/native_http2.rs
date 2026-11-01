// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded HTTP/2 ALPN capability detection and transport classification.
//!
//! This module performs exactly one TLS handshake per call, offers `h2` and
//! `http/1.1`, records the selection and closes the socket without sending any
//! application bytes. HTTP/2 request framing (HPACK, streams, settings) and
//! HTTP/3 are not implemented, so an `h2` selection is reported as
//! `http2_capable_unassessed` rather than as a working HTTP/2 service.
//!
//! The scanner runs the probe only when extended checks are enabled; this
//! increment defines the bounded transport primitive and its classification
//! contract without any HTTP/2 request framing.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

pub const RULE_ID: &str = "native-http2-alpn";
const TITLE: &str = "HTTP/2 ALPN transport capability";
const ALPN_OFFERS: [&str; 2] = ["h2", "http/1.1"];
const MAX_TLS_HANDSHAKES: u32 = 1;

/// Application protocol actually selected by the peer's ALPN extension.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NegotiatedProtocol {
    H2,
    Http11,
    None,
}

impl NegotiatedProtocol {
    /// Map an ALPN selection to the bounded protocol set offered by this module.
    ///
    /// An unoffered selection is a protocol violation and is rejected instead of
    /// being coerced into a capability claim.
    pub fn from_alpn(protocol: Option<&str>) -> Result<Self, Error> {
        match protocol {
            Some("h2") => Ok(Self::H2),
            Some("http/1.1") => Ok(Self::Http11),
            None => Ok(Self::None),
            Some(_) => Err(Error::InvalidResponse),
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::H2 => "h2",
            Self::Http11 => "http/1.1",
            Self::None => "none",
        }
    }
}

/// How far this increment can classify an endpoint's transport.
///
/// `http1` means ALPN did not select `h2`; it does not assert that an HTTP/1.1
/// request was sent or answered. `http2_capable_unassessed` means the peer
/// selected `h2`; request framing was not exercised, so actual HTTP/2 service
/// behavior remains unknown.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportClass {
    Http1,
    Http2CapableUnassessed,
    Unassessed,
    NotApplicable,
}

impl TransportClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Http1 => "http1",
            Self::Http2CapableUnassessed => "http2_capable_unassessed",
            Self::Unassessed => "unassessed",
            Self::NotApplicable => "not_applicable",
        }
    }
}

/// Bounded observation from one capability probe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capability {
    pub transport: TransportClass,
    /// `None` when no TLS handshake completed, so no label was negotiated.
    pub negotiated: Option<NegotiatedProtocol>,
    pub connection_attempts: u32,
    pub tls_handshakes: u32,
    pub failure: Option<Error>,
}

impl Capability {
    fn unassessed(failure: Error) -> Self {
        Self {
            transport: TransportClass::Unassessed,
            negotiated: None,
            connection_attempts: 0,
            tls_handshakes: 0,
            failure: Some(failure),
        }
    }
}

/// Classify a completed ALPN selection without claiming request execution.
fn classify(negotiated: NegotiatedProtocol) -> TransportClass {
    match negotiated {
        NegotiatedProtocol::H2 => TransportClass::Http2CapableUnassessed,
        // No selection still means h2 was not chosen; no HTTP/1.1 framing is sent.
        NegotiatedProtocol::Http11 | NegotiatedProtocol::None => TransportClass::Http1,
    }
}

/// HTTP/1.1 bytes may only be written when ALPN did not select `h2`.
///
/// Unassessed transports are rejected as well: an unknown selection must never
/// fall back to HTTP/1.1 on a connection that may have negotiated `h2`.
pub fn http1_framing_permitted(transport: TransportClass) -> bool {
    matches!(
        transport,
        TransportClass::Http1 | TransportClass::NotApplicable
    )
}

/// Probe one pinned endpoint for HTTP/2 ALPN capability.
///
/// One connection attempt at most; no retries and no DNS resolution. Plaintext
/// endpoints are `not_applicable` because no `h2c` upgrade is guessed.
pub fn probe(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Capability {
    if !endpoint.is_unicast() {
        return Capability::unassessed(Error::Connection);
    }
    if !endpoint.tls {
        return Capability {
            transport: TransportClass::NotApplicable,
            negotiated: None,
            connection_attempts: 0,
            tls_handshakes: 0,
            failure: None,
        };
    }
    let deadline = crate::native_wire::deadline(timeout);
    if !active() {
        return Capability::unassessed(Error::Cancelled);
    }
    if Instant::now() >= deadline {
        return Capability::unassessed(Error::Deadline);
    }
    let budget = timeout
        .max(Duration::from_millis(1))
        .min(Duration::from_millis(500))
        .min(deadline.saturating_duration_since(Instant::now()));
    let mut capability = Capability {
        transport: TransportClass::Unassessed,
        negotiated: None,
        connection_attempts: 1,
        tls_handshakes: 0,
        failure: None,
    };
    let outcome = (|| {
        let socket = crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface)
            .map_err(|_| Error::Connection)?;
        let tls = crate::tls::TlsStream::wrap_socket_alpn_cancellable(
            socket,
            endpoint.host,
            &ALPN_OFFERS,
            deadline,
            &mut active,
        )
        .map_err(|_| Error::Connection)?;
        let selected = tls.negotiated_alpn().map_err(|_| Error::InvalidResponse)?;
        // `tls` is dropped here without writing application bytes.
        NegotiatedProtocol::from_alpn(selected.as_deref())
    })();
    match outcome {
        Ok(negotiated) => {
            capability.tls_handshakes = MAX_TLS_HANDSHAKES;
            capability.negotiated = Some(negotiated);
            capability.transport = classify(negotiated);
        }
        Err(error) => {
            // The TLS helper folds deadline and cancellation into its handshake
            // error, so re-check the cooperation signals to keep the outcome typed.
            capability.failure = Some(if !active() {
                Error::Cancelled
            } else if Instant::now() >= deadline {
                Error::Deadline
            } else {
                error
            });
        }
    }
    capability
}

/// Build the bounded `ResultRow` observation for one capability probe.
///
/// Evidence carries only the negotiated label and counters; no headers, bodies,
/// certificates or host names are included.
pub fn observation(capability: &Capability) -> ResultRow {
    let counters = [
        (
            "Connection attempts".to_owned(),
            vec![capability.connection_attempts.to_string()],
        ),
        (
            "Completed TLS handshakes".to_owned(),
            vec![capability.tls_handshakes.to_string()],
        ),
    ];
    if let Some(error) = capability.failure {
        let mut row = crate::native_wire::failed(RULE_ID, TITLE, error);
        row.evidence = format!(
            "{} Negotiated ALPN protocol: not observed. Connection attempts: {}. Completed TLS handshakes: {}. No HTTP/2 capability is claimed.",
            error.reason(),
            capability.connection_attempts,
            capability.tls_handshakes
        );
        row.details = BTreeMap::from([
            (
                "Transport classification".to_owned(),
                vec![TransportClass::Unassessed.as_str().to_owned()],
            ),
            counters[0].clone(),
            counters[1].clone(),
        ]);
        row.details.insert(
            "HTTP/1.1 framing permitted on this socket".to_owned(),
            vec![http1_framing_permitted(capability.transport).to_string()],
        );
        return row;
    }
    if capability.transport == TransportClass::NotApplicable {
        let mut row = ResultRow {
            id: RULE_ID.into(),
            title: TITLE.into(),
            status: "not_assessed".into(),
            severity: "info".into(),
            evidence: "Not applicable: plaintext endpoint. Negotiated ALPN protocol: not observed. Connection attempts: 0. Completed TLS handshakes: 0. No h2c upgrade or application bytes were attempted.".into(),
            recommendation: "Probe HTTPS endpoints to determine ALPN transport selection".into(),
            details: BTreeMap::from([
                (
                    "Transport classification".to_owned(),
                    vec![TransportClass::NotApplicable.as_str().to_owned()],
                ),
                counters[0].clone(),
                counters[1].clone(),
            ]),
        };
        row.details.insert(
            "HTTP/1.1 framing permitted on this socket".to_owned(),
            vec![http1_framing_permitted(capability.transport).to_string()],
        );
        return row;
    }
    let negotiated = capability.negotiated.unwrap_or(NegotiatedProtocol::None);
    let evidence = match capability.transport {
        TransportClass::Http2CapableUnassessed => format!(
            "Negotiated ALPN protocol: {}. Connection attempts: {}. Completed TLS handshakes: {}. HTTP/2 request framing was not exercised, so actual HTTP/2 service behavior is unassessed; no application bytes were sent.",
            negotiated.label(),
            capability.connection_attempts,
            capability.tls_handshakes
        ),
        _ => format!(
            "Negotiated ALPN protocol: {}. Connection attempts: {}. Completed TLS handshakes: {}. h2 was not selected and no HTTP/1.1 request was sent by this probe.",
            negotiated.label(),
            capability.connection_attempts,
            capability.tls_handshakes
        ),
    };
    let mut row = ResultRow {
        id: RULE_ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence,
        recommendation: match capability.transport {
            TransportClass::Http2CapableUnassessed => {
                "Confirm HTTP/2 support with a bounded request-capable client before relying on it"
            }
            _ => "Verify HTTP/2 support with a dedicated client if the service requires it",
        }
        .into(),
        details: BTreeMap::from([
            (
                "Negotiated protocol".to_owned(),
                vec![negotiated.label().to_owned()],
            ),
            (
                "Transport classification".to_owned(),
                vec![capability.transport.as_str().to_owned()],
            ),
            counters[0].clone(),
            counters[1].clone(),
        ]),
    };
    row.details.insert(
        "HTTP/1.1 framing permitted on this socket".to_owned(),
        vec![http1_framing_permitted(capability.transport).to_string()],
    );
    row
}

#[cfg(test)]
#[path = "native_http2_tests.rs"]
mod tests;
