// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded TCP connect timing samples for quadratic congestion observation.
//!
//! Collects a small series of connect/refusal latencies to the selected peer.
//! Classification uses only local timing ratios; no raw packets, no flood and
//! no credential guessing. Host-scoped endpoints (port 0) stay unassessed.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const ID: &str = "native-qscan";
const TITLE: &str = "Quadratic scan timing";
const SAMPLES: usize = 5;
const RECOMMENDATION: &str = "Timing ratios are coarse local observations only; independently validate any congestion or filtering conclusions";

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "Quadratic scan timing was not assessed: {reason}. No flood, raw packet series or credential guessing was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

/// Classify millisecond samples. A rising ratio above 2.5 across the series is
/// reported as a congestion-shaped timing advertisement.
pub fn classify_timings(ms: &[f64]) -> ResultRow {
    if ms.len() < 3 || ms.len() > 16 {
        return unassessed("fewer than three timing samples were available");
    }
    if ms
        .iter()
        .any(|v| !v.is_finite() || !(0.0..60_000.0).contains(v))
    {
        return unassessed("timing samples were non-finite or out of bounds");
    }
    let first = ms[0].max(0.001);
    let last = *ms.last().unwrap();
    let ratio = last / first;
    let values: Vec<String> = ms.iter().map(|v| format!("{v:.3}")).collect();
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([
            ("Connect timing milliseconds".into(), values),
            ("Last-to-first ratio".into(), vec![format!("{ratio:.3}")]),
            (
                "Congestion-shaped timing".into(),
                vec![if ratio >= 2.5 { "yes" } else { "no" }.into()],
            ),
        ]),
        evidence: "At most five short TCP connect attempts to the selected unicast peer measured local connect/refusal latency. Ratios are coarse local observations under the current host load and path, not proof of intentional quadratic backoff, a middlebox product or a vulnerability. No flood, raw series or credential was used.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn sample(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<f64>, &'static str> {
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        if !active() {
            return Err("cancelled");
        }
        let budget = timeout
            .min(Duration::from_millis(200))
            .max(Duration::from_millis(5));
        let started = Instant::now();
        let _ = crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface);
        samples.push(started.elapsed().as_secs_f64() * 1000.0);
    }
    Ok(samples)
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls {
        return vec![unassessed("TLS endpoints are outside this timing probe")];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    if endpoint.address.port() == 0 {
        return vec![unassessed(
            "host-scoped endpoint has port 0; quadratic timing requires a selected TCP peer",
        )];
    }
    match sample(endpoint, timeout, active) {
        Ok(ms) => vec![classify_timings(&ms)],
        Err("cancelled") => Vec::new(),
        Err(reason) => vec![unassessed(reason)],
    }
}

#[cfg(test)]
#[path = "native_qscan_tests.rs"]
mod tests;
