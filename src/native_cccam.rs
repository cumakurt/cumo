// SPDX-License-Identifier: AGPL-3.0-only
//! Two independent passive CCcam greeting screens; no identity or version is proved.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-cccam-version";
const TITLE: &str = "CCcam two-connection greeting heuristic";
const GREETING_LENGTH: usize = 16;
const IDLE_WINDOW: Duration = Duration::from_millis(20);

// 0.95 chi-square critical values for the selected reference entropy screen.
const CHI2_2BIT: f64 = 7.814_727_903_251_174;
const CHI2_4BIT: f64 = 24.995_790_139_728_63;
const CHI2_BYTE: f64 = 293.247_835_080_700_1;

const SCOPE: &str = "At most two independent passive TCP connections to the same pinned selected unicast endpoint share one original cancellable deadline. Each connection must yield exactly 16 greeting bytes followed by a 20 ms quiet or EOF window, and each sample must pass the selected chi-square screen for 2-, 4- and 8-bit groupings. A failed first trial stops before the second; two equal greetings are rejected. No client byte or credential is sent and raw greetings are never retained. Two distinct random-looking greetings remain a low-confidence service heuristic: an unrelated random challenge protocol or a spoofing peer can match, and a genuine service can fail the screen. The match does not prove CCcam installation, product identity, version, card-sharing activity, authentication policy or vulnerability. No login, command, file, smart-card operation, returned peer or further connection occurs";
const RECOMMENDATION: &str = "Restrict CCcam reachability where card sharing is not intended and validate service identity through an authorized inventory";

fn bit(bytes: &[u8], index: usize) -> usize {
    usize::from((bytes[index / 8] >> (7 - index % 8)) & 1)
}

/// Mirrors the reference `splitbits` helper: groups are aligned from the first
/// bit and the final group is omitted rather than emitted short.
fn groups(bytes: &[u8], width: usize) -> Vec<usize> {
    let total = bytes.len() * 8;
    if width == 0 || total <= width {
        return Vec::new();
    }
    let mut values = Vec::new();
    let mut start = 0;
    while start < total - width {
        let mut value = 0;
        for index in start..start + width {
            value = (value << 1) | bit(bytes, index);
        }
        values.push(value);
        start += width;
    }
    values
}

/// Chi-square statistic over the observed categories only, matching the
/// reference implementation's treatment of unobserved categories.
fn chi_square(values: &[usize], categories: usize) -> f64 {
    let mut counts = [0u32; 256];
    for &value in values {
        counts[value] += 1;
    }
    let expected = values.len() as f64 / categories as f64;
    counts
        .iter()
        .filter(|count| **count > 0)
        .map(|count| {
            let delta = f64::from(*count) - expected;
            delta * delta / expected
        })
        .sum()
}

fn looks_random(bytes: &[u8]) -> bool {
    if bytes.len() != GREETING_LENGTH {
        return false;
    }
    let byte_values: Vec<usize> = bytes.iter().map(|byte| usize::from(*byte)).collect();
    chi_square(&groups(bytes, 2), 4) <= CHI2_2BIT
        && chi_square(&groups(bytes, 4), 16) <= CHI2_4BIT
        && chi_square(&byte_values, 256) <= CHI2_BYTE
}

fn greeting(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let bytes = session.exact(GREETING_LENGTH)?;
    // The service emits one 16-byte greeting; immediate trailing data indicates
    // a different protocol or an ambiguous advertisement.
    session.expect_quiet(IDLE_WINDOW)?;
    Ok(bytes)
}

fn unassessed(reason: &str) -> Vec<ResultRow> {
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!("{SCOPE} Assessment: {reason}"),
        recommendation: RECOMMENDATION.into(),
    }]
}

fn observed() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([
            (
                "Greeting framing".into(),
                vec![format!(
                    "Two independent connections each yielded exactly {GREETING_LENGTH} greeting bytes followed by a 20 ms quiet or EOF window; raw bytes not retained"
                )],
            ),
            (
                "Randomness screening".into(),
                vec![
                    "Both samples passed the selected chi-square screen for 2-, 4- and 8-bit groupings and differed between connections; this is not a proof of cryptographic randomness"
                        .into(),
                ],
            ),
            (
                "Service identity".into(),
                vec![
                    "Low-confidence match for the two-trial CCcam greeting heuristic only; unrelated random challenge protocols can match. No product or version string is advertised and none is claimed"
                        .into(),
                ],
            ),
        ]),
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return unassessed(
            "Non-unicast or TLS endpoint rejected before transport; no connection was attempted",
        );
    }
    // Both trials retain the original deadline. Closing the first session
    // before opening the second makes the samples independent connections.
    let deadline = crate::native_wire::deadline(timeout);
    let outcome = (|| {
        let first = {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            greeting(&mut session)?
        };
        if !looks_random(&first) {
            return Ok(unassessed(
                "The first 16-byte greeting did not pass the random-looking screen; no second connection was attempted",
            ));
        }
        let second = {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            greeting(&mut session)?
        };
        if !looks_random(&second) {
            return Ok(unassessed(
                "The second greeting failed the randomness screen; the first trial alone does not satisfy the heuristic",
            ));
        }
        if first == second {
            return Ok(unassessed(
                "The two connections returned identical greetings; a constant response fails the two-trial heuristic",
            ));
        }
        Ok(vec![observed()])
    })();
    match outcome {
        Ok(rows) => rows,
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => unassessed(error.reason()),
    }
}

#[cfg(test)]
#[path = "native_cccam_tests.rs"]
mod tests;
