// SPDX-License-Identifier: AGPL-3.0-only
//! IP ID sequence classification from independently supplied IP-header samples.
//!
//! Live probing that recovers IP Identification fields requires raw or
//! error-queue privileges that this module does not assume. When samples are
//! unavailable the check stays honestly unassessed. Fixture tests prove the
//! classifier. No packet forgery beyond ordinary TCP connect attempts.
#![allow(dead_code)] // Fixture-backed offline parsers; live path pending privileges/L2.
use crate::{native_wire::Endpoint, protocol_checks::ResultRow};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-ipidseq";
const TITLE: &str = "IP ID sequence probe";
const RECOMMENDATION: &str = "Treat IP ID classifications as coarse host advertisements and independently validate any security conclusions";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SequenceClass {
    Constant,
    Incremental,
    BrokenIncremental,
    RandomPositive,
    Unknown,
}

impl SequenceClass {
    fn label(self) -> &'static str {
        match self {
            Self::Constant => "constant",
            Self::Incremental => "incremental",
            Self::BrokenIncremental => "broken incremental",
            Self::RandomPositive => "random positive",
            Self::Unknown => "unknown",
        }
    }
}

/// Classify a short IP ID sample series (at least three values).
pub fn classify_ids(ids: &[u16]) -> SequenceClass {
    if ids.len() < 3 || ids.len() > 64 {
        return SequenceClass::Unknown;
    }
    if ids.windows(2).all(|w| w[0] == w[1]) {
        return SequenceClass::Constant;
    }
    let diffs: Vec<i32> = ids
        .windows(2)
        .map(|w| i32::from(w[1].wrapping_sub(w[0])))
        .collect();
    if diffs.iter().all(|d| (1..=10).contains(d)) {
        return SequenceClass::Incremental;
    }
    if diffs.iter().filter(|d| (1..=10).contains(*d)).count() * 2 >= diffs.len()
        && diffs.iter().any(|d| !(1..=10).contains(d))
    {
        return SequenceClass::BrokenIncremental;
    }
    let mean = diffs.iter().map(|d| i64::from(d.abs())).sum::<i64>() / diffs.len() as i64;
    if mean > 100 {
        SequenceClass::RandomPositive
    } else {
        SequenceClass::Unknown
    }
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "IP ID sequence was not assessed: {reason}. No raw IP forgery, idle scan or third-party bounce was attempted"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

pub fn observed(class: SequenceClass, sample_count: usize) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([
            ("Sequence class".into(), vec![class.label().into()]),
            ("Sample count".into(), vec![sample_count.to_string()]),
        ]),
        evidence: "Independent IP Identification samples were classified into constant, incremental, broken-incremental, random-positive or unknown. Classification is a coarse advertisement of IP-ID behaviour, not OS fingerprint proof, idle-scan capability or a vulnerability. Live recovery of IP IDs requires privileges this probe does not assume when samples are unavailable.".into(),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    _timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("the selected endpoint is not a unicast address")];
    }
    // Host-scoped and port-scoped alike: without raw/error-queue IP-ID capture
    // this check remains honest about missing privileges.
    vec![unassessed(
        "recovering IP Identification fields requires raw or error-queue privileges that are not available to this probe",
    )]
}

#[cfg(test)]
#[path = "native_ipidseq_tests.rs"]
mod tests;
