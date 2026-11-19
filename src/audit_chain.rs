// SPDX-License-Identifier: AGPL-3.0-only
//! Append-only, hash-chained audit records for outbound requests.
//!
//! The audit plan (Section 8.1, E-07/ET-05/ET-06) requires a record of every
//! outbound request that is tamper-evident and can answer "were any requests
//! sent outside the authorized scope?" without trusting a mutable log file.
//!
//! This module provides the *chain primitive* only: deterministic encoding,
//! linked hashing and verification. It performs no I/O, reads no clock and
//! holds no global state, so it is safe to call from any request path once
//! wired. Wiring the request sites is a separate, reviewed change; until then
//! the capability is reported as absent rather than simulated.
//!
//! Wiring status: the request sites do not append to this chain yet. That is a
//! separate reviewed change because it adds I/O and a shared sink to every
//! outbound request path. Until then `scripts/audit/audit_log_verify.py` reports
//! the capability as UNAVAILABLE (exit 2) rather than claiming a pass.
//!
//! `#![allow(dead_code)]` is scoped to this module and justified by that gap: the
//! tests exercise every function, but production has no caller yet. Remove the
//! allow when the first request site starts appending.
#![allow(dead_code)]
//!
//! Design:
//! * Each record stores a canonical payload and the hash of
//!   `previous_hash || canonical_payload`.
//! * The hash is SHA-256 rendered as lowercase hex.
//! * The canonical payload is produced from a fixed field order, not from a
//!   generic map, so two encoders cannot disagree about ordering.

use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// One outbound request decision, in the fixed order the chain hashes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestRecord {
    /// Unix seconds. Callers supply this; the chain never reads a clock.
    pub at: u64,
    /// Workspace-visible scan identity.
    pub scan_id: String,
    /// Module or subsystem that decided to send the request.
    pub module_id: String,
    pub method: String,
    /// Scheme, host and port that were actually contacted.
    pub origin: String,
    /// Request target after the scope gate, query values redacted by the caller.
    pub path: String,
    /// `allowed`, `denied` or `blocked`.
    pub scope_decision: String,
    /// Wire status of the response, or 0 when no response was obtained.
    pub status: u16,
    /// Response body length in bytes, or 0.
    pub bytes: u64,
}

/// A record plus the hash that binds it to its predecessor.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainedRecord {
    pub record: RequestRecord,
    /// Hash of the preceding record; empty for the first record.
    pub previous: String,
    /// `sha256(previous || canonical(record))`.
    pub hash: String,
}

/// Bounded field lengths keep one record from dominating the log.
pub const MAX_FIELD: usize = 2048;
/// Maximum records accepted by a single verification pass.
pub const MAX_RECORDS: usize = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainError {
    FieldTooLong,
    NonCanonicalField,
    BadDecision,
    BadMethod,
    TooManyRecords,
    BrokenLink(usize),
    BadHash(usize),
    PayloadMismatch(usize),
}

impl ChainError {
    pub fn label(self) -> String {
        match self {
            Self::FieldTooLong => "a field exceeds the 2048-byte record limit".into(),
            Self::NonCanonicalField => "a field contains a control character".into(),
            Self::BadDecision => "scope_decision must be allowed, denied or blocked".into(),
            Self::BadMethod => "method must be an uppercase HTTP token".into(),
            Self::TooManyRecords => format!("more than {MAX_RECORDS} records"),
            Self::BrokenLink(index) => format!("record {index} does not link to its predecessor"),
            Self::BadHash(index) => format!("record {index} hash does not match its content"),
            Self::PayloadMismatch(index) => format!("record {index} failed field validation"),
        }
    }
}

fn field_ok(value: &str) -> bool {
    !value.chars().any(char::is_control) && !value.contains('\u{0}')
}

/// Canonical, unambiguous encoding. Length prefixes prevent field-boundary
/// confusion (so `a|b` cannot collide with `a` + `b` in another split).
fn canonical(record: &RequestRecord) -> String {
    let mut out = String::with_capacity(256);
    let mut push = |name: &str, value: &str| {
        let _ = write!(out, "{name}={}:{};", value.len(), value);
    };
    push("at", &record.at.to_string());
    push("scan", &record.scan_id);
    push("module", &record.module_id);
    push("method", &record.method);
    push("origin", &record.origin);
    push("path", &record.path);
    push("scope", &record.scope_decision);
    push("status", &record.status.to_string());
    push("bytes", &record.bytes.to_string());
    out
}

/// Validate one record before it can enter the chain.
pub fn validate(record: &RequestRecord) -> Result<(), ChainError> {
    for value in [
        &record.scan_id,
        &record.module_id,
        &record.method,
        &record.origin,
        &record.path,
        &record.scope_decision,
    ] {
        if value.len() > MAX_FIELD {
            return Err(ChainError::FieldTooLong);
        }
        if !field_ok(value) {
            return Err(ChainError::NonCanonicalField);
        }
    }
    if !matches!(
        record.scope_decision.as_str(),
        "allowed" | "denied" | "blocked"
    ) {
        return Err(ChainError::BadDecision);
    }
    if record.method.is_empty()
        || record.method.len() > 32
        || !record
            .method
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b == b'-')
    {
        return Err(ChainError::BadMethod);
    }
    Ok(())
}

fn digest(previous: &str, payload: &str) -> String {
    let mut seed = Vec::with_capacity(previous.len() + payload.len());
    seed.extend_from_slice(previous.as_bytes());
    seed.extend_from_slice(payload.as_bytes());
    let bytes = crate::digest::sha256(&seed);
    let mut out = String::with_capacity(64);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Append one record, linking it to `previous` (the last hash, or "").
pub fn append(previous: &str, record: RequestRecord) -> Result<ChainedRecord, ChainError> {
    validate(&record)?;
    let payload = canonical(&record);
    let hash = digest(previous, &payload);
    Ok(ChainedRecord {
        record,
        previous: previous.to_owned(),
        hash,
    })
}

/// Verify structural integrity only (links and hashes), not field semantics.
///
/// Returns `Ok(())` when every link and hash matches, so a caller can prove the
/// log was not edited after the fact. Field semantics are re-checked too, since
/// a tampered record must not pass merely because its hash was recomputed by an
/// attacker who also rewrote every later hash — the plan's threat model treats
/// a full rewrite as detectable only with an external anchor, which this
/// primitive deliberately does not claim.
pub fn verify(records: &[ChainedRecord]) -> Result<(), ChainError> {
    if records.len() > MAX_RECORDS {
        return Err(ChainError::TooManyRecords);
    }
    let mut previous = String::new();
    for (index, entry) in records.iter().enumerate() {
        validate(&entry.record).map_err(|_| ChainError::PayloadMismatch(index))?;
        if entry.previous != previous {
            return Err(ChainError::BrokenLink(index));
        }
        let expected = digest(&previous, &canonical(&entry.record));
        if entry.hash != expected {
            return Err(ChainError::BadHash(index));
        }
        previous = entry.hash.clone();
    }
    Ok(())
}

/// Count records whose scope decision is not `allowed`.
pub fn out_of_scope(records: &[ChainedRecord]) -> Vec<usize> {
    records
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.record.scope_decision != "allowed")
        .map(|(index, _)| index)
        .collect()
}

/// Encode the chain as newline-delimited JSON, the format the audit verifier
/// script reads.
pub fn to_jsonl(records: &[ChainedRecord]) -> String {
    let mut out = String::new();
    for entry in records {
        if let Ok(line) = serde_json::to_string(entry) {
            out.push_str(&line);
            out.push('\n');
        }
    }
    out
}

/// Parse newline-delimited JSON produced by [`to_jsonl`].
pub fn from_jsonl(text: &str) -> Result<Vec<ChainedRecord>, String> {
    let mut records = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let entry: ChainedRecord =
            serde_json::from_str(line).map_err(|e| format!("line {}: {e}", index + 1))?;
        records.push(entry);
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record(path: &str, decision: &str) -> RequestRecord {
        RequestRecord {
            at: 1_700_000_000,
            scan_id: "scan-1".into(),
            module_id: "web_scanner".into(),
            method: "GET".into(),
            origin: "http://127.0.0.1:8080".into(),
            path: path.into(),
            scope_decision: decision.into(),
            status: 200,
            bytes: 42,
        }
    }

    fn chain(len: usize) -> Vec<ChainedRecord> {
        let mut out: Vec<ChainedRecord> = Vec::new();
        for index in 0..len {
            let previous = out.last().map(|e| e.hash.clone()).unwrap_or_default();
            out.push(append(&previous, record(&format!("/p{index}"), "allowed")).unwrap());
        }
        out
    }

    #[test]
    fn appended_records_form_a_verifiable_chain() {
        let records = chain(8);
        assert!(verify(&records).is_ok());
        assert!(records[0].previous.is_empty());
        assert!(records.windows(2).all(|w| w[0].hash == w[1].previous));
        assert_eq!(records[0].hash.len(), 64);
        assert!(
            records
                .iter()
                .all(|e| out_of_scope(std::slice::from_ref(e)).is_empty())
        );
    }

    #[test]
    fn editing_a_payload_is_detected() {
        let mut records = chain(5);
        records[2].record.path = "/tampered".into();
        assert_eq!(verify(&records), Err(ChainError::BadHash(2)));
    }

    #[test]
    fn recomputing_one_hash_breaks_the_next_link() {
        let mut records = chain(5);
        // An attacker who edits record 1 *and* recomputes record 1's own hash still
        // cannot fix the link held by record 2 without rewriting the rest of the log.
        records[1].record.path = "/rewritten".into();
        let payload = canonical(&records[1].record);
        records[1].hash = digest(&records[1].previous, &payload);
        assert_eq!(verify(&records), Err(ChainError::BrokenLink(2)));
    }

    #[test]
    fn deleting_a_middle_record_is_detected() {
        let mut records = chain(6);
        records.remove(3);
        assert!(matches!(verify(&records), Err(ChainError::BrokenLink(3))));
    }

    #[test]
    fn reordering_records_is_detected() {
        let mut records = chain(4);
        records.swap(1, 2);
        assert!(matches!(verify(&records), Err(ChainError::BrokenLink(1))));
    }

    #[test]
    fn invalid_records_are_rejected_before_they_enter_the_chain() {
        assert_eq!(
            append("", record("/x", "maybe")).unwrap_err(),
            ChainError::BadDecision
        );
        let mut lower = record("/x", "allowed");
        lower.method = "get".into();
        assert_eq!(append("", lower).unwrap_err(), ChainError::BadMethod);
        let mut control = record("/x", "allowed");
        control.path = "/a\u{0}b".into();
        assert_eq!(
            append("", control).unwrap_err(),
            ChainError::NonCanonicalField
        );
        let mut huge = record("/x", "allowed");
        huge.path = "a".repeat(MAX_FIELD + 1);
        assert_eq!(append("", huge).unwrap_err(), ChainError::FieldTooLong);
    }

    #[test]
    fn same_payload_in_a_different_chain_position_hashes_differently() {
        let first = append("", record("/same", "allowed")).unwrap();
        let other = chain(1)[0].hash.clone();
        let second = append(&other, record("/same", "allowed")).unwrap();
        assert_ne!(first.hash, second.hash);
    }

    #[test]
    fn jsonl_round_trips_and_preserves_verification() {
        let records = chain(3);
        let text = to_jsonl(&records);
        assert_eq!(text.lines().count(), 3);
        let parsed = from_jsonl(&text).unwrap();
        assert_eq!(parsed, records);
        assert!(verify(&parsed).is_ok());
        assert!(from_jsonl("not json").is_err());
    }

    #[test]
    fn out_of_scope_records_are_reported_with_their_positions() {
        let mut out: Vec<ChainedRecord> = Vec::new();
        for (index, decision) in ["allowed", "denied", "allowed", "blocked"]
            .iter()
            .enumerate()
        {
            let previous = out.last().map(|e| e.hash.clone()).unwrap_or_default();
            out.push(append(&previous, record(&format!("/p{index}"), decision)).unwrap());
        }
        assert!(verify(&out).is_ok());
        assert_eq!(out_of_scope(&out), vec![1, 3]);
    }
}
