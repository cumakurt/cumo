// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only QIDO-RS study metadata classification; identifiers and PHI are discarded.
//!
//! Wire profile: DICOM PS3.18 Section 10.6 (QIDO-RS search transaction) and
//! Annex F (DICOM JSON Model). The request is a GET without a payload and the
//! response must be a top-level JSON array of 8-hex-digit tag objects.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

const ID: &str = "native-dicom-web-enum";
const TITLE: &str = "DICOMweb QIDO-RS study metadata exposure";
const SAMPLE_LIMIT: usize = 20;
const REQUEST_LIMIT: usize = SAMPLE_LIMIT + 1;
/// Candidate roots from the reference workflow, ordered by common deployment.
const ROOTS: [&str; 5] = [
    "/dicom-web",
    "/dicomweb",
    "/dcm4chee-arc/aets/DCM4CHEE/rs",
    "/pacs/rs",
    "",
];
/// Native HTTP helpers cap a selected resource body at 32768 bytes.
const BODY_LIMIT: usize = 32768;

const EVIDENCE: &str = "At most five bounded GET requests, each without a payload, to candidate DICOMweb roots on the selected pinned web endpoint, requesting the QIDO-RS /studies resource with limit=21 and accepting a DICOM JSON study array. Discovery stops at the first complete DICOM JSON response. HTTP 401/403 is reported separately, and a success must parse as a top-level array of attribute objects keyed by 8-hex-digit tags. Only study-object counts, attribute counts, attribute-presence flags and validated modality codes are retained; patient names, identifiers, UIDs, dates, descriptions, response bodies, headers and cookies are discarded. No WADO-RS retrieval, STOW-RS POST or OPTIONS write probe, C-FIND, authentication, credential, redirect follow-up, crawler or returned-target request is used. An open QIDO-RS response is a configuration observation for the selected root only; intended public access, authorization policy, actual PHI content, archive identity and a vulnerability are not established";

const RECOMMENDATION: &str =
    "Confirm whether unauthenticated QIDO-RS search is intended, and restrict it where it is not";

/// Counts and type indicators only; every attribute value is discarded.
#[derive(Default)]
struct QidoSummary {
    objects: usize,
    attributes: usize,
    patient_name: bool,
    patient_id: bool,
    study_date: bool,
    study_description: bool,
    modalities_in_study: bool,
    series_count: bool,
    modalities: BTreeSet<String>,
    truncated: bool,
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: reason.into(),
        recommendation: RECOMMENDATION.into(),
        details: Default::default(),
    }
}

fn is_tag(key: &str) -> bool {
    key.len() == 8 && key.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// Validate a CS modality token without retaining any free text.
fn modality_token(value: &str) -> bool {
    (1..=16).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b' ' || byte == b'_'
        })
}

fn modalities(value: &Value) -> BTreeSet<String> {
    let mut tokens = BTreeSet::new();
    let Some(values) = value.get("Value").and_then(Value::as_array) else {
        return tokens;
    };
    for item in values.iter().take(16) {
        let Some(text) = item.as_str() else {
            continue;
        };
        for token in text.split('\\') {
            let token = token.trim();
            if modality_token(token) && tokens.len() < 16 {
                tokens.insert(token.into());
            }
        }
    }
    tokens
}

/// Require the DICOM JSON study-array shape and retain only aggregate facts.
fn summarize(mime: Option<&str>, body: &[u8]) -> Option<QidoSummary> {
    if body.is_empty() || body.len() > BODY_LIMIT {
        return None;
    }
    let json_like = mime.is_some_and(|value| {
        value
            .split(';')
            .next()
            .is_some_and(|media| media.trim().to_ascii_lowercase().contains("json"))
    }) || body
        .iter()
        .copied()
        .find(|byte| !byte.is_ascii_whitespace())
        == Some(b'[');
    if !json_like {
        return None;
    }
    let parsed: Value = serde_json::from_slice(body).ok()?;
    let studies = parsed.as_array()?;
    // A server may ignore limit; only the first bounded page is inspected.
    let mut summary = QidoSummary {
        truncated: studies.len() > SAMPLE_LIMIT,
        ..Default::default()
    };
    for study in studies.iter().take(SAMPLE_LIMIT) {
        let object = study.as_object()?;
        if object.is_empty() || !object.keys().all(|key| is_tag(key)) {
            return None;
        }
        summary.objects += 1;
        summary.attributes += object.len();
        summary.patient_name |= object.contains_key("00100010");
        summary.patient_id |= object.contains_key("00100020");
        summary.study_date |= object.contains_key("00080020");
        summary.study_description |= object.contains_key("00081030");
        summary.modalities_in_study |= object.contains_key("00080061");
        summary.series_count |= object.contains_key("00201206");
        if let Some(value) = object.get("00080061") {
            summary.modalities.extend(modalities(value));
        }
    }
    Some(summary)
}

fn presence(label: &str, present: bool) -> String {
    format!("{label} {}", if present { "present" } else { "absent" })
}

fn observed(
    root: &str,
    path: &str,
    response_mime: Option<&str>,
    body_length: usize,
    summary: &QidoSummary,
    attempts: usize,
    endpoint: Endpoint<'_>,
) -> ResultRow {
    let identifiers = summary.patient_name || summary.patient_id;
    let (status, severity) = if identifiers {
        ("risk_indicator", "low")
    } else {
        ("observed", "info")
    };
    let returned = if summary.truncated {
        format!("more than {SAMPLE_LIMIT} (bounded limit {REQUEST_LIMIT})")
    } else {
        summary.objects.to_string()
    };
    let identifier_attributes = format!(
        "{}; {}",
        presence("PatientName", summary.patient_name),
        presence("PatientID", summary.patient_id)
    );
    let other_attributes = {
        let mut values = vec![
            presence("StudyDate", summary.study_date),
            presence("StudyDescription", summary.study_description),
            presence("NumberOfStudyRelatedSeries", summary.series_count),
        ];
        if summary.modalities_in_study {
            values.push(presence("ModalitiesInStudy", true));
        }
        values.join("; ")
    };
    let modalities = if summary.modalities.is_empty() {
        "none advertised".to_string()
    } else {
        summary
            .modalities
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut details = BTreeMap::new();
    details.insert(
        "QIDO-RS request".into(),
        vec![format!(
            "GET {path} on candidate root {}; no payload, no redirect follow-up",
            if root.is_empty() { "\"/\"" } else { root }
        )],
    );
    details.insert(
        "Query response".into(),
        vec![format!(
            "HTTP 200 {}; DICOM JSON study array",
            response_mime.unwrap_or("without a declared media type")
        )],
    );
    details.insert("Study objects returned".into(), vec![returned]);
    details.insert(
        "Identifier-bearing attributes".into(),
        vec![identifier_attributes],
    );
    details.insert("Other study attributes".into(), vec![other_attributes]);
    details.insert("Modality types".into(), vec![modalities]);
    details.insert(
        "Data retention".into(),
        vec![format!(
            "{} attributes counted across {} objects; all values, UIDs, dates and descriptions discarded",
            summary.attributes, summary.objects
        )],
    );
    details.insert(
        "Body handling".into(),
        vec![format!("{body_length} bytes parsed and discarded")],
    );
    details.insert(
        "Probe count".into(),
        vec![format!("{attempts} bounded GET request(s)")],
    );
    details.insert(
        "Transport".into(),
        vec![if endpoint.tls {
            "Previously identified TLS; certificate trust not evaluated".into()
        } else {
            "Selected plaintext HTTP profile".into()
        }],
    );
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: status.into(),
        severity: severity.into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        details,
    }
}

fn authentication_required(root: &str, path: &str, status: u16, attempts: usize) -> ResultRow {
    let mut details = BTreeMap::new();
    details.insert(
        "QIDO-RS-shaped request".into(),
        vec![format!(
            "GET {path} on candidate root {} returned HTTP {status}",
            if root.is_empty() { "\"/\"" } else { root }
        )],
    );
    details.insert(
        "Interpretation".into(),
        vec![
            "Authentication or access control rejected this bounded request; DICOMweb identity and QIDO-RS support are not established".into(),
        ],
    );
    details.insert(
        "Probe count".into(),
        vec![format!("{attempts} bounded GET request(s)")],
    );
    ResultRow {
        status: "not_assessed".into(),
        evidence: "A QIDO-RS-shaped GET received an authentication or denial response. This confirms only that the selected root is protected or rejects the request; it does not prove DICOMweb deployment, QIDO-RS support, authentication policy strength or a vulnerability".into(),
        details,
        ..unassessed(
            "No authenticated probe, credential or alternate path was attempted after an authentication or denial response",
        )
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    if !endpoint.is_unicast() {
        return vec![unassessed(
            "No request was sent because the selected endpoint is not a unicast address",
        )];
    }
    let deadline =
        (Instant::now() + Duration::from_secs(2)).min(crate::native_wire::deadline(timeout));
    let mut attempts = 0usize;
    let mut protected: Option<(String, String, u16)> = None;
    for root in ROOTS {
        if !active() {
            return vec![];
        }
        if Instant::now() >= deadline {
            break;
        }
        let path = format!("{root}/studies?limit={REQUEST_LIMIT}");
        attempts += 1;
        match crate::native_http::selected_resource(endpoint, &path, true, deadline, active) {
            Ok(response) => {
                if matches!(response.status, 401 | 403) && protected.is_none() {
                    protected = Some((root.into(), path, response.status));
                    continue;
                }
                if response.status != 200 {
                    continue;
                }
                if let Some(summary) = summarize(response.mime.as_deref(), &response.body) {
                    return vec![observed(
                        root,
                        &path,
                        response.mime.as_deref(),
                        response.body.len(),
                        &summary,
                        attempts,
                        endpoint,
                    )];
                }
            }
            Err(Error::Cancelled) => return vec![],
            Err(_) => continue,
        }
    }
    match protected {
        Some((root, path, status)) => vec![authentication_required(&root, &path, status, attempts)],
        None => vec![],
    }
}

#[cfg(test)]
#[path = "native_dicomweb_tests.rs"]
mod tests;
