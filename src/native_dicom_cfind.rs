// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only Study Root DIMSE C-FIND count and modality inventory; values are discarded.
//!
//! Wire profile: DICOM PS3.7 Sections 9.3.2-9.3.2.3 (C-FIND request, response
//! and cancel), PS3.8 Section 9.3.5 and Annex E (P-DATA-TF and PDV control),
//! PS3.4 Sections C.4 and C.6.2 (Study Root keys), and PS3.6 Annex A (UIDs).
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const ID: &str = "native-dicom-cfind-ls";
const TITLE: &str = "DICOM Study Root C-FIND match and modality inventory";
const APPLICATION: &[u8] = b"1.2.840.10008.3.1.1.1";
const IMPLICIT_LE: &[u8] = b"1.2.840.10008.1.2";
/// Study Root Query/Retrieve Information Model - FIND (PS3.6, PS3.4 C.6.2).
const STUDY_FIND: &[u8] = b"1.2.840.10008.5.1.4.1.2.2.1";
// Stable UUID-derived OID identifies this implementation without claiming a vendor enterprise root.
const IMPLEMENTATION: &[u8] = b"2.25.81405942507397102272775996665607413642";
const CALLED_AE: &[u8] = b"ANY-SCP";
const CALLING_AE: &[u8] = b"CUMO";
const MAX_PDU: usize = 16384;
/// Stop counting pending responses at this bound and send C-CANCEL-FIND-RQ.
const MAX_MESSAGES: usize = 64;
const MAX_AFTER_CANCEL: usize = 8;

const EVIDENCE: &str = "One bounded DICOM UL association on the selected pinned endpoint proposing only the Study Root Query/Retrieve Information Model - FIND SOP Class with Implicit VR Little Endian, followed by one STUDY-level C-FIND using a fixed identifier of required keys and a zero-length unique key. At most 64 pending responses are counted before C-CANCEL-FIND-RQ. Response values, patient names, identifiers, UIDs, dates, descriptions and free text are never retained; only response counts, attribute-presence flags and validated modality codes are. No C-GET, C-MOVE, C-STORE, C-ECHO or other mutation command, authentication, credential, storage or retrieval is used. A returned match is an observation for the fixed called AE ANY-SCP and calling AE CUMO only; intended public access, authorization policy, actual patient content, archive identity, information-model coverage beyond STUDY and a vulnerability are not established";

const RECOMMENDATION: &str = "Verify DICOM AE-title authorization and query-retrieve policy independently, and restrict unauthenticated C-FIND where it is not intended";

#[derive(Debug)]
enum Failure {
    Transport(Error),
    Protocol,
    Aborted,
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Transport(error)
    }
}

fn item(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, 0];
    bytes.extend((body.len() as u16).to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn pdu(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![kind, 0];
    bytes.extend((body.len() as u32).to_be_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn items(bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, Error> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        if out.len() >= 64 || bytes.len() - cursor < 4 {
            return Err(Error::InvalidResponse);
        }
        let length = u16::from_be_bytes([bytes[cursor + 2], bytes[cursor + 3]]) as usize;
        let end = cursor + 4 + length;
        if end > bytes.len() {
            return Err(Error::InvalidResponse);
        }
        out.push((bytes[cursor], &bytes[cursor + 4..end]));
        cursor = end;
    }
    Ok(out)
}

/// UIDs are padded to even length with a NUL; accept either form on the wire.
fn same_uid(value: &[u8], expected: &[u8]) -> bool {
    value == expected
        || value
            .strip_suffix(&[0])
            .is_some_and(|trimmed| trimmed == expected)
}

fn uid(bytes: &[u8]) -> Result<String, Error> {
    let bytes = bytes.strip_suffix(&[0]).unwrap_or(bytes);
    if bytes.is_empty() || bytes.len() > 64 {
        return Err(Error::InvalidResponse);
    }
    let value = std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    let fields: Vec<_> = value.split('.').collect();
    if fields.len() < 2
        || !matches!(fields[0], "0" | "1" | "2")
        || fields.iter().any(|field| {
            field.is_empty()
                || !field.bytes().all(|byte| byte.is_ascii_digit())
                || (field.len() > 1 && field.starts_with('0'))
        })
    {
        return Err(Error::InvalidResponse);
    }
    if fields[0] != "2"
        && fields[1]
            .parse::<u32>()
            .ok()
            .is_none_or(|number| number > 39)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(value.into())
}

fn padded(value: &[u8], pad: u8) -> Vec<u8> {
    let mut bytes = value.to_vec();
    if !bytes.len().is_multiple_of(2) {
        bytes.push(pad);
    }
    bytes
}

fn element(group: u16, element: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8 + value.len());
    bytes.extend(group.to_le_bytes());
    bytes.extend(element.to_le_bytes());
    bytes.extend((value.len() as u32).to_le_bytes());
    bytes.extend_from_slice(value);
    bytes
}

/// Implicit VR Little Endian command set with a correct group-length field.
fn command(fields: &[(u16, u16, Vec<u8>)]) -> Vec<u8> {
    let mut body = Vec::new();
    for (group, element_id, value) in fields {
        body.extend(element(*group, *element_id, value));
    }
    let mut bytes = element(0, 0, &(body.len() as u32).to_le_bytes());
    bytes.extend(body);
    bytes
}

fn association_request() -> Vec<u8> {
    let mut body = vec![0; 68];
    body[1] = 1;
    body[4..20].fill(b' ');
    body[4..4 + CALLED_AE.len()].copy_from_slice(CALLED_AE);
    body[20..36].fill(b' ');
    body[20..20 + CALLING_AE.len()].copy_from_slice(CALLING_AE);
    body.extend(item(0x10, &padded(APPLICATION, 0)));
    let mut context = vec![1, 0, 0, 0];
    context.extend(item(0x30, &padded(STUDY_FIND, 0)));
    context.extend(item(0x40, &padded(IMPLICIT_LE, 0)));
    body.extend(item(0x20, &context));
    let mut user = item(0x51, &(MAX_PDU as u32).to_be_bytes());
    user.extend(item(0x52, &padded(IMPLEMENTATION, 0)));
    user.extend(item(0x55, b"CUMO_01"));
    body.extend(item(0x50, &user));
    pdu(1, &body)
}

fn find_request() -> Vec<u8> {
    command(&[
        (0x0000, 0x0002, padded(STUDY_FIND, 0)),
        (0x0000, 0x0100, 0x0020u16.to_le_bytes().to_vec()),
        (0x0000, 0x0110, 1u16.to_le_bytes().to_vec()),
        (0x0000, 0x0700, 0u16.to_le_bytes().to_vec()),
        (0x0000, 0x0800, 0x0102u16.to_le_bytes().to_vec()),
    ])
}

/// Required STUDY-level keys as universal/return keys, with a zero-length unique key.
fn find_identifier() -> Vec<u8> {
    let fields: [(u16, u16, &[u8], u8); 9] = [
        (0x0008, 0x0020, b"", b' '),
        (0x0008, 0x0030, b"", b' '),
        (0x0008, 0x0050, b"", b' '),
        (0x0008, 0x0052, b"STUDY", b' '),
        (0x0008, 0x0061, b"", b' '),
        (0x0010, 0x0010, b"", b' '),
        (0x0010, 0x0020, b"", b' '),
        (0x0020, 0x000D, b"", b'\0'),
        (0x0020, 0x0010, b"", b' '),
    ];
    let mut bytes = Vec::new();
    for (group, element_id, value, pad) in fields {
        bytes.extend(element(group, element_id, &padded(value, pad)));
    }
    bytes
}

fn cancel_request() -> Vec<u8> {
    command(&[
        (0x0000, 0x0100, 0x0FFFu16.to_le_bytes().to_vec()),
        (0x0000, 0x0120, 1u16.to_le_bytes().to_vec()),
        (0x0000, 0x0800, 0x0101u16.to_le_bytes().to_vec()),
    ])
}

fn rejection(body: &[u8]) -> Result<String, Error> {
    if body.len() != 4
        || !matches!(body[1], 1 | 2)
        || !matches!(
            (body[2], body[3]),
            (1, 1 | 2 | 3 | 7) | (2, 1 | 2) | (3, 1 | 2)
        )
    {
        return Err(Error::InvalidResponse);
    }
    Ok(format!(
        "result={}; source={}; reason={}; applies only to called AE ANY-SCP and calling AE CUMO",
        body[1], body[2], body[3]
    ))
}

struct Link {
    context_id: u8,
    maximum_pdu: usize,
    implementation: String,
    version: String,
}

enum Association {
    Accepted(Link),
    Rejected(String),
}

fn association(body: &[u8]) -> Result<Association, Error> {
    if body.len() < 68 || u16::from_be_bytes([body[0], body[1]]) & 1 == 0 {
        return Err(Error::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    let mut application = false;
    let mut accepted = false;
    let mut maximum_pdu = None;
    let mut implementation = None;
    let mut version = None;
    let mut rejected = None;
    for (kind, value) in items(&body[68..])? {
        if matches!(kind, 0x10 | 0x21 | 0x50) && !seen.insert(kind) {
            return Err(Error::InvalidResponse);
        }
        match kind {
            0x10 => {
                if !same_uid(value, APPLICATION) {
                    return Err(Error::InvalidResponse);
                }
                application = true;
            }
            0x21 => {
                if value.len() < 4 || value[0] != 1 {
                    return Err(Error::InvalidResponse);
                }
                let transfer = items(&value[4..])?;
                if transfer.len() != 1 || transfer[0].0 != 0x40 {
                    return Err(Error::InvalidResponse);
                }
                if value[2] == 0 {
                    if !same_uid(transfer[0].1, IMPLICIT_LE) {
                        return Err(Error::InvalidResponse);
                    }
                    accepted = true;
                } else {
                    uid(transfer[0].1)?;
                    rejected = Some(format!(
                        "Presentation context rejected with result {}; no C-FIND dataset sent",
                        value[2]
                    ));
                }
            }
            0x50 => {
                if value.len() > 1024 {
                    return Err(Error::InvalidResponse);
                }
                let mut user_seen = BTreeSet::new();
                for (kind, payload) in items(value)? {
                    if matches!(kind, 0x51 | 0x52 | 0x55) && !user_seen.insert(kind) {
                        return Err(Error::InvalidResponse);
                    }
                    match kind {
                        0x51 => {
                            if payload.len() != 4 {
                                return Err(Error::InvalidResponse);
                            }
                            maximum_pdu = Some(u32::from_be_bytes(
                                payload.try_into().map_err(|_| Error::InvalidResponse)?,
                            ) as usize);
                        }
                        0x52 => implementation = Some(uid(payload)?),
                        0x55 => {
                            if payload.is_empty()
                                || payload.len() > 16
                                || !payload
                                    .iter()
                                    .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
                            {
                                return Err(Error::InvalidResponse);
                            }
                            let value = std::str::from_utf8(payload)
                                .map_err(|_| Error::InvalidResponse)?
                                .trim();
                            if value.is_empty() {
                                return Err(Error::InvalidResponse);
                            }
                            version = Some(value.to_owned());
                        }
                        _ => (),
                    }
                }
                if !user_seen.contains(&0x51) || !user_seen.contains(&0x52) {
                    return Err(Error::InvalidResponse);
                }
            }
            _ => (),
        }
    }
    if !application || !seen.contains(&0x50) {
        return Err(Error::InvalidResponse);
    }
    if let Some(reason) = rejected {
        return Ok(Association::Rejected(reason));
    }
    if !accepted {
        return Err(Error::InvalidResponse);
    }
    Ok(Association::Accepted(Link {
        context_id: 1,
        maximum_pdu: match maximum_pdu {
            None | Some(0) => MAX_PDU,
            Some(value) => value.min(MAX_PDU),
        },
        implementation: implementation.ok_or(Error::InvalidResponse)?,
        version: version.unwrap_or_default(),
    }))
}

fn receive_pdu(session: &mut Session<'_>) -> Result<(u8, Vec<u8>), Error> {
    let header = session.exact(6)?;
    let length =
        u32::from_be_bytes(header[2..].try_into().map_err(|_| Error::InvalidResponse)?) as usize;
    if length > MAX_PDU {
        return Err(Error::ByteLimit);
    }
    Ok((header[0], session.exact(length)?))
}

fn send_message(
    session: &mut Session<'_>,
    context_id: u8,
    command: &[u8],
    dataset: &[u8],
    maximum_pdu: usize,
) -> Result<(), Error> {
    if !(64..=MAX_PDU).contains(&maximum_pdu) {
        return Err(Error::InvalidResponse);
    }
    let fragment = maximum_pdu - 6;
    for (bytes, is_command) in [(command, true), (dataset, false)] {
        if bytes.is_empty() && !is_command {
            continue;
        }
        let mut offset = 0usize;
        loop {
            let size = (bytes.len() - offset).min(fragment);
            let last = offset + size == bytes.len();
            let control = match (is_command, last) {
                (true, true) => 0x03,
                (true, false) => 0x01,
                (false, true) => 0x02,
                (false, false) => 0x00,
            };
            let mut pdv = vec![context_id, control];
            pdv.extend_from_slice(&bytes[offset..offset + size]);
            let mut body = (pdv.len() as u32).to_be_bytes().to_vec();
            body.extend(pdv);
            session.send(&pdu(4, &body))?;
            offset += size;
            if last {
                break;
            }
        }
    }
    Ok(())
}

type Element<'a> = (u16, u16, &'a [u8]);

fn elements(bytes: &[u8]) -> Result<Vec<Element<'_>>, Error> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < bytes.len() {
        if out.len() >= 128 || bytes.len() - cursor < 8 {
            return Err(Error::InvalidResponse);
        }
        let group = u16::from_le_bytes([bytes[cursor], bytes[cursor + 1]]);
        let element_id = u16::from_le_bytes([bytes[cursor + 2], bytes[cursor + 3]]);
        let length = u32::from_le_bytes(
            bytes[cursor + 4..cursor + 8]
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        ) as usize;
        if length == u32::MAX as usize {
            return Err(Error::InvalidResponse);
        }
        let end = cursor
            .checked_add(8)
            .and_then(|start| start.checked_add(length))
            .ok_or(Error::InvalidResponse)?;
        if end > bytes.len() {
            return Err(Error::InvalidResponse);
        }
        out.push((group, element_id, &bytes[cursor + 8..end]));
        cursor = end;
    }
    Ok(out)
}

fn unsigned_short(value: &[u8]) -> Result<u16, Error> {
    if value.len() != 2 {
        return Err(Error::InvalidResponse);
    }
    Ok(u16::from_le_bytes([value[0], value[1]]))
}

struct ResponseStatus {
    status: u16,
    data_set_type: u16,
}

fn response_status(command: &[u8]) -> Result<ResponseStatus, Error> {
    let mut seen = BTreeSet::new();
    let mut field = None;
    let mut message_id = None;
    let mut status = None;
    let mut data_set_type = None;
    for (group, element_id, value) in elements(command)? {
        match (group, element_id) {
            (0x0000, 0x0002) => {
                if !seen.insert(2) || !same_uid(value, STUDY_FIND) {
                    return Err(Error::InvalidResponse);
                }
            }
            (0x0000, 0x0100) => {
                if !seen.insert(0x0100) {
                    return Err(Error::InvalidResponse);
                }
                field = Some(unsigned_short(value)?);
            }
            (0x0000, 0x0120) => {
                if !seen.insert(0x0120) {
                    return Err(Error::InvalidResponse);
                }
                message_id = Some(unsigned_short(value)?);
            }
            (0x0000, 0x0800) => {
                if !seen.insert(0x0800) {
                    return Err(Error::InvalidResponse);
                }
                data_set_type = Some(unsigned_short(value)?);
            }
            (0x0000, 0x0900) => {
                if !seen.insert(0x0900) {
                    return Err(Error::InvalidResponse);
                }
                status = Some(unsigned_short(value)?);
            }
            _ => (),
        }
    }
    if field != Some(0x8020) || message_id != Some(1) {
        return Err(Error::InvalidResponse);
    }
    let data_set_type = data_set_type.ok_or(Error::InvalidResponse)?;
    if !matches!(data_set_type, 0x0101 | 0x0102) {
        return Err(Error::InvalidResponse);
    }
    Ok(ResponseStatus {
        status: status.ok_or(Error::InvalidResponse)?,
        data_set_type,
    })
}

fn modality_token(value: &str) -> bool {
    (1..=16).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b' ' || byte == b'_'
        })
}

#[derive(Default)]
struct DatasetSummary {
    attributes: usize,
    patient_name: bool,
    patient_id: bool,
    modalities: BTreeSet<String>,
}

fn dataset_summary(bytes: &[u8]) -> Result<DatasetSummary, Error> {
    let mut summary = DatasetSummary::default();
    for (group, element_id, value) in elements(bytes)? {
        summary.attributes += 1;
        match (group, element_id) {
            (0x0010, 0x0010) if !value.is_empty() => summary.patient_name = true,
            (0x0010, 0x0020) if !value.is_empty() => summary.patient_id = true,
            (0x0008, 0x0061) if !value.is_empty() => {
                let text = std::str::from_utf8(value).map_err(|_| Error::InvalidResponse)?;
                for token in text.split('\\') {
                    let token = token.trim();
                    if modality_token(token) && summary.modalities.len() < 16 {
                        summary.modalities.insert(token.to_owned());
                    }
                }
            }
            _ => (),
        }
    }
    Ok(summary)
}

fn receive_message(
    session: &mut Session<'_>,
    context_id: u8,
) -> Result<(Vec<u8>, Vec<u8>), Failure> {
    let mut command = Vec::new();
    let mut dataset = Vec::new();
    let mut command_done = false;
    let mut dataset_done = false;
    let mut received = 0usize;
    loop {
        let (kind, body) = receive_pdu(session)?;
        received += 1;
        if received > 256 {
            return Err(Failure::Protocol);
        }
        match kind {
            4 => {
                let mut cursor = 0usize;
                while cursor < body.len() {
                    if body.len() - cursor < 6 {
                        return Err(Failure::Protocol);
                    }
                    let length = u32::from_be_bytes(
                        body[cursor..cursor + 4]
                            .try_into()
                            .map_err(|_| Failure::Protocol)?,
                    ) as usize;
                    if !(2..=MAX_PDU).contains(&length) || cursor + 4 + length > body.len() {
                        return Err(Failure::Protocol);
                    }
                    let id = body[cursor + 4];
                    let control = body[cursor + 5];
                    if id != context_id || control & 0xfc != 0 {
                        return Err(Failure::Protocol);
                    }
                    let payload = &body[cursor + 6..cursor + 4 + length];
                    let is_command = control & 0x01 != 0;
                    let target = if is_command {
                        &mut command
                    } else {
                        &mut dataset
                    };
                    if target.len().saturating_add(payload.len()) > MAX_PDU {
                        return Err(Failure::Transport(Error::ByteLimit));
                    }
                    target.extend_from_slice(payload);
                    if is_command {
                        command_done = control & 0x02 != 0;
                    } else {
                        dataset_done = control & 0x02 != 0;
                    }
                    cursor += 4 + length;
                }
            }
            7 => return Err(Failure::Aborted),
            _ => return Err(Failure::Protocol),
        }
        if command_done {
            let response = response_status(&command).map_err(Failure::Transport)?;
            if response.data_set_type == 0x0101 || dataset_done {
                return Ok((command, dataset));
            }
        }
    }
}

#[derive(Default)]
struct Found {
    matches: usize,
    pending: usize,
    identifier_bearing: usize,
    attributes: usize,
    modalities: BTreeSet<String>,
    final_status: u16,
    cancel_sent: bool,
    bounded: bool,
}

fn find(session: &mut Session<'_>, link: &Link) -> Result<Found, Failure> {
    send_message(
        session,
        link.context_id,
        &find_request(),
        &find_identifier(),
        link.maximum_pdu,
    )?;
    let mut found = Found {
        final_status: 0xFFFF,
        ..Default::default()
    };
    loop {
        let (command, dataset) = receive_message(session, link.context_id)?;
        let response = response_status(&command).map_err(Failure::Transport)?;
        match response.status {
            0xFF00 | 0xFF01 => {
                let summary = dataset_summary(&dataset).map_err(Failure::Transport)?;
                found.pending += 1;
                found.matches += 1;
                found.attributes += summary.attributes;
                if summary.patient_name || summary.patient_id {
                    found.identifier_bearing += 1;
                }
                found.modalities.extend(summary.modalities);
                if found.pending >= MAX_MESSAGES && !found.cancel_sent {
                    send_message(
                        session,
                        link.context_id,
                        &cancel_request(),
                        &[],
                        link.maximum_pdu,
                    )?;
                    found.cancel_sent = true;
                }
                if found.cancel_sent && found.pending >= MAX_MESSAGES + MAX_AFTER_CANCEL {
                    found.bounded = true;
                    break;
                }
            }
            status => {
                found.final_status = status;
                break;
            }
        }
    }
    Ok(found)
}

fn release(session: &mut Session<'_>) -> Result<(), Error> {
    session.send(&pdu(5, &[0; 4]))?;
    let (kind, body) = receive_pdu(session)?;
    if kind == 6 && body.len() == 4 {
        Ok(())
    } else {
        Err(Error::InvalidResponse)
    }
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

fn status_meaning(status: u16) -> &'static str {
    match status {
        0x0000 => "Success",
        0xFE00 => "Cancel",
        0xFF00 => "Pending",
        0xFF01 => "Pending warning",
        0xA700 => "Refused: out of resources",
        0xA900 => "Error: data set does not match SOP Class",
        0x0122 => "Refused: SOP Class not supported",
        0x0124 => "Refused: not authorized",
        0xC000..=0xCFFF => "Failed: unable to process",
        _ => "Failure or unassigned status",
    }
}

fn observed(found: &Found, link: &Link, endpoint: Endpoint<'_>, cleanup: &str) -> ResultRow {
    let (status, severity) = if found.pending > 0 && found.identifier_bearing > 0 {
        ("risk_indicator", "low")
    } else {
        ("observed", "info")
    };
    let final_status = if found.final_status == 0xFFFF {
        "not observed; pending-response bound reached".to_string()
    } else {
        format!(
            "0x{:04X} ({})",
            found.final_status,
            status_meaning(found.final_status)
        )
    };
    let identifiers = if found.identifier_bearing > 0 {
        format!(
            "{} of {} pending responses contained PatientName and/or PatientID attributes; values discarded",
            found.identifier_bearing, found.pending
        )
    } else {
        "No PatientName or PatientID values were returned in the bounded responses".to_string()
    };
    let modalities = if found.modalities.is_empty() {
        "none advertised".to_string()
    } else {
        found
            .modalities
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut details = BTreeMap::new();
    details.insert(
        "Information model".into(),
        vec![
            "Study Root Query/Retrieve Information Model - FIND (1.2.840.10008.5.1.4.1.2.2.1); Implicit VR Little Endian".into(),
        ],
    );
    details.insert(
        "Association outcome".into(),
        vec![format!(
            "Accepted context 1; called AE ANY-SCP; calling AE CUMO; peer maximum receive length {}",
            link.maximum_pdu
        )],
    );
    details.insert(
        "C-FIND query".into(),
        vec![
            "STUDY level; required keys as universal/return keys; zero-length StudyInstanceUID unique key".into(),
        ],
    );
    details.insert(
        "C-FIND outcome".into(),
        vec![format!("final status={final_status}")],
    );
    details.insert("Matching studies".into(), vec![found.matches.to_string()]);
    details.insert("Identifier-bearing attributes".into(), vec![identifiers]);
    details.insert("Modality types".into(), vec![modalities]);
    details.insert(
        "Response handling".into(),
        vec![format!(
            "{} pending responses and {} attributes counted; all values, UIDs, dates and descriptions discarded",
            found.pending, found.attributes
        )],
    );
    details.insert(
        "Response bound".into(),
        vec![if found.cancel_sent {
            format!("Stopped after {MAX_MESSAGES} pending responses; C-CANCEL-FIND-RQ sent")
        } else {
            "No response-count bound reached".to_string()
        }],
    );
    details.insert("Association cleanup".into(), vec![cleanup.into()]);
    details.insert(
        "Peer implementation".into(),
        vec![format!(
            "{}{}",
            link.implementation,
            if link.version.is_empty() {
                String::new()
            } else {
                format!(" {}", link.version)
            }
        )],
    );
    details.insert(
        "Transport".into(),
        vec![if endpoint.tls {
            "Previously identified TLS; trust not evaluated".into()
        } else {
            "Selected plaintext association profile".into()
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
            "No association was attempted because the selected endpoint is not a unicast address",
        )];
    }
    let mut session =
        match Session::connect(endpoint, crate::native_wire::deadline(timeout), active) {
            Ok(session) => session,
            Err(Error::Cancelled) => return vec![],
            Err(error) => return vec![unassessed(error.reason())],
        };
    if let Err(error) = session.send(&association_request()) {
        return if matches!(error, Error::Cancelled) {
            vec![]
        } else {
            vec![unassessed(error.reason())]
        };
    }
    let link = match receive_pdu(&mut session) {
        Ok((2, body)) => match association(&body) {
            Ok(Association::Accepted(link)) => link,
            Ok(Association::Rejected(reason)) => return vec![unassessed(&reason)],
            Err(error) => return vec![unassessed(error.reason())],
        },
        Ok((3, body)) => {
            return match rejection(&body) {
                Ok(reason) => vec![unassessed(&reason)],
                Err(error) => vec![unassessed(error.reason())],
            };
        }
        Ok(_) => return vec![unassessed(Error::InvalidResponse.reason())],
        Err(Error::Cancelled) => return vec![],
        Err(error) => return vec![unassessed(error.reason())],
    };
    match find(&mut session, &link) {
        Ok(found) => {
            let cleanup = if found.bounded {
                "Response bound reached; connection closed without confirmed release".to_string()
            } else {
                match release(&mut session) {
                    Ok(()) => "A-RELEASE confirmed".to_string(),
                    Err(error) => format!(
                        "Release not confirmed: {}; connection closed",
                        error.reason()
                    ),
                }
            };
            vec![observed(&found, &link, endpoint, &cleanup)]
        }
        Err(Failure::Transport(Error::Cancelled)) => vec![],
        Err(Failure::Aborted) => vec![unassessed(
            "The peer sent A-ABORT; no C-FIND inventory was established",
        )],
        Err(Failure::Protocol) => vec![unassessed(Error::InvalidResponse.reason())],
        Err(Failure::Transport(error)) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_dicom_cfind_tests.rs"]
mod tests;
