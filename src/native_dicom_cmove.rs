// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Study Root C-MOVE capability probe with cancel; no retained patient data.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const ID: &str = "native-dicom-cmove";
const TITLE: &str = "DICOM Study Root C-MOVE capability probe";
const APPLICATION: &[u8] = b"1.2.840.10008.3.1.1.1";
const IMPLICIT_LE: &[u8] = b"1.2.840.10008.1.2";
const STUDY_MOVE: &[u8] = b"1.2.840.10008.5.1.4.1.2.2.2";
const IMPLEMENTATION: &[u8] = b"2.25.81405942507397102272775996665607413642";
const CALLED_AE: &[u8] = b"ANY-SCP";
const CALLING_AE: &[u8] = b"CUMO";
const MOVE_DEST: &[u8] = b"CUMO";
const MAX_PDU: usize = 16384;
const MAX_PENDING: usize = 8;
const EVIDENCE: &str = "One bounded DICOM UL association proposing Study Root Query/Retrieve Information Model - MOVE with Implicit VR Little Endian, followed by one STUDY-level C-MOVE-RQ with Move Destination AE CUMO and a zero-length Study Instance UID. At most eight pending responses are counted before C-CANCEL-MOVE-RQ. Patient identifiers, UIDs and datasets are discarded; only status and counts are retained. No completed storage sub-operations to a third AE and no C-STORE of retrieved objects are performed by this check";
const RECOMMENDATION: &str = "Restrict unauthenticated C-MOVE, require AE-title authorization, and independently verify query/retrieve policy";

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
fn padded(value: &[u8], pad: u8) -> Vec<u8> {
    let mut bytes = value.to_vec();
    if !bytes.len().is_multiple_of(2) {
        bytes.push(pad);
    }
    bytes
}
fn same_uid(value: &[u8], expected: &[u8]) -> bool {
    value == expected || value.strip_suffix(&[0]).is_some_and(|t| t == expected)
}
fn element(group: u16, element: u16, value: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8 + value.len());
    bytes.extend(group.to_le_bytes());
    bytes.extend(element.to_le_bytes());
    bytes.extend((value.len() as u32).to_le_bytes());
    bytes.extend_from_slice(value);
    bytes
}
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
    context.extend(item(0x30, &padded(STUDY_MOVE, 0)));
    context.extend(item(0x40, &padded(IMPLICIT_LE, 0)));
    body.extend(item(0x20, &context));
    let mut user = item(0x51, &(MAX_PDU as u32).to_be_bytes());
    user.extend(item(0x52, &padded(IMPLEMENTATION, 0)));
    user.extend(item(0x55, b"CUMO_01"));
    body.extend(item(0x50, &user));
    pdu(1, &body)
}
fn move_request() -> Vec<u8> {
    command(&[
        (0x0000, 0x0002, padded(STUDY_MOVE, 0)),
        (0x0000, 0x0100, 0x0021u16.to_le_bytes().to_vec()),
        (0x0000, 0x0110, 1u16.to_le_bytes().to_vec()),
        (0x0000, 0x0600, padded(MOVE_DEST, b' ')),
        (0x0000, 0x0700, 0u16.to_le_bytes().to_vec()),
        (0x0000, 0x0800, 0x0102u16.to_le_bytes().to_vec()),
    ])
}
fn move_identifier() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(element(0x0008, 0x0052, &padded(b"STUDY", b' ')));
    bytes.extend(element(0x0020, 0x000D, &[]));
    bytes
}
fn cancel_request() -> Vec<u8> {
    command(&[
        (0x0000, 0x0100, 0x0FFFu16.to_le_bytes().to_vec()),
        (0x0000, 0x0120, 1u16.to_le_bytes().to_vec()),
        (0x0000, 0x0800, 0x0101u16.to_le_bytes().to_vec()),
    ])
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
struct Link {
    context_id: u8,
    maximum_pdu: usize,
}
fn accept_association(body: &[u8]) -> Result<Link, Error> {
    if body.len() < 68 || u16::from_be_bytes([body[0], body[1]]) & 1 == 0 {
        return Err(Error::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    let mut accepted = false;
    let mut maximum_pdu = MAX_PDU;
    for (kind, value) in items(&body[68..])? {
        if matches!(kind, 0x10 | 0x21 | 0x50) && !seen.insert(kind) {
            return Err(Error::InvalidResponse);
        }
        match kind {
            0x10 => {
                if !same_uid(value, APPLICATION) {
                    return Err(Error::InvalidResponse);
                }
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
                }
            }
            0x50 => {
                for (kind, payload) in items(value)? {
                    if kind == 0x51 {
                        if payload.len() != 4 {
                            return Err(Error::InvalidResponse);
                        }
                        let value = u32::from_be_bytes(
                            payload.try_into().map_err(|_| Error::InvalidResponse)?,
                        ) as usize;
                        if value != 0 {
                            maximum_pdu = value.min(MAX_PDU);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !accepted {
        return Err(Error::InvalidResponse);
    }
    Ok(Link {
        context_id: 1,
        maximum_pdu,
    })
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
fn response_status(command: &[u8]) -> Result<(u16, u16), Error> {
    let mut field = None;
    let mut message_id = None;
    let mut status = None;
    let mut data_set_type = None;
    for (group, element_id, value) in elements(command)? {
        match (group, element_id) {
            (0x0000, 0x0002) => {
                if !same_uid(value, STUDY_MOVE) {
                    return Err(Error::InvalidResponse);
                }
            }
            (0x0000, 0x0100) => field = Some(unsigned_short(value)?),
            (0x0000, 0x0120) => message_id = Some(unsigned_short(value)?),
            (0x0000, 0x0800) => data_set_type = Some(unsigned_short(value)?),
            (0x0000, 0x0900) => status = Some(unsigned_short(value)?),
            _ => {}
        }
    }
    if field != Some(0x8021) || message_id != Some(1) {
        return Err(Error::InvalidResponse);
    }
    Ok((
        status.ok_or(Error::InvalidResponse)?,
        data_set_type.ok_or(Error::InvalidResponse)?,
    ))
}
fn receive_message(session: &mut Session<'_>, context_id: u8) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let mut command = Vec::new();
    let mut dataset = Vec::new();
    let mut command_done = false;
    let mut dataset_done = false;
    let mut received = 0usize;
    loop {
        let (kind, body) = receive_pdu(session)?;
        received += 1;
        if received > 64 || kind != 4 {
            return Err(Error::InvalidResponse);
        }
        let mut cursor = 0usize;
        while cursor < body.len() {
            if body.len() - cursor < 6 {
                return Err(Error::InvalidResponse);
            }
            let length = u32::from_be_bytes(
                body[cursor..cursor + 4]
                    .try_into()
                    .map_err(|_| Error::InvalidResponse)?,
            ) as usize;
            if !(2..=MAX_PDU).contains(&length) || cursor + 4 + length > body.len() {
                return Err(Error::InvalidResponse);
            }
            if body[cursor + 4] != context_id {
                return Err(Error::InvalidResponse);
            }
            let control = body[cursor + 5];
            let payload = &body[cursor + 6..cursor + 4 + length];
            if control & 0x01 != 0 {
                command.extend_from_slice(payload);
                command_done = control & 0x02 != 0;
            } else {
                dataset.extend_from_slice(payload);
                dataset_done = control & 0x02 != 0;
            }
            cursor += 4 + length;
        }
        if command_done {
            let (_, data_set_type) = response_status(&command)?;
            if data_set_type == 0x0101 || dataset_done {
                // Discard dataset bytes immediately.
                dataset.clear();
                return Ok((command, dataset));
            }
        }
    }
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

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() || !endpoint.is_unicast() {
        return Vec::new();
    }
    let mut row = ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: EVIDENCE.into(),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    };
    let mut session =
        match Session::connect(endpoint, crate::native_wire::deadline(timeout), active) {
            Ok(session) => session,
            Err(Error::Cancelled) => return Vec::new(),
            Err(error) => {
                row.evidence = error.reason().into();
                return vec![row];
            }
        };
    if session.send(&association_request()).is_err() {
        return vec![row];
    }
    let link = match receive_pdu(&mut session) {
        Ok((2, body)) => match accept_association(&body) {
            Ok(link) => link,
            Err(_) => return vec![row],
        },
        Ok((3, _)) => {
            row.details
                .entry("Outcome".into())
                .or_default()
                .push("Association rejected".into());
            return vec![row];
        }
        _ => return vec![row],
    };
    if send_message(
        &mut session,
        link.context_id,
        &move_request(),
        &move_identifier(),
        link.maximum_pdu,
    )
    .is_err()
    {
        return vec![row];
    }
    let mut pending = 0usize;
    let mut cancel_sent = false;
    let mut final_status = None;
    for _ in 0..MAX_PENDING + 4 {
        let Ok((command, _)) = receive_message(&mut session, link.context_id) else {
            break;
        };
        let Ok((status, _)) = response_status(&command) else {
            break;
        };
        if matches!(status, 0xFF00 | 0xFF01) {
            pending += 1;
            if pending >= MAX_PENDING && !cancel_sent {
                let _ = send_message(
                    &mut session,
                    link.context_id,
                    &cancel_request(),
                    &[],
                    link.maximum_pdu,
                );
                cancel_sent = true;
            }
            continue;
        }
        final_status = Some(status);
        break;
    }
    let mut details = BTreeMap::new();
    details.insert(
        "Pending responses counted".into(),
        vec![pending.to_string()],
    );
    if let Some(status) = final_status {
        details.insert("Final status".into(), vec![format!("0x{status:04X}")]);
        if matches!(status, 0x0000 | 0xFE00) || pending > 0 {
            row.status = "observed".into();
        }
    } else if pending > 0 {
        row.status = "observed".into();
        details.insert(
            "Final status".into(),
            vec!["not observed before cancel/deadline".into()],
        );
    }
    details.insert(
        "Cancel disposition".into(),
        vec![if cancel_sent {
            "C-CANCEL-MOVE-RQ sent after pending bound".into()
        } else {
            "No cancel required".into()
        }],
    );
    let cleanup = match release(&mut session) {
        Ok(()) => "A-RELEASE confirmed".into(),
        Err(error) => format!("Release not confirmed: {}", error.reason()),
    };
    details.insert("Association cleanup".into(), vec![cleanup]);
    row.details = details;
    vec![row]
}

#[cfg(test)]
#[path = "native_dicom_cmove_tests.rs"]
mod tests;
