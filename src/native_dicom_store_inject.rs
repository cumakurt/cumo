// SPDX-License-Identifier: AGPL-3.0-only
//! C-STORE Secondary Capture probe object then best-effort N-DELETE cleanup.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};

const ID: &str = "native-dicom-store-inject";
const TITLE: &str = "DICOM C-STORE inject with delete cleanup";
const APPLICATION: &[u8] = b"1.2.840.10008.3.1.1.1";
const IMPLICIT_LE: &[u8] = b"1.2.840.10008.1.2";
const SECONDARY_CAPTURE: &[u8] = b"1.2.840.10008.5.1.4.1.1.7";
const IMPLEMENTATION: &[u8] = b"2.25.81405942507397102272775996665607413642";
const CALLED_AE: &[u8] = b"ANY-SCP";
const CALLING_AE: &[u8] = b"CUMO";
const SOP_INSTANCE: &[u8] = b"2.25.81405942507397102272775996665607413699";
const STUDY_UID: &[u8] = b"2.25.81405942507397102272775996665607413698";
const SERIES_UID: &[u8] = b"2.25.81405942507397102272775996665607413697";
const MAX_PDU: usize = 16384;
const EVIDENCE: &str = "One bounded DICOM UL association proposing Secondary Capture Image Storage with Implicit VR Little Endian, followed by one C-STORE-RQ of a fixed synthetic Secondary Capture object (PatientName CUMO^PROBE only; fixed 2.25 UIDs). On C-STORE success, one best-effort N-DELETE-RQ targets the same SOP Instance UID for cleanup. Pixel data is a single zero byte; no clinical content is used. Only status and cleanup disposition are retained";
const RECOMMENDATION: &str = "Restrict unauthenticated C-STORE, require AE authorization, and independently verify whether probe objects remain after cleanup failure";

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
    context.extend(item(0x30, &padded(SECONDARY_CAPTURE, 0)));
    context.extend(item(0x40, &padded(IMPLICIT_LE, 0)));
    body.extend(item(0x20, &context));
    let mut user = item(0x51, &(MAX_PDU as u32).to_be_bytes());
    user.extend(item(0x52, &padded(IMPLEMENTATION, 0)));
    user.extend(item(0x55, b"CUMO_01"));
    body.extend(item(0x50, &user));
    pdu(1, &body)
}
fn store_request() -> Vec<u8> {
    command(&[
        (0x0000, 0x0002, padded(SECONDARY_CAPTURE, 0)),
        (0x0000, 0x0100, 0x0001u16.to_le_bytes().to_vec()),
        (0x0000, 0x0110, 1u16.to_le_bytes().to_vec()),
        (0x0000, 0x0700, 0u16.to_le_bytes().to_vec()),
        (0x0000, 0x0800, 0x0000u16.to_le_bytes().to_vec()),
        (0x0000, 0x1000, padded(SOP_INSTANCE, 0)),
    ])
}
fn store_dataset() -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend(element(0x0008, 0x0016, &padded(SECONDARY_CAPTURE, 0)));
    bytes.extend(element(0x0008, 0x0018, &padded(SOP_INSTANCE, 0)));
    bytes.extend(element(0x0008, 0x0060, &padded(b"OT", b' ')));
    bytes.extend(element(0x0010, 0x0010, &padded(b"CUMO^PROBE", b' ')));
    bytes.extend(element(0x0020, 0x000D, &padded(STUDY_UID, 0)));
    bytes.extend(element(0x0020, 0x000E, &padded(SERIES_UID, 0)));
    bytes.extend(element(0x7FE0, 0x0010, &[0]));
    bytes
}
fn delete_request() -> Vec<u8> {
    command(&[
        (0x0000, 0x0002, padded(SECONDARY_CAPTURE, 0)),
        (0x0000, 0x0100, 0x0150u16.to_le_bytes().to_vec()),
        (0x0000, 0x0110, 2u16.to_le_bytes().to_vec()),
        (0x0000, 0x0800, 0x0101u16.to_le_bytes().to_vec()),
        (0x0000, 0x1000, padded(SOP_INSTANCE, 0)),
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
                    if kind == 0x51 && payload.len() == 4 {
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
    let fragment = maximum_pdu.saturating_sub(6).max(64);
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
fn response_command_field(command: &[u8], expected: u16) -> Result<u16, Error> {
    let mut field = None;
    let mut status = None;
    for (group, element_id, value) in elements(command)? {
        match (group, element_id) {
            (0x0000, 0x0100) => field = Some(unsigned_short(value)?),
            (0x0000, 0x0900) => status = Some(unsigned_short(value)?),
            _ => {}
        }
    }
    if field != Some(expected) {
        return Err(Error::InvalidResponse);
    }
    status.ok_or(Error::InvalidResponse)
}
fn receive_command(session: &mut Session<'_>, context_id: u8) -> Result<Vec<u8>, Error> {
    let mut command = Vec::new();
    let mut command_done = false;
    for _ in 0..16 {
        let (kind, body) = receive_pdu(session)?;
        if kind != 4 {
            return Err(Error::InvalidResponse);
        }
        let mut cursor = 0usize;
        while cursor < body.len() {
            let length = u32::from_be_bytes(
                body[cursor..cursor + 4]
                    .try_into()
                    .map_err(|_| Error::InvalidResponse)?,
            ) as usize;
            if body[cursor + 4] != context_id {
                return Err(Error::InvalidResponse);
            }
            let control = body[cursor + 5];
            let payload = &body[cursor + 6..cursor + 4 + length];
            if control & 0x01 != 0 {
                command.extend_from_slice(payload);
                command_done = control & 0x02 != 0;
            }
            cursor += 4 + length;
        }
        if command_done {
            return Ok(command);
        }
    }
    Err(Error::InvalidResponse)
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
        &store_request(),
        &store_dataset(),
        link.maximum_pdu,
    )
    .is_err()
    {
        return vec![row];
    }
    let store_status = match receive_command(&mut session, link.context_id)
        .and_then(|command| response_command_field(&command, 0x8001))
    {
        Ok(status) => status,
        Err(_) => return vec![row],
    };
    let mut details = BTreeMap::new();
    details.insert(
        "C-STORE status".into(),
        vec![format!("0x{store_status:04X}")],
    );
    if store_status == 0 {
        row.status = "observed".into();
        let cleanup = match send_message(
            &mut session,
            link.context_id,
            &delete_request(),
            &[],
            link.maximum_pdu,
        )
        .and_then(|_| receive_command(&mut session, link.context_id))
        .and_then(|command| response_command_field(&command, 0x8150))
        {
            Ok(0) => "N-DELETE status 0x0000; cleanup succeeded".into(),
            Ok(status) => format!("N-DELETE status 0x{status:04X}; cleanup not confirmed"),
            Err(error) => format!(
                "N-DELETE not assessed: {}; cleanup not confirmed",
                error.reason()
            ),
        };
        details.insert("Cleanup disposition".into(), vec![cleanup]);
    } else {
        details.insert(
            "Outcome".into(),
            vec!["C-STORE denied or failed; no cleanup attempted".into()],
        );
    }
    let release_note = match release(&mut session) {
        Ok(()) => "A-RELEASE confirmed".into(),
        Err(error) => format!("Release not confirmed: {}", error.reason()),
    };
    details.insert("Association cleanup".into(), vec![release_note]);
    row.details = details;
    vec![row]
}

#[cfg(test)]
#[path = "native_dicom_store_inject_tests.rs"]
mod tests;
