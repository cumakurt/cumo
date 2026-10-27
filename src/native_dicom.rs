// SPDX-License-Identifier: AGPL-3.0-only
//! DICOM association metadata only; no DIMSE command, medical data or identifier query.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const APPLICATION: &[u8] = b"1.2.840.10008.3.1.1.1";
const VERIFICATION: &[u8] = b"1.2.840.10008.1.1";
const IMPLICIT_LE: &[u8] = b"1.2.840.10008.1.2";
// Stable UUID-derived OID identifies this implementation without claiming a vendor enterprise root.
const IMPLEMENTATION: &[u8] = b"2.25.81405942507397102272775996665607413642";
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
fn request() -> Vec<u8> {
    let mut body = vec![0; 68];
    body[1] = 1;
    body[4..20].fill(b' ');
    body[4..11].copy_from_slice(b"ANY-SCP");
    body[20..36].fill(b' ');
    body[20..24].copy_from_slice(b"CUMO");
    body.extend(item(0x10, APPLICATION));
    let mut context = vec![1, 0, 0, 0];
    context.extend(item(0x30, VERIFICATION));
    context.extend(item(0x40, IMPLICIT_LE));
    body.extend(item(0x20, &context));
    let mut user = item(0x51, &16384u32.to_be_bytes());
    user.extend(item(0x52, IMPLEMENTATION));
    user.extend(item(0x55, b"CUMO_01"));
    body.extend(item(0x50, &user));
    pdu(1, &body)
}
fn items(bytes: &[u8]) -> Result<Vec<(u8, &[u8])>, Error> {
    let mut out = Vec::new();
    let mut cursor = 0;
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
fn uid(bytes: &[u8]) -> Result<String, Error> {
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
fn accepted(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if bytes.len() < 68 || u16::from_be_bytes([bytes[0], bytes[1]]) & 1 == 0 {
        return Err(Error::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    let mut details = BTreeMap::new();
    for (kind, body) in items(&bytes[68..])? {
        if matches!(kind, 0x10 | 0x21 | 0x50) && !seen.insert(kind) {
            return Err(Error::InvalidResponse);
        }
        match kind {
            0x10 => {
                if body != APPLICATION {
                    return Err(Error::InvalidResponse);
                }
            }
            0x21 => {
                if body.len() < 4 || body[0] != 1 || body[2] > 4 {
                    return Err(Error::InvalidResponse);
                }
                let transfer = items(&body[4..])?;
                if transfer.len() != 1 || transfer[0].0 != 0x40 {
                    return Err(Error::InvalidResponse);
                }
                if body[2] == 0 {
                    if transfer[0].1 != IMPLICIT_LE {
                        return Err(Error::InvalidResponse);
                    }
                    details.insert(
                        "Verification presentation context".into(),
                        vec![
                            "Accepted with Implicit VR Little Endian; no C-ECHO command sent"
                                .into(),
                        ],
                    );
                } else {
                    uid(transfer[0].1)?;
                    details.insert(
                        "Verification presentation context".into(),
                        vec![format!(
                            "Rejected with result code {}; no DIMSE command sent",
                            body[2]
                        )],
                    );
                }
            }
            0x50 => {
                let mut user_seen = BTreeSet::new();
                for (kind, value) in items(body)? {
                    if matches!(kind, 0x51 | 0x52 | 0x55) && !user_seen.insert(kind) {
                        return Err(Error::InvalidResponse);
                    }
                    match kind {
                        0x51 => {
                            if value.len() != 4 {
                                return Err(Error::InvalidResponse);
                            }
                            let maximum = u32::from_be_bytes(
                                value.try_into().map_err(|_| Error::InvalidResponse)?,
                            );
                            details.insert(
                                "Maximum receive length advertisement".into(),
                                vec![if maximum == 0 {
                                    "Unlimited advertisement; local diagnostic limits still apply"
                                        .into()
                                } else {
                                    maximum.to_string()
                                }],
                            );
                        }
                        0x52 => {
                            details.insert(
                                "Implementation class UID advertisement".into(),
                                vec![uid(value)?],
                            );
                        }
                        0x55 => {
                            if value.is_empty()
                                || value.len() > 16
                                || !value
                                    .iter()
                                    .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
                            {
                                return Err(Error::InvalidResponse);
                            }
                            let value = std::str::from_utf8(value)
                                .map_err(|_| Error::InvalidResponse)?
                                .trim();
                            if value.is_empty() {
                                return Err(Error::InvalidResponse);
                            }
                            details.insert(
                                "Implementation version advertisement".into(),
                                vec![value.into()],
                            );
                        }
                        _ => (), // Unknown extension payloads are never retained or acted upon.
                    }
                }
                if !user_seen.contains(&0x51) || !user_seen.contains(&0x52) {
                    return Err(Error::InvalidResponse);
                }
            }
            _ => (),
        }
    }
    if seen != BTreeSet::from([0x10, 0x21, 0x50]) {
        return Err(Error::InvalidResponse);
    }
    Ok(details)
}
fn receive(session: &mut Session<'_>) -> Result<(u8, Vec<u8>), Error> {
    let header = session.exact(6)?;
    let length =
        u32::from_be_bytes(header[2..].try_into().map_err(|_| Error::InvalidResponse)?) as usize;
    if length > 16384 {
        return Err(Error::ByteLimit);
    }
    Ok((header[0], session.exact(length)?))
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
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&request())?;
    let (kind, body) = receive(&mut session)?;
    let mut details = match kind {
        2 => {
            let mut details = accepted(&body)?;
            details.insert("Association outcome".into(),vec!["Selected called AE ANY-SCP and calling AE CUMO accepted; this does not establish acceptance of other AE titles or access to any data service".into()]);
            let cleanup = session
                .send(&pdu(5, &[0; 4]))
                .and_then(|_| receive(&mut session))
                .and_then(|(kind, body)| {
                    if kind == 6 && body.len() == 4 {
                        Ok(())
                    } else {
                        Err(Error::InvalidResponse)
                    }
                });
            details.insert(
                "Association cleanup".into(),
                vec![match cleanup {
                    Ok(()) => "A-RELEASE confirmed".into(),
                    Err(error) => format!(
                        "Release not confirmed: {}; connection closed",
                        error.reason()
                    ),
                }],
            );
            details
        }
        3 => BTreeMap::from([(
            "Association rejection advertisement".into(),
            vec![rejection(&body)?],
        )]),
        _ => return Err(Error::InvalidResponse),
    };
    details.insert(
        "Transport".into(),
        vec![
            if endpoint.tls {
                "Previously identified TLS; trust not evaluated"
            } else {
                "Selected plaintext association profile"
            }
            .into(),
        ],
    );
    Ok(ResultRow{id:"native-dicom-ping".into(),title:"DICOM association and implementation advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned bounded DICOM UL association proposing only Verification SOP Class with Implicit VR Little Endian, fixed selected AE titles and local receive limits. Complete supported accept or typed rejection fields are required; mandatory unique application/presentation/user items and selected implementation fields are validated. Reserved fields and unknown extension data are ignored without retention. Accepted associations attempt A-RELEASE with an explicit cleanup outcome. A title-specific outcome does not establish universal AE acceptance, authentication policy or verified product/CVE exposure. No C-ECHO/DIMSE, patient/image/identifier query, storage, retrieval, move, write, credential or returned-target request was sent. Other SOP/transfer syntax enumeration remains pending".into(),recommendation:"Verify intended DICOM association, AE-title and transport policy independently; restrict service access without assuming metadata establishes medical-data authorization".into()})
}
// Fixed standard SOP/transfer-syntax proposals. Negotiation only: accepting a
// storage/query class never causes a storage/query/retrieve DIMSE operation.
const INVENTORY_SOPS: &[(&str, &str)] = &[
    ("Verification", "1.2.840.10008.1.1"),
    (
        "Computed Radiography Image Storage",
        "1.2.840.10008.5.1.4.1.1.1",
    ),
    (
        "Digital X-Ray Image Storage Presentation",
        "1.2.840.10008.5.1.4.1.1.1.1",
    ),
    ("CT Image Storage", "1.2.840.10008.5.1.4.1.1.2"),
    ("Enhanced CT Image Storage", "1.2.840.10008.5.1.4.1.1.2.1"),
    ("MR Image Storage", "1.2.840.10008.5.1.4.1.1.4"),
    ("Enhanced MR Image Storage", "1.2.840.10008.5.1.4.1.1.4.1"),
    ("Ultrasound Image Storage", "1.2.840.10008.5.1.4.1.1.6.1"),
    (
        "Secondary Capture Image Storage",
        "1.2.840.10008.5.1.4.1.1.7",
    ),
    (
        "Nuclear Medicine Image Storage",
        "1.2.840.10008.5.1.4.1.1.20",
    ),
    (
        "Positron Emission Tomography Image Storage",
        "1.2.840.10008.5.1.4.1.1.128",
    ),
    ("RT Image Storage", "1.2.840.10008.5.1.4.1.1.481.1"),
    ("RT Dose Storage", "1.2.840.10008.5.1.4.1.1.481.2"),
    ("RT Structure Set Storage", "1.2.840.10008.5.1.4.1.1.481.3"),
    ("RT Plan Storage", "1.2.840.10008.5.1.4.1.1.481.5"),
    ("Patient Root Query FIND", "1.2.840.10008.5.1.4.1.2.1.1"),
    ("Patient Root Query MOVE", "1.2.840.10008.5.1.4.1.2.1.2"),
    ("Patient Root Query GET", "1.2.840.10008.5.1.4.1.2.1.3"),
    ("Study Root Query FIND", "1.2.840.10008.5.1.4.1.2.2.1"),
    ("Study Root Query MOVE", "1.2.840.10008.5.1.4.1.2.2.2"),
    ("Study Root Query GET", "1.2.840.10008.5.1.4.1.2.2.3"),
    ("Modality Worklist FIND", "1.2.840.10008.5.1.4.31"),
];
const INVENTORY_SYNTAXES: &[&str] = &[
    "1.2.840.10008.1.2",
    "1.2.840.10008.1.2.1",
    "1.2.840.10008.1.2.2",
    "1.2.840.10008.1.2.4.50",
    "1.2.840.10008.1.2.4.70",
    "1.2.840.10008.1.2.5",
];
fn inventory_request(syntax: &str) -> Vec<u8> {
    let base = request();
    let mut body = base[6..74].to_vec();
    body.extend(item(0x10, APPLICATION));
    for (index, (_, sop)) in INVENTORY_SOPS.iter().enumerate() {
        let mut context = vec![(index * 2 + 1) as u8, 0, 0, 0];
        context.extend(item(0x30, sop.as_bytes()));
        context.extend(item(0x40, syntax.as_bytes()));
        body.extend(item(0x20, &context));
    }
    let mut user = item(0x51, &16384u32.to_be_bytes());
    user.extend(item(0x52, IMPLEMENTATION));
    body.extend(item(0x50, &user));
    pdu(1, &body)
}
fn inventory_accept(bytes: &[u8], offered: &str) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if bytes.len() < 68 || u16::from_be_bytes([bytes[0], bytes[1]]) != 1 {
        return Err(Error::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    let mut normalized = bytes[..68].to_vec();
    let mut outcomes = Vec::new();
    for (kind, body) in items(&bytes[68..])? {
        if kind != 0x21 {
            normalized.extend(item(kind, body));
            continue;
        }
        if body.len() < 4 || body[0] == 0 || body[0] % 2 == 0 || body[2] > 4 {
            return Err(Error::InvalidResponse);
        }
        let index = usize::from(body[0] / 2);
        if index >= INVENTORY_SOPS.len() || !seen.insert(index) {
            return Err(Error::InvalidResponse);
        }
        let transfer = items(&body[4..])?;
        if transfer.len() != 1 || transfer[0].0 != 0x40 {
            return Err(Error::InvalidResponse);
        }
        let syntax = uid(transfer[0].1)?;
        if body[2] == 0 && syntax != offered {
            return Err(Error::InvalidResponse);
        }
        outcomes.push(format!(
            "{} [{}]: {}",
            INVENTORY_SOPS[index].0,
            INVENTORY_SOPS[index].1,
            if body[2] == 0 {
                format!("accepted; selected transfer syntax {syntax}")
            } else {
                format!("rejected (result {})", body[2])
            }
        ));
    }
    if seen.len() != INVENTORY_SOPS.len() {
        return Err(Error::InvalidResponse);
    }
    // Reuse mandatory application/user-info validation after separately
    // validating every real presentation result above.
    let mut context = vec![1, 0, 0, 0];
    context.extend(item(0x40, IMPLICIT_LE));
    normalized.extend(item(0x21, &context));
    let mut details = accepted(&normalized)?;
    details.remove("Verification presentation context");
    details.insert("SOP presentation results".into(), outcomes);

    Ok(details)
}
/// Actual standard SOP-class and transfer-syntax negotiation inventory.
pub fn inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let deadline = crate::native_wire::deadline(timeout);
    let mut details = BTreeMap::new();
    let mut observed = false;
    for syntax in INVENTORY_SYNTAXES {
        let exchange = (|| {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            session.send(&inventory_request(syntax))?;
            let (kind, body) = receive(&mut session)?;
            match kind {
                2 => {
                    let mut parsed = inventory_accept(&body, syntax)?;
                    let outcomes = parsed
                        .remove("SOP presentation results")
                        .unwrap_or_default();
                    let cleanup = session
                        .send(&pdu(5, &[0; 4]))
                        .and_then(|_| receive(&mut session));
                    let released = matches!(cleanup, Ok((6, ref body)) if body == &[0;4]);
                    Ok((outcomes, parsed, released))
                }
                3 => Ok((vec![rejection(&body)?], BTreeMap::new(), true)),
                _ => Err(Error::InvalidResponse),
            }
        })();
        match exchange {
            Ok((outcomes, metadata, released)) => {
                observed |= !metadata.is_empty();
                details.extend(metadata);
                details.insert(format!("Transfer syntax {syntax}"), outcomes);
                if !released {
                    details.insert(
                        "Cleanup".into(),
                        vec!["Some association releases unconfirmed; transports closed".into()],
                    );
                }
            }
            Err(error) => {
                details.insert(
                    format!("Transfer syntax {syntax}"),
                    vec![format!("Not assessed: {}", error.reason())],
                );
                if matches!(error, Error::Cancelled | Error::Deadline) {
                    break;
                }
            }
        }
    }
    Ok(ResultRow {id:"native-dicom-info".into(),title:"DICOM SOP and transfer-syntax inventory".into(),
        status:if observed {"observed"} else {"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"Six pinned associations test each of 22 standard verification/storage/query SOP classes separately against six standard transfer syntaxes, under one deadline with unique correlated context results. Every SOP/syntax combination is explicitly proposed; results are advertisements for this AE pair and fixed dictionary only. No patient/image query, C-STORE, retrieval, movement, credential or returned-target request is sent".into(),
        recommendation:"Validate expected SOP/transfer-syntax support and AE access policy against the server conformance statement".into()})
}

#[cfg(test)]
#[path = "native_dicom_tests.rs"]
mod tests;
