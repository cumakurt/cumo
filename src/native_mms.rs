// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit ISO-on-TCP MMS Identify only; no process variables, files or controls.
use crate::{
    native_der::{Der, tlv, unsigned},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};

const MAX_MESSAGE: usize = 8192;
const MMS_PDU_LIMIT: u32 = 4096;
const SELECTOR: &[u8] = &[0, 1];
const PRESENTATION_SELECTOR: &[u8] = &[0, 0, 0, 1];
const ACSE_CONTEXT: u8 = 1;
const MMS_CONTEXT: u8 = 3;
type Fields<'a> = BTreeMap<u8, &'a [u8]>;

fn fields(bytes: &[u8]) -> Result<Fields<'_>, Error> {
    let mut cursor = Der { bytes, at: 0 };
    let mut fields = BTreeMap::new();
    while cursor.at < bytes.len() {
        if fields.len() == 16 {
            return Err(Error::ByteLimit);
        }
        let (tag, value) = cursor.take()?;
        if fields.insert(tag, value).is_some() {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(fields)
}
fn field<'a>(fields: &Fields<'a>, tag: u8) -> Result<&'a [u8], Error> {
    fields.get(&tag).copied().ok_or(Error::InvalidResponse)
}
fn single(bytes: &[u8], tag: u8) -> Result<&[u8], Error> {
    let mut cursor = Der { bytes, at: 0 };
    let value = cursor.expected(tag)?;
    cursor.done()?;
    Ok(value)
}
fn number(tag: u8, value: u32) -> Vec<u8> {
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(3);
    let mut content = Vec::new();
    if bytes[start] & 128 != 0 {
        content.push(0);
    }
    content.extend(&bytes[start..]);
    tlv(tag, &content)
}
fn oid(arcs: &[u32]) -> Vec<u8> {
    let mut out = vec![(arcs[0] * 40 + arcs[1]) as u8];
    for arc in &arcs[2..] {
        let mut digits = vec![(*arc & 127) as u8];
        let mut remaining = *arc >> 7;
        while remaining > 0 {
            digits.push((remaining as u8 & 127) | 128);
            remaining >>= 7;
        }
        out.extend(digits.into_iter().rev());
    }
    out
}
fn mms_syntax() -> Vec<u8> {
    oid(&[1, 0, 9506, 2, 1])
}
fn mms_application() -> Vec<u8> {
    oid(&[1, 0, 9506, 2, 3])
}
fn acse_syntax() -> Vec<u8> {
    oid(&[2, 2, 1, 0, 1])
}
fn ber_syntax() -> Vec<u8> {
    oid(&[2, 1, 1])
}
fn joined(parts: impl IntoIterator<Item = Vec<u8>>) -> Vec<u8> {
    parts.into_iter().flatten().collect()
}
fn presentation(context: u8, payload: &[u8]) -> Vec<u8> {
    tlv(
        0x61,
        &tlv(
            0x30,
            &joined([number(2, context.into()), tlv(0xa0, payload)]),
        ),
    )
}
fn presentation_payload(bytes: &[u8], context: u8) -> Result<&[u8], Error> {
    let list = single(single(bytes, 0x61)?, 0x30)?;
    let mut cursor = Der { bytes: list, at: 0 };
    if list.first() == Some(&6) && cursor.expected(6)? != ber_syntax() {
        return Err(Error::InvalidResponse);
    }
    if unsigned(cursor.expected(2)?)? != u32::from(context) {
        return Err(Error::InvalidResponse);
    }
    let payload = cursor.expected(0xa0)?;
    cursor.done()?;
    Ok(payload)
}
fn initiate_request() -> Vec<u8> {
    // ParameterSupportOptions has eleven named bits; none are needed by Identify.
    // ServiceSupportOptions has 85 named bits; advertise only Identify (bit 2).
    let mut services = vec![3, 0x20];
    services.resize(12, 0);
    let detail = joined([number(0x80, 1), tlv(0x81, &[5, 0, 0]), tlv(0x82, &services)]);
    tlv(
        0xa8,
        &joined([
            number(0x80, MMS_PDU_LIMIT),
            number(0x81, 1),
            number(0x82, 1),
            number(0x83, 5),
            tlv(0xa4, &detail),
        ]),
    )
}
fn associate_request() -> Vec<u8> {
    // EXTERNAL indirect-reference names the separately negotiated MMS context.
    let external = tlv(
        0x28,
        &joined([
            number(2, MMS_CONTEXT.into()),
            tlv(0xa0, &initiate_request()),
        ]),
    );
    let aarq = tlv(
        0x60,
        &joined([tlv(0xa1, &tlv(6, &mms_application())), tlv(0xbe, &external)]),
    );
    let contexts = [(ACSE_CONTEXT, acse_syntax()), (MMS_CONTEXT, mms_syntax())]
        .into_iter()
        .map(|(id, syntax)| {
            tlv(
                0x30,
                &joined([
                    number(2, id.into()),
                    tlv(6, &syntax),
                    tlv(0x30, &tlv(6, &ber_syntax())),
                ]),
            )
        })
        .collect::<Vec<_>>();
    let normal = joined([
        tlv(0x81, PRESENTATION_SELECTOR),
        tlv(0x82, PRESENTATION_SELECTOR),
        tlv(0xa4, &joined(contexts)),
        presentation(ACSE_CONTEXT, &aarq),
    ]);
    tlv(
        0x31,
        &joined([tlv(0xa0, &number(0x80, 1)), tlv(0xa2, &normal)]),
    )
}
fn session_item(tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if payload.len() < 255 {
        out.push(payload.len() as u8);
    } else {
        out.push(255);
        out.extend((payload.len() as u16).to_be_bytes());
    }
    out.extend(payload);
    out
}
fn session_connect(payload: &[u8]) -> Vec<u8> {
    let negotiation = joined([session_item(0x13, &[0]), session_item(0x16, &[2])]);
    session_item(
        13,
        &joined([
            session_item(5, &negotiation),
            session_item(20, &[0, 2]),
            session_item(51, SELECTOR),
            session_item(52, SELECTOR),
            session_item(193, payload),
        ]),
    )
}
fn session_fields(bytes: &[u8]) -> Result<Fields<'_>, Error> {
    let mut at = 0;
    let mut out = BTreeMap::new();
    while at < bytes.len() {
        if out.len() == 16 {
            return Err(Error::ByteLimit);
        }
        let tag = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        at += 1;
        let first = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        at += 1;
        let size = if first == 255 {
            let raw = bytes.get(at..at + 2).ok_or(Error::InvalidResponse)?;
            at += 2;
            usize::from(u16::from_be_bytes([raw[0], raw[1]]))
        } else {
            usize::from(first)
        };
        let value = bytes.get(at..at + size).ok_or(Error::InvalidResponse)?;
        at += size;
        if out.insert(tag, value).is_some() {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(out)
}
fn session_payload(bytes: &[u8], kind: u8) -> Result<&[u8], Error> {
    let envelope = session_fields(bytes)?;
    if envelope.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    let parameters = session_fields(field(&envelope, kind)?)?;
    for (tag, value) in &parameters {
        match *tag {
            5 => {
                let negotiated = session_fields(value)?;
                if negotiated.len() != 2
                    || field(&negotiated, 19)? != [0]
                    || field(&negotiated, 22)? != [2]
                {
                    return Err(Error::InvalidResponse);
                }
            }
            20 if *value == [0, 2] => {}
            51 | 52 if value.len() <= 16 => {}
            17 if kind == 10 && *value == [1] => {}
            193 => {}
            _ => return Err(Error::InvalidResponse),
        }
    }
    if kind == 14 && (!parameters.contains_key(&5) || !parameters.contains_key(&20)) {
        return Err(Error::InvalidResponse);
    }
    field(&parameters, 193)
}
fn bits(bytes: &[u8], maximum: usize) -> Result<usize, Error> {
    let unused = usize::from(*bytes.first().ok_or(Error::InvalidResponse)?);
    if unused > 7 || bytes.len() == 1 && unused != 0 || bytes.len() > maximum + 1 {
        return Err(Error::InvalidResponse);
    }
    if unused > 0 && bytes.last().is_some_and(|b| b & ((1 << unused) - 1) != 0) {
        return Err(Error::InvalidResponse);
    }
    Ok((bytes.len() - 1) * 8 - unused)
}
#[derive(Debug, PartialEq)]
struct Negotiated {
    max_pdu: u32,
    identify: bool,
}
fn initiated(bytes: &[u8]) -> Result<Negotiated, Error> {
    let top = fields(single(bytes, 0xa9)?)?;
    if top.keys().any(|tag| !matches!(tag, 0x80..=0x83 | 0xa4)) {
        return Err(Error::InvalidResponse);
    }
    for tag in [0x81, 0x82] {
        if unsigned(field(&top, tag)?)? != 1 {
            return Err(Error::InvalidResponse);
        }
    }
    let max_pdu = top
        .get(&0x80)
        .map(|value| unsigned(value))
        .transpose()?
        .unwrap_or(MMS_PDU_LIMIT);
    if max_pdu < 128 {
        return Err(Error::InvalidResponse);
    }
    if let Some(nesting) = top.get(&0x83)
        && unsigned(nesting)? > 5
    {
        return Err(Error::InvalidResponse);
    }
    let detail = fields(field(&top, 0xa4)?)?;
    if detail.len() != 3 || unsigned(field(&detail, 0x80)?)? != 1 {
        return Err(Error::InvalidResponse);
    }
    if bits(field(&detail, 0x81)?, 2)? > 11 {
        return Err(Error::InvalidResponse);
    }
    let services = field(&detail, 0x82)?;
    let count = bits(services, 11)?;
    if !(3..=85).contains(&count) {
        return Err(Error::InvalidResponse);
    }
    Ok(Negotiated {
        max_pdu: max_pdu.min(MMS_PDU_LIMIT),
        identify: services[1] & 0x20 != 0,
    })
}
fn association(bytes: &[u8]) -> Result<Negotiated, Error> {
    let cp = fields(single(bytes, 0x31)?)?;
    if cp.len() != 2 || unsigned(single(field(&cp, 0xa0)?, 0x80)?)? != 1 {
        return Err(Error::InvalidResponse);
    }
    let normal = fields(field(&cp, 0xa2)?)?;
    if normal
        .keys()
        .any(|tag| !matches!(tag, 0x80 | 0x83 | 0xa5 | 0x61))
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(version) = normal.get(&0x80) {
        bits(version, 1)?;
    }
    if let Some(selector) = normal.get(&0x83)
        && *selector != PRESENTATION_SELECTOR
    {
        return Err(Error::InvalidResponse);
    }
    let mut accepted = Der {
        bytes: field(&normal, 0xa5)?,
        at: 0,
    };
    for _ in 0..2 {
        let result = fields(accepted.expected(0x30)?)?;
        if result.len() != 2
            || unsigned(field(&result, 0x80)?)? != 0
            || field(&result, 0x81)? != ber_syntax()
        {
            return Err(Error::InvalidResponse);
        }
    }
    accepted.done()?;
    let encoded = tlv(0x61, field(&normal, 0x61)?);
    let aare = fields(single(presentation_payload(&encoded, ACSE_CONTEXT)?, 0x61)?)?;
    if aare.keys().any(|tag| !matches!(tag, 0xa1..=0xa8 | 0xbe))
        || single(field(&aare, 0xa1)?, 6)? != mms_application()
    {
        return Err(Error::InvalidResponse);
    }
    if unsigned(single(field(&aare, 0xa2)?, 2)?)? != 0 {
        return Err(Error::InvalidResponse);
    }
    let diagnostic = fields(field(&aare, 0xa3)?)?;
    if diagnostic.len() != 1 || !diagnostic.contains_key(&0xa1) && !diagnostic.contains_key(&0xa2) {
        return Err(Error::InvalidResponse);
    }
    if unsigned(single(
        diagnostic
            .values()
            .next()
            .copied()
            .ok_or(Error::InvalidResponse)?,
        2,
    )?)? != 0
    {
        return Err(Error::InvalidResponse);
    }
    let external = fields(single(field(&aare, 0xbe)?, 0x28)?)?;
    if external.keys().any(|tag| !matches!(tag, 2 | 6 | 0xa0))
        || unsigned(field(&external, 2)?)? != u32::from(MMS_CONTEXT)
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(syntax) = external.get(&6)
        && *syntax != mms_syntax()
    {
        return Err(Error::InvalidResponse);
    }
    initiated(field(&external, 0xa0)?)
}
fn identity(bytes: &[u8], invoke: u32) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut response = Der {
        bytes: single(bytes, 0xa1)?,
        at: 0,
    };
    if unsigned(response.expected(2)?)? != invoke {
        return Err(Error::InvalidResponse);
    }
    let values = fields(response.expected(0xa2)?)?;
    response.done()?;
    if values.keys().any(|tag| !matches!(tag, 0x80..=0x82 | 0xa3)) {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::new();
    for (tag, name) in [
        (0x80, "Vendor advertisement"),
        (0x81, "Model advertisement"),
        (0x82, "Revision advertisement"),
    ] {
        let value = field(&values, tag)?;
        if value.len() > 256 || !value.iter().all(|b| (0x20..=0x7e).contains(b)) {
            return Err(Error::InvalidResponse);
        }
        details.insert(
            name.into(),
            vec![
                std::str::from_utf8(value)
                    .map_err(|_| Error::InvalidResponse)?
                    .into(),
            ],
        );
    }
    if details
        .values()
        .all(|values: &Vec<String>| values[0].is_empty())
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(syntaxes) = values.get(&0xa3) {
        let mut cursor = Der {
            bytes: syntaxes,
            at: 0,
        };
        let mut count = 0;
        while cursor.at < syntaxes.len() {
            let value = cursor.expected(6)?;
            if count == 8 || !valid_oid(value) {
                return Err(Error::InvalidResponse);
            }
            count += 1;
        }
        details.insert(
            "Abstract syntax advertisement count".into(),
            vec![count.to_string()],
        );
    }
    Ok(details)
}
fn valid_oid(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 32 {
        return false;
    }
    let mut first_digit = true;
    for byte in bytes {
        if first_digit && *byte == 0x80 {
            return false;
        }
        first_digit = byte & 128 == 0;
    }
    first_digit
}
fn tpkt(payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![3, 0];
    bytes.extend(((payload.len() + 4) as u16).to_be_bytes());
    bytes.extend(payload);
    bytes
}
fn receive_tpkt(session: &mut Session<'_>, maximum: usize) -> Result<Vec<u8>, Error> {
    let header = session.exact(4)?;
    let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
    if header[..2] != [3, 0] || length < 7 || length > maximum {
        return Err(Error::InvalidResponse);
    }
    session.exact(length - 4)
}
fn connection_request(reference: u16) -> Vec<u8> {
    let mut header = vec![0xe0, 0, 0];
    header.extend(reference.to_be_bytes());
    header.push(0);
    header.extend(joined([
        session_item(0xc1, SELECTOR),
        session_item(0xc2, SELECTOR),
        session_item(0xc0, &[10]),
    ]));
    let mut bytes = vec![header.len() as u8];
    bytes.extend(header);
    tpkt(&bytes)
}
fn connection_confirm(bytes: &[u8], reference: u16) -> Result<usize, Error> {
    if bytes.len() < 7
        || usize::from(bytes[0]) + 1 != bytes.len()
        || bytes[1] != 0xd0
        || bytes[2..4] != reference.to_be_bytes()
        || bytes[4..6] == [0, 0]
        || bytes[6] != 0
    {
        return Err(Error::InvalidResponse);
    }
    let options = session_fields(&bytes[7..])?;
    if options.keys().any(|tag| !matches!(tag, 0xc0..=0xc2)) {
        return Err(Error::InvalidResponse);
    }
    for tag in [0xc1, 0xc2] {
        if let Some(selector) = options.get(&tag)
            && *selector != SELECTOR
        {
            return Err(Error::InvalidResponse);
        }
    }
    let exponent = options.get(&0xc0).map_or(Ok(7), |value| {
        if value.len() == 1 {
            Ok(value[0])
        } else {
            Err(Error::InvalidResponse)
        }
    })?;
    if !(7..=10).contains(&exponent) {
        return Err(Error::InvalidResponse);
    }
    Ok(1usize << exponent)
}
fn send_data(session: &mut Session<'_>, bytes: &[u8], tpdu: usize) -> Result<(), Error> {
    if bytes.is_empty() || bytes.len() > MAX_MESSAGE || bytes.len().div_ceil(tpdu - 3) > 16 {
        return Err(Error::ByteLimit);
    }
    let count = bytes.len().div_ceil(tpdu - 3);
    for (index, part) in bytes.chunks(tpdu - 3).enumerate() {
        let mut payload = vec![2, 0xf0, if index + 1 == count { 128 } else { 0 }];
        payload.extend(part);
        session.send(&tpkt(&payload))?;
    }
    Ok(())
}
fn receive_data(session: &mut Session<'_>, tpdu: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for _ in 0..16 {
        let payload = receive_tpkt(session, tpdu + 4)?;
        if payload.len() < 4
            || payload[..2] != [2, 0xf0]
            || !matches!(payload[2], 0 | 128)
            || out.len() + payload.len() - 3 > MAX_MESSAGE
        {
            return Err(Error::InvalidResponse);
        }
        out.extend(&payload[3..]);
        if payload[2] == 128 {
            return Ok(out);
        }
    }
    Err(Error::ByteLimit)
}
fn data(payload: &[u8], context: u8) -> Vec<u8> {
    // ISO session data: Give-Tokens SPDU followed by Data-Transfer SPDU.
    let mut bytes = vec![1, 0, 1, 0];
    bytes.extend(presentation(context, payload));
    bytes
}
fn mms_payload(bytes: &[u8]) -> Result<&[u8], Error> {
    presentation_payload(
        bytes
            .strip_prefix(&[1, 0, 1, 0])
            .ok_or(Error::InvalidResponse)?,
        MMS_CONTEXT,
    )
}
fn cleanup(session: &mut Session<'_>, tpdu: usize) -> Result<(), Error> {
    send_data(session, &data(&tlv(0x8b, &[]), MMS_CONTEXT), tpdu)?;
    if !single(mms_payload(&receive_data(session, tpdu)?)?, 0x8c)?.is_empty() {
        return Err(Error::InvalidResponse);
    }
    let release = presentation(ACSE_CONTEXT, &tlv(0x62, &number(0x80, 0)));
    send_data(
        session,
        &session_item(9, &session_item(193, &release)),
        tpdu,
    )?;
    let disconnected = receive_data(session, tpdu)?;
    let response = presentation_payload(session_payload(&disconnected, 10)?, ACSE_CONTEXT)?;
    if !single(response, 0x63)?.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row = ResultRow { id: "native-mms-identify".into(), title: "MMS vendor, model and revision advertisements".into(), status: "not_assessed".into(), severity: "info".into(), details: BTreeMap::new(), evidence: "Explicit read-only MMS profile using one selected pinned ISO-on-TCP connection, default TSAP/session selector 1 and presentation selector 1, ACSE normal-mode association and one fresh-invoke Identify. Complete bounded TPKT/COTP segmentation, session negotiation, both accepted BER presentation contexts, matching MMS application context, version/limits and Identify support are required. Only canonical definite-length ASN.1 and visible vendor/model/revision strings are supported. At most sixteen transport fragments per message, 8-KiB assembled messages and a 4-KiB MMS PDU are accepted within the original cancellable deadline. Identity strings are unverified peer advertisements, not installed firmware/OS, trusted vendor identity or vulnerability proof. No process-variable read, name enumeration, dataset, report subscription, file, credential, write, control, restart or returned-target request is sent. After a valid Identify, MMS Conclude and ACSE/session release are attempted; any failure remains explicit and closing the socket releases the connection. Existing TLS is retained without plaintext fallback".into(), recommendation: "Compare advertised identity with trusted device inventory and verify intended management-network and association access policy".into() };
    let outcome = (|| {
        if !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut random = [0; 6];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Crypto)?;
        let reference = u16::from_be_bytes([random[0], random[1]]).max(1);
        let invoke =
            (u32::from_be_bytes([random[2], random[3], random[4], random[5]]) & 0x7fff_ffff).max(1);
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&connection_request(reference))?;
        let tpdu = connection_confirm(&receive_tpkt(&mut session, 256)?, reference)?;
        send_data(&mut session, &session_connect(&associate_request()), tpdu)?;
        let response = receive_data(&mut session, tpdu)?;
        let negotiated = association(session_payload(&response, 14)?)?;
        row.details.insert(
            "Association profile".into(),
            vec![format!(
                "MMS version 1; negotiated receive limit {}; Identify supported {}",
                negotiated.max_pdu, negotiated.identify
            )],
        );
        if !negotiated.identify {
            return Err(Error::InvalidResponse);
        }
        let identify = tlv(0xa0, &joined([number(2, invoke), tlv(0x82, &[])]));
        if identify.len() > negotiated.max_pdu as usize {
            return Err(Error::ByteLimit);
        }
        send_data(&mut session, &data(&identify, MMS_CONTEXT), tpdu)?;
        let response = receive_data(&mut session, tpdu)?;
        let payload = mms_payload(&response)?;
        if payload.len() > MMS_PDU_LIMIT as usize {
            return Err(Error::ByteLimit);
        }
        row.details.extend(identity(payload, invoke)?);
        row.status = "observed".into();
        row.details.insert("Cleanup".into(), vec![match cleanup(&mut session, tpdu) { Ok(()) => "MMS Conclude and ACSE/session release completed; TCP connection closed".into(), Err(error) => format!("Protocol release incomplete: {}; TCP connection closed; earlier Identify retained", error.reason()) }]);
        Ok::<(), Error>(())
    })();
    if let Err(error) = outcome {
        row.details.insert("Remaining assessment".into(), vec![format!("{}; unsupported/partial/rejected exchanges do not establish device identity; connection closed", error.reason())]);
    }
    row
}
#[cfg(test)]
#[path = "native_mms_tests.rs"]
mod tests;
