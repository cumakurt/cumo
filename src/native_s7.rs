// SPDX-License-Identifier: AGPL-3.0-only
//! ISO-on-TCP setup and two fixed system-identification lists; never process memory or control.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::{Duration, Instant},
};
type Details = BTreeMap<String, Vec<String>>;
fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn tpkt(body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![3, 0];
    bytes.extend(((body.len() + 4) as u16).to_be_bytes());
    bytes.extend(body);
    bytes
}
fn receive_tpkt(session: &mut Session<'_>, limit: usize) -> Result<Vec<u8>, Error> {
    let header = session.exact(4)?;
    let length = word(&header, 2)? as usize;
    if header[..2] != [3, 0] || !(7..=limit.min(4096)).contains(&length) {
        return Err(Error::InvalidResponse);
    }
    session.exact(length - 4)
}
fn connect_request(reference: u16, tsap: u16) -> Vec<u8> {
    let mut body = vec![17, 0xe0, 0, 0];
    body.extend(reference.to_be_bytes());
    body.extend([0, 0xc1, 2, 1, 0, 0xc2, 2]);
    body.extend(tsap.to_be_bytes());
    body.extend([0xc0, 1, 10]);
    tpkt(&body)
}
fn confirm(bytes: &[u8], reference: u16) -> Result<usize, Error> {
    if bytes.len() < 7
        || bytes[0] as usize + 1 != bytes.len()
        || bytes[1] != 0xd0
        || word(bytes, 2)? != reference
        || word(bytes, 4)? == 0
        || bytes[6] != 0
    {
        return Err(Error::InvalidResponse);
    }
    let mut at = 7;
    let mut size = 128;
    let mut seen = BTreeSet::new();
    while at < bytes.len() {
        let header = bytes.get(at..at + 2).ok_or(Error::InvalidResponse)?;
        let tag = header[0];
        let length = header[1] as usize;
        at += 2;
        let value = bytes.get(at..at + length).ok_or(Error::InvalidResponse)?;
        at += length;
        if matches!(tag, 0xc0..=0xc2) && !seen.insert(tag) {
            return Err(Error::InvalidResponse);
        }
        match tag {
            0xc0 => {
                if value.len() != 1 || !(7..=10).contains(&value[0]) {
                    return Err(Error::InvalidResponse);
                }
                size = 1usize << value[0];
            }
            0xc1 | 0xc2 if value.len() != 2 => return Err(Error::InvalidResponse),
            _ => {}
        }
    }
    Ok(size)
}
fn data_packet(bytes: &[u8]) -> Vec<u8> {
    let mut body = vec![2, 0xf0, 0x80];
    body.extend(bytes);
    tpkt(&body)
}
fn receive_data(session: &mut Session<'_>, tpdu: usize, limit: usize) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    for _ in 0..16 {
        let bytes = receive_tpkt(session, tpdu + 4)?;
        if bytes.len() < 3
            || bytes[..2] != [2, 0xf0]
            || !matches!(bytes[2], 0 | 128)
            || out.len() + bytes.len() - 3 > limit
        {
            return Err(Error::InvalidResponse);
        }
        out.extend(&bytes[3..]);
        if bytes[2] == 128 {
            return Ok(out);
        }
    }
    Err(Error::ByteLimit)
}
fn pdu(kind: u8, reference: u16, parameters: &[u8], data: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0x32, kind, 0, 0];
    bytes.extend(reference.to_be_bytes());
    bytes.extend((parameters.len() as u16).to_be_bytes());
    bytes.extend((data.len() as u16).to_be_bytes());
    bytes.extend(parameters);
    bytes.extend(data);
    bytes
}
struct Pdu<'a> {
    kind: u8,
    error: u16,
    parameters: &'a [u8],
    data: &'a [u8],
}
fn parse_pdu(bytes: &[u8], reference: u16) -> Result<Pdu<'_>, Error> {
    if bytes.len() < 10 || bytes[0] != 0x32 || bytes[2..4] != [0, 0] || word(bytes, 4)? != reference
    {
        return Err(Error::InvalidResponse);
    }
    let header = match bytes[1] {
        3 => 12,
        7 => 10,
        _ => return Err(Error::InvalidResponse),
    };
    let parameters = word(bytes, 6)? as usize;
    let data = word(bytes, 8)? as usize;
    if parameters > 64 || header + parameters + data != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(Pdu {
        kind: bytes[1],
        error: if header == 12 { word(bytes, 10)? } else { 0 },
        parameters: &bytes[header..header + parameters],
        data: &bytes[header + parameters..],
    })
}
fn setup(bytes: &[u8], reference: u16) -> Result<Result<usize, u16>, Error> {
    let reply = parse_pdu(bytes, reference)?;
    if reply.kind != 3 {
        return Err(Error::InvalidResponse);
    }
    if reply.error != 0 {
        return Ok(Err(reply.error));
    }
    if reply.parameters.len() != 8
        || reply.parameters[..2] != [0xf0, 0]
        || !reply.data.is_empty()
        || word(reply.parameters, 2)? != 1
        || word(reply.parameters, 4)? != 1
    {
        return Err(Error::InvalidResponse);
    }
    let length = word(reply.parameters, 6)? as usize;
    if !(128..=960).contains(&length) {
        return Err(Error::InvalidResponse);
    }
    Ok(Ok(length))
}
enum List {
    Complete(Vec<u8>),
    Denied(u16, u8),
}
fn query(
    session: &mut Session<'_>,
    tpdu: usize,
    limit: usize,
    reference: &mut u16,
    id: u16,
) -> Result<List, Error> {
    let mut sequence = 0;
    let mut result = Vec::new();
    for unit in 0..8 {
        let first = unit == 0;
        let mut parameters = vec![
            0,
            1,
            0x12,
            if first { 4 } else { 8 },
            if first { 0x11 } else { 0x12 },
            0x44,
            1,
            sequence,
        ];
        let data = if first {
            let mut bytes = vec![0xff, 9, 0, 4];
            bytes.extend(id.to_be_bytes());
            bytes.extend([0, 0]);
            bytes
        } else {
            parameters.extend([0, 0, 0, 0]);
            vec![0x0a, 0, 0, 0]
        };
        *reference = reference.wrapping_add(1);
        session.send(&data_packet(&pdu(7, *reference, &parameters, &data)))?;
        let bytes = receive_data(session, tpdu, limit)?;
        let reply = parse_pdu(&bytes, *reference)?;
        if reply.kind != 7
            || reply.parameters.len() != 12
            || reply.parameters[..7] != [0, 1, 0x12, 8, 0x12, 0x84, 1]
            || reply.data.len() < 4
            || !matches!(reply.parameters[9], 0 | 1)
        {
            return Err(Error::InvalidResponse);
        }
        let error = word(reply.parameters, 10)?;
        let returned = reply.data[0];
        if word(reply.data, 2)? as usize != reply.data.len() - 4 {
            return Err(Error::InvalidResponse);
        }
        if error != 0 || returned != 0xff {
            return Ok(List::Denied(error, returned));
        }
        if reply.data[1] != 9 {
            return Err(Error::InvalidResponse);
        }
        let value = if first {
            if reply.data.len() < 8 || word(reply.data, 4)? != id || word(reply.data, 6)? != 0 {
                return Err(Error::InvalidResponse);
            }
            &reply.data[8..]
        } else {
            &reply.data[4..]
        };
        if value.is_empty() || result.len() + value.len() > 8192 {
            return Err(Error::ByteLimit);
        }
        result.extend(value);
        if reply.parameters[9] == 0 {
            return Ok(List::Complete(result));
        }
        sequence = reply.parameters[7];
        if sequence == 0 {
            return Err(Error::InvalidResponse);
        }
    }
    Err(Error::ByteLimit)
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    if !bytes[end..].iter().all(|b| matches!(b, 0 | b' '))
        || !bytes[..end]
            .iter()
            .all(|b| b.is_ascii_graphic() || *b == b' ')
    {
        return Err(Error::InvalidResponse);
    }
    Ok(std::str::from_utf8(&bytes[..end])
        .map_err(|_| Error::InvalidResponse)?
        .trim()
        .into())
}
fn identity(bytes: &[u8], id: u16) -> Result<Details, Error> {
    if bytes.len() < 4 {
        return Err(Error::InvalidResponse);
    }
    let size = word(bytes, 0)? as usize;
    let count = word(bytes, 2)? as usize;
    if count > 32 || size != if id == 0x11 { 28 } else { 34 } || 4 + size * count != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    let mut details = Details::new();
    let mut seen = BTreeSet::new();
    for record in bytes[4..].chunks_exact(size) {
        let index = word(record, 0)?;
        if !seen.insert(index) {
            return Err(Error::InvalidResponse);
        }
        if id == 0x11 {
            match index {
                1 | 6 => {
                    let value = text(&record[2..22])?;
                    if !value.is_empty() {
                        details.insert(
                            if index == 1 {
                                "Module order-code advertisement"
                            } else {
                                "Basic hardware advertisement"
                            }
                            .into(),
                            vec![value],
                        );
                    }
                }
                7 if record[24] == b'V' => {
                    details.insert(
                        "Basic firmware version advertisement".into(),
                        vec![format!("{}.{}.{}", record[25], record[26], record[27])],
                    );
                }
                _ => {}
            }
        } else if let Some(name) = match index {
            1 => Some("System name advertisement"),
            2 => Some("Module name advertisement"),
            4 => Some("Copyright advertisement"),
            7 => Some("Module type advertisement"),
            _ => None,
        } {
            let value = text(&record[2..])?;
            if !value.is_empty() {
                details.insert(name.into(), vec![value]);
            }
        }
    }
    details.insert(format!("SZL 0x{id:04x} coverage"),vec![format!("{count} complete fixed-size records parsed; serials, location, project/system tags, memory-card identity and unknown fields discarded")]);
    Ok(details)
}
fn profile(
    endpoint: Endpoint<'_>,
    timeout: Instant,
    active: &mut dyn FnMut() -> bool,
    tsap: u16,
    client: u16,
    mut reference: u16,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, timeout, active)?;
    session.send(&connect_request(client, tsap))?;
    let tpdu = confirm(&receive_tpkt(&mut session, 256)?, client)?;
    let mut details = Details::from([(
        "Selected connection profile".into(),
        vec![format!(
            "rack=0; slot={}; calling_TSAP=0x0100; called_TSAP=0x{tsap:04x}; TPDU_limit={tpdu}",
            tsap & 31
        )],
    )]);
    let result: Result<(), Error> = (|| {
        reference = reference.wrapping_add(1);
        let mut parameters = vec![0xf0, 0, 0, 1, 0, 1];
        parameters.extend(960u16.to_be_bytes());
        session.send(&data_packet(&pdu(1, reference, &parameters, &[])))?;
        let reply = receive_data(&mut session, tpdu, 960)?;
        let limit = match setup(&reply, reference)? {
            Ok(limit) => limit,
            Err(code) => {
                details.insert("Setup assessment".into(),vec![format!("S7 setup rejected with error 0x{code:04x}; no identification list requested")]);
                return Ok(());
            }
        };
        details.insert(
            "Negotiated PDU length advertisement".into(),
            vec![limit.to_string()],
        );
        for id in [0x11, 0x1c] {
            match query(&mut session, tpdu, limit, &mut reference, id)? {
                List::Complete(bytes) => details.extend(identity(&bytes, id)?),
                List::Denied(error, returned) => {
                    details.insert(format!("SZL 0x{id:04x} assessment"),vec![format!("Not assessed: parameter error=0x{error:04x}; return code=0x{returned:02x}; access policy not inferred")]);
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        details.insert(
            "Incomplete assessment".into(),
            vec![format!(
                "{}; completed advertisements retained and further requests stopped",
                error.reason()
            )],
        );
    }
    let observed = details
        .keys()
        .any(|key| key.ends_with("advertisement") && key != "Negotiated PDU length advertisement");
    Ok(ResultRow{id:"native-s7-info".into(),title:"S7 fixed system-identification advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"Pinned cancellable ISO-on-TCP association with selected rack-0/slot-2 then optional slot-1 connection profiles, one overall deadline and no fallback after a confirmed association. Complete TPKT/COTP class-0 reference/length checks, bounded COTP segmentation, correlated S7 PDU references, setup and two fixed read-only SZL lists (0x0011/0x001C, index 0) are required. At most eight data units per list and 8192 list bytes are accepted; only the exact current-list continuation is sent. Serial, location, project/system tags, memory-card identifiers and unknown contents are discarded. Advertisements do not prove manufacturer, installed OS, firmware authenticity, access policy, process state or vulnerability exposure. No process/data-block/register memory, program contents, password, CPU RUN/STOP/reset, clock update, download/upload or controller configuration operation is requested. The association temporarily consumes a connection slot and closes with the transport; observed TLS wrapping is preserved".into(),recommendation:"Review intended controller metadata exposure and independently verify trusted inventory, segmentation, authorization and maintenance policy".into()})
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let deadline = crate::native_wire::deadline(timeout);
    let mut nonce = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(|_| Error::Crypto)?;
    let client = u16::from_be_bytes([nonce[0], nonce[1]]) | 1;
    let reference = u16::from_be_bytes([nonce[2], nonce[3]]);
    let mut error = Error::InvalidResponse;
    for tsap in [0x0102, 0x0101] {
        match profile(endpoint, deadline, &mut *active, tsap, client, reference) {
            Ok(mut row) => {
                row.details.insert(
                    "Association attempts".into(),
                    vec![if tsap == 0x0102 { "1" } else { "2" }.into()],
                );
                return Ok(row);
            }
            Err(failure) => {
                if failure == Error::Cancelled {
                    return Err(failure);
                }
                error = failure;
            }
        }
    }
    Err(error)
}
#[cfg(test)]
#[path = "native_s7_tests.rs"]
mod tests;
