// SPDX-License-Identifier: AGPL-3.0-only
//! Single-unit Modbus device identification; no register, coil or control operations.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
enum Page {
    Objects {
        level: u8,
        next: Option<u8>,
        values: Vec<(u8, String)>,
    },
    Exception(u8),
}
fn page(bytes: &[u8], first: u8) -> Result<Page, Error> {
    if bytes.len() == 2 && bytes[0] == 0xab && (1..=11).contains(&bytes[1]) {
        return Ok(Page::Exception(bytes[1]));
    }
    if bytes.len() < 7
        || bytes[..3] != [0x2b, 0x0e, 2]
        || ![1, 2, 3, 0x81, 0x82, 0x83].contains(&bytes[3])
        || ![0, 255].contains(&bytes[4])
        || (bytes[4] == 0 && bytes[5] != 0)
        || bytes[6] == 0
        || bytes[6] > 7
    {
        return Err(Error::InvalidResponse);
    }
    let mut at = 7;
    let mut values = Vec::new();
    let mut last = None;
    for _ in 0..bytes[6] {
        let id = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        let size = usize::from(*bytes.get(at + 1).ok_or(Error::InvalidResponse)?);
        at += 2;
        if id < first
            || id > 6
            || (bytes[3] & 0x7f == 1 && id > 2)
            || last.is_some_and(|last| id <= last)
        {
            return Err(Error::InvalidResponse);
        }
        let value = std::str::from_utf8(bytes.get(at..at + size).ok_or(Error::InvalidResponse)?)
            .map_err(|_| Error::InvalidResponse)?;
        if value.is_empty() || value.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        values.push((id, value.into()));
        last = Some(id);
        at += size;
    }
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    let next = if bytes[4] == 255 {
        if bytes[5] > 6 || bytes[5] <= last.ok_or(Error::InvalidResponse)? {
            return Err(Error::InvalidResponse);
        }
        Some(bytes[5])
    } else {
        None
    };
    Ok(Page::Objects {
        level: bytes[3],
        next,
        values,
    })
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut seed = [0; 2];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut seed))
        .map_err(|_| Error::Connection)?;
    let mut transaction = u16::from_be_bytes(seed);
    let mut first = 0;
    let mut objects = BTreeMap::new();
    let mut level = None;
    let names = [
        "Vendor name",
        "Product code",
        "Revision advertisement",
        "Vendor URL advertisement",
        "Product name",
        "Model name",
        "User application name",
    ];
    for _ in 0..7 {
        let mut request = transaction.to_be_bytes().to_vec();
        request.extend([0, 0, 0, 5, 1, 0x2b, 0x0e, 2, first]);
        session.send(&request)?;
        let header = session.exact(7)?;
        if header[..2] != transaction.to_be_bytes() || header[2..4] != [0, 0] || header[6] != 1 {
            return Err(Error::InvalidResponse);
        }
        let length = usize::from(u16::from_be_bytes([header[4], header[5]]));
        if !(3..=254).contains(&length) {
            return Err(Error::ByteLimit);
        }
        match page(&session.exact(length-1)?,first)? {
            Page::Exception(code)=>return Ok(ResultRow{id:"native-modbus-device-info".into(),title:"Modbus device identification".into(),status:"not_assessed".into(),severity:"info".into(),details:BTreeMap::from([("Unit identifier".into(),vec!["1".into()]),("Device identification exception".into(),vec![code.to_string()])]),evidence:"A correlated Read Device Identification exception was returned. No device identity, absence, register access or secure configuration was inferred; partial objects were discarded".into(),recommendation:"Review the selected endpoint, unit identifier and supported identification function".into()}),
            Page::Objects{level:received,next,values}=> {
                if level.is_some_and(|level|level!=received) {return Err(Error::InvalidResponse);}
                level=Some(received);
                for (id,value) in values {if objects.insert(id,value).is_some() {return Err(Error::InvalidResponse);}}
                if let Some(next)=next {first=next;transaction=transaction.wrapping_add(1);continue;}
                if !(0..=2).all(|id|objects.contains_key(&id)) {return Err(Error::InvalidResponse);}
                let mut details=BTreeMap::from([("Unit identifier".into(),vec!["1".into()]),("Advertised conformity level".into(),vec![format!("0x{received:02x}")])]);
                for (id,value) in objects {details.insert(names[usize::from(id)].into(),vec![value]);}
                return Ok(ResultRow{id:"native-modbus-device-info".into(),title:"Modbus device identification".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned TCP session using only unit 1, function 43/MEI 14 regular Read Device Identification (code 2), up to seven strictly increasing pages. Complete bounded MBAP correlation, object order, conformity and mandatory basic identity objects were required. Device strings and vendor URLs are unverified advertisements. No unit enumeration, register/coil read, control write, returned URL request, identity/OS/CVE or device-health inference was performed".into(),recommendation:"Review intentional device metadata exposure; independently verify asset identity and access policy".into()});
            }
        }
    }
    Err(Error::ByteLimit)
}
#[cfg(test)]
#[path = "native_modbus_tests.rs"]
mod tests;
