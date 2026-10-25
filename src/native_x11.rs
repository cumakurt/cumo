// SPDX-License-Identifier: AGPL-3.0-only
//! X11 connection setup only; closes without sending a single core request.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const REQUEST: [u8; 12] = [b'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0];
fn number16(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn number32(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn setup(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if bytes.len() < 32 || bytes.len() > 32768 {
        return Err(Error::InvalidResponse);
    }
    let vendor_len = usize::from(number16(bytes, 16)?);
    let max_request = number16(bytes, 18)?;
    let roots = usize::from(bytes[20]);
    let formats = usize::from(bytes[21]);
    if vendor_len > 256
        || roots > 16
        || formats > 32
        || max_request == 0
        || bytes[22] > 1
        || bytes[23] > 1
        || ![8, 16, 32].contains(&bytes[24])
        || ![8, 16, 32].contains(&bytes[25])
        || bytes[26] < 8
        || bytes[26] > bytes[27]
    {
        return Err(Error::InvalidResponse);
    }
    let mut vendor = bytes
        .get(32..32 + vendor_len)
        .ok_or(Error::InvalidResponse)?
        .iter()
        .map(|byte| char::from(*byte))
        .collect::<String>();
    if vendor.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    if vendor.len() > 400 {
        let mut boundary = 400;
        while !vendor.is_char_boundary(boundary) {
            boundary -= 1;
        }
        vendor.truncate(boundary);
        vendor.push_str(" [truncated]");
    }
    let mut at = 32 + vendor_len + (4 - vendor_len % 4) % 4;
    for _ in 0..formats {
        let format = bytes.get(at..at + 8).ok_or(Error::InvalidResponse)?;
        if !(1..=32).contains(&format[0])
            || ![1, 4, 8, 16, 24, 32].contains(&format[1])
            || format[1] < format[0]
            || ![8, 16, 32].contains(&format[2])
        {
            return Err(Error::InvalidResponse);
        }
        at += 8;
    }
    let mut visual_total = 0usize;
    for _ in 0..roots {
        let root = bytes.get(at..at + 40).ok_or(Error::InvalidResponse)?;
        at += 40;
        if root[36] > 2 || root[37] > 1 || !(1..=32).contains(&root[38]) || root[39] > 32 {
            return Err(Error::InvalidResponse);
        }
        for _ in 0..root[39] {
            let depth = bytes.get(at..at + 8).ok_or(Error::InvalidResponse)?;
            at += 8;
            let visuals = usize::from(number16(depth, 2)?);
            visual_total += visuals;
            if !(1..=32).contains(&depth[0]) || visual_total > 1024 {
                return Err(Error::ByteLimit);
            }
            for _ in 0..visuals {
                let visual = bytes.get(at..at + 24).ok_or(Error::InvalidResponse)?;
                if visual[4] > 5 || !(1..=32).contains(&visual[5]) {
                    return Err(Error::InvalidResponse);
                }
                at += 24;
            }
        }
    }
    if at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(BTreeMap::from([
        ("Access outcome".into(),vec!["Connection setup accepted without supplied authorization name or data from this scanner".into()]),
        ("Server advertisements".into(),vec![format!("vendor: {vendor}"),format!("release number: {}",number32(bytes,0)?),format!("screen count: {roots}"),format!("pixmap format count: {formats}"),format!("maximum request size: {max_request} four-byte units")]),
    ]))
}
fn interpret(prefix: &[u8], body: &[u8]) -> Result<ResultRow, Error> {
    if prefix.len() != 8
        || usize::from(number16(prefix, 6)?) * 4 != body.len()
        || body.len() > 32768
    {
        return Err(Error::InvalidResponse);
    }
    let (status,severity,details)=match prefix[0] {
        1=>{if number16(prefix,2)?!=11||number16(prefix,4)?!=0{return Err(Error::InvalidResponse);}("risk_indicator","medium",setup(body)?)},
        0=>{let reason=usize::from(prefix[1]);if reason.div_ceil(4)*4!=body.len(){return Err(Error::InvalidResponse);}("observed","info",BTreeMap::from([("Access outcome".into(),vec!["Connection setup rejected; untrusted server reason discarded. This does not establish effective authentication for other clients or transports".into()])]))},
        2=>("observed","info",BTreeMap::from([("Access outcome".into(),vec!["Server requested further authentication; opaque data discarded and no authentication continuation was sent".into()])])),
        _=>return Err(Error::InvalidResponse),
    };
    Ok(ResultRow{id:"native-x11-access".into(),title:"X11 connection authorization".into(),status:status.into(),severity:severity.into(),details,evidence:"One little-endian X11 11.0 connection setup with empty authorization name/data on the selected endpoint. Complete bounded setup data is required for acceptance. This demonstrates only the outcome for this scanner/source and does not prove a globally open access list. No core request, display/image read, input event, window action, authentication credential or configuration change was sent".into(),recommendation:"Restrict network display exposure and require appropriate authorization; confirm intended source-specific access policy".into()})
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&REQUEST)?;
    let prefix = session.exact(8)?;
    let length = usize::from(number16(&prefix, 6)?) * 4;
    if length > 32768 {
        return Err(Error::ByteLimit);
    }
    let body = session.exact(length)?;
    interpret(&prefix, &body)
}
#[cfg(test)]
#[path = "native_x11_tests.rs"]
mod tests;
