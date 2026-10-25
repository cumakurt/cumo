// SPDX-License-Identifier: AGPL-3.0-only
//! Hello advertisements only; no switch features, role, flow, packet or configuration request.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
const HELLO: &[u8] = &[6, 0, 0, 16, 0, 0, 0, 1, 0, 1, 0, 8, 0, 0, 0, 126];
pub(crate) fn recognizes(bytes: &[u8]) -> bool {
    if bytes.len() < 8 || !(1..=6).contains(&bytes[0]) || bytes[1] != 0 {
        return false;
    }
    let length = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
    (8..=4096).contains(&length)
        && bytes
            .get(8..length)
            .is_some_and(|body| decode(bytes[0], body).is_ok())
}
fn label(version: usize) -> String {
    match version {
        1 => "1.0".into(),
        2 => "1.1".into(),
        3 => "1.2".into(),
        4 => "1.3.x".into(),
        5 => "1.4.x".into(),
        6 => "1.5.x".into(),
        _ => format!("Unrecognized wire version {version}"),
    }
}
fn decode(version: u8, body: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut details = BTreeMap::from([(
        "Hello header version advertisement".into(),
        vec![label(version as usize)],
    )]);
    if version < 4 {
        details.insert("Version assessment".into(),vec!["Legacy hello has no supported-version bitmap; the complete supported set remains unknown".into()]);
        return Ok(details);
    }
    let mut cursor = 0;
    let mut count = 0;
    let mut bitmap_seen = false;
    let mut supported = BTreeSet::new();
    while cursor < body.len() {
        count += 1;
        if count > 32 || body.len() - cursor < 4 {
            return Err(Error::InvalidResponse);
        }
        let kind = u16::from_be_bytes([body[cursor], body[cursor + 1]]);
        let length = u16::from_be_bytes([body[cursor + 2], body[cursor + 3]]) as usize;
        let padded = length.div_ceil(8) * 8;
        if length < 4 || padded > body.len() - cursor {
            return Err(Error::InvalidResponse);
        }
        if kind == 1 {
            if bitmap_seen || length < 8 || !(length - 4).is_multiple_of(4) || length > 36 {
                return Err(Error::InvalidResponse);
            }
            bitmap_seen = true;
            for (word, bytes) in body[cursor + 4..cursor + length]
                .chunks_exact(4)
                .enumerate()
            {
                let bits =
                    u32::from_be_bytes(bytes.try_into().map_err(|_| Error::InvalidResponse)?);
                for bit in 0..32 {
                    if bits & (1 << bit) != 0 {
                        supported.insert(word * 32 + bit);
                    }
                }
            }
        }
        cursor += padded; // Padding values are ignored as required by the protocol.
    }
    if bitmap_seen {
        if supported.is_empty() || supported.contains(&0) {
            return Err(Error::InvalidResponse);
        }
        if supported.last().copied() != Some(version as usize) {
            return Err(Error::InvalidResponse);
        }
        details.insert(
            "Supported wire version advertisements".into(),
            supported.into_iter().map(label).collect(),
        );
    } else {
        details.insert("Version assessment".into(),vec!["Hello contained no supported-version bitmap; the complete supported set remains unknown".into()]);
    }
    Ok(details)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(HELLO)?;
    let header = session.exact(8)?;
    let length = u16::from_be_bytes([header[2], header[3]]) as usize;
    if !(1..=6).contains(&header[0]) || header[1] != 0 || !(8..=4096).contains(&length) {
        return Err(Error::InvalidResponse);
    }
    let details = decode(header[0], &session.exact(length - 8)?)?;
    Ok(ResultRow{id:"native-openflow-info".into(),title:"OpenFlow hello version advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned bounded hello exchange advertising wire versions 1 through 6, followed by a complete supported-version peer hello. Modern TLV lengths/alignment and version bitmaps are validated; unknown elements and padding values are skipped, duplicate bitmaps and inconsistent highest versions rejected. Hello transaction identifiers are independent advertisements, not request/reply correlation. Legacy body data is discarded and no complete supported set is inferred without a bitmap. These are protocol advertisements, not proof of controller/switch role, negotiated operational state, product, authentication, OS or CVE exposure. Previously identified TLS is preserved. No features, role, flow-table, packet injection or configuration operation was sent".into(),recommendation:"Restrict control-plane listeners and independently validate protocol policy, role and transport authentication".into()})
}
#[cfg(test)]
#[path = "native_openflow_tests.rs"]
mod tests;
