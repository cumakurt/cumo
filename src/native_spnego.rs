// SPDX-License-Identifier: AGPL-3.0-only
//! Selected SPNEGO mechanism advertisements and NTLM response envelopes; never authentication completion.
use crate::{
    native_der::{Der, tlv, unsigned},
    native_wire::Error,
};
pub(crate) const NTLM_OID: &[u8] = &[0x2b, 6, 1, 4, 1, 0x82, 0x37, 2, 2, 10];
const SPNEGO_OID: &[u8] = &[0x2b, 6, 1, 5, 5, 2];
pub(crate) fn response(bytes: &[u8]) -> Result<&[u8], Error> {
    if bytes.starts_with(b"NTLMSSP\0") {
        return Ok(bytes);
    }
    let mut envelope = Der { bytes, at: 0 };
    let (tag, body) = envelope.take()?;
    envelope.done()?;
    let body = if tag == 0x60 {
        let mut gss = Der { bytes: body, at: 0 };
        if gss.expected(6)? != [0x2b, 6, 1, 5, 5, 2] {
            return Err(Error::InvalidResponse);
        }
        let body = gss.expected(0xa1)?;
        gss.done()?;
        body
    } else if tag == 0xa1 {
        body
    } else {
        return Err(Error::InvalidResponse);
    };
    let mut wrapper = Der { bytes: body, at: 0 };
    let mut fields = Der {
        bytes: wrapper.expected(0x30)?,
        at: 0,
    };
    wrapper.done()?;
    let mut previous = None;
    let mut token = None;
    while fields.at < fields.bytes.len() {
        let (tag, body) = fields.take()?;
        if previous.is_some_and(|value| tag <= value) {
            return Err(Error::InvalidResponse);
        }
        previous = Some(tag);
        let mut field = Der { bytes: body, at: 0 };
        match tag {
            0xa0 => {
                let state = unsigned(field.expected(0x0a)?)?;
                if state > 3 || state == 2 {
                    return Err(Error::InvalidResponse);
                }
            }
            0xa1 => {
                if field.expected(6)? != NTLM_OID {
                    return Err(Error::InvalidResponse);
                }
            }
            0xa2 => token = Some(field.expected(4)?),
            0xa3 => {
                let _mic = field.expected(4)?;
            }
            _ => return Err(Error::InvalidResponse),
        }
        field.done()?;
    }
    token.ok_or(Error::InvalidResponse)
}
fn oid(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > 32 || bytes.last().is_some_and(|b| b & 128 != 0) {
        return false;
    }
    let mut start = true;
    for byte in bytes {
        if start && *byte == 128 {
            return false;
        }
        start = byte & 128 == 0;
    }
    true
}
pub(crate) fn advertises_ntlm(bytes: &[u8]) -> Result<bool, Error> {
    if bytes.len() > 8192 {
        return Err(Error::ByteLimit);
    }
    let mut envelope = Der { bytes, at: 0 };
    let mut gss = Der {
        bytes: envelope.expected(0x60)?,
        at: 0,
    };
    envelope.done()?;
    if gss.expected(6)? != SPNEGO_OID {
        return Err(Error::InvalidResponse);
    }
    let mut choice = Der {
        bytes: gss.expected(0xa0)?,
        at: 0,
    };
    gss.done()?;
    let mut fields = Der {
        bytes: choice.expected(0x30)?,
        at: 0,
    };
    choice.done()?;
    let mut supported = false;
    let mut previous = None;
    let mut has_mechanisms = false;
    while fields.at < fields.bytes.len() {
        let (tag, body) = fields.take()?;
        if previous.is_some_and(|old| tag <= old) {
            return Err(Error::InvalidResponse);
        }
        previous = Some(tag);
        let mut value = Der { bytes: body, at: 0 };
        match tag {
            0xa0 => {
                has_mechanisms = true;
                let mut mechanisms = Der {
                    bytes: value.expected(0x30)?,
                    at: 0,
                };
                let mut seen = std::collections::BTreeSet::new();
                while mechanisms.at < mechanisms.bytes.len() {
                    let item = mechanisms.expected(6)?;
                    if !oid(item) || seen.len() >= 16 || !seen.insert(item) {
                        return Err(Error::InvalidResponse);
                    }
                    supported |= item == NTLM_OID;
                }
                if seen.is_empty() {
                    return Err(Error::InvalidResponse);
                }
            }
            0xa1 => {
                let flags = value.expected(3)?;
                if flags.is_empty()
                    || flags.len() > 5
                    || flags[0] > 7
                    || (flags.len() == 1 && flags[0] != 0)
                    || (flags.len() > 1
                        && flags[0] > 0
                        && flags[flags.len() - 1] & ((1u8 << flags[0]) - 1) != 0)
                {
                    return Err(Error::InvalidResponse);
                }
            }
            0xa2 | 0xa4 => {
                let _discarded = value.expected(4)?;
            }
            0xa3 => {
                let (kind, hint) = value.take()?;
                if kind == 0x30 {
                    let mut hints = Der { bytes: hint, at: 0 };
                    let mut last = None;
                    while hints.at < hints.bytes.len() {
                        let (tag, body) = hints.take()?;
                        if last.is_some_and(|old| tag <= old) {
                            return Err(Error::InvalidResponse);
                        }
                        last = Some(tag);
                        let mut field = Der { bytes: body, at: 0 };
                        match tag {
                            0xa0 => {
                                let _name = field.expected(0x1b)?;
                            }
                            0xa1 => {
                                let _address = field.expected(4)?;
                            }
                            _ => return Err(Error::InvalidResponse),
                        }
                        field.done()?;
                    }
                } else if kind != 4 {
                    return Err(Error::InvalidResponse);
                }
            }
            _ => return Err(Error::InvalidResponse),
        }
        value.done()?;
    }
    if !has_mechanisms {
        return Err(Error::InvalidResponse);
    }
    Ok(supported)
}
pub(crate) fn initial_ntlm() -> Vec<u8> {
    let mechanisms = tlv(0xa0, &tlv(0x30, &tlv(6, NTLM_OID)));
    let mut fields = mechanisms;
    fields.extend(tlv(0xa2, &tlv(4, &crate::auth_attempt::ntlm_type1())));
    let mut gss = tlv(6, SPNEGO_OID);
    gss.extend(tlv(0xa0, &tlv(0x30, &fields)));
    tlv(0x60, &gss)
}
