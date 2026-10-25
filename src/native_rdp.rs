// SPDX-License-Identifier: AGPL-3.0-only
//! RDP pre-authentication target advertisements only; no Type-3 or desktop session.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const OFFER: u32 = 1 | 2 | 8;
#[cfg(test)]
use crate::native_spnego::NTLM_OID;
use crate::{
    native_der::{Der, tlv, unsigned},
    native_spnego::response as spnego,
};
pub fn negotiation_request(protocols: u32) -> Vec<u8> {
    let mut bytes = vec![3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0];
    bytes.extend(protocols.to_le_bytes());
    bytes
}
#[derive(Debug, PartialEq, Eq)]
pub enum Negotiation {
    Selected { protocol: u32, flags: u8 },
    Legacy,
    Rejected(u32),
}
pub fn negotiation(bytes: &[u8], offered: u32) -> Result<Negotiation, Error> {
    if ![11, 19].contains(&bytes.len())
        || bytes[..2] != [3, 0]
        || usize::from(u16::from_be_bytes([bytes[2], bytes[3]])) != bytes.len()
        || usize::from(bytes[4]) + 5 != bytes.len()
        || bytes[5] != 0xd0
        || bytes[6..8] != [0, 0]
        || bytes[10] != 0
    {
        return Err(Error::InvalidResponse);
    }
    if bytes.len() == 11 {
        return Ok(Negotiation::Legacy);
    }
    if bytes[13..15] != [8, 0] {
        return Err(Error::InvalidResponse);
    }
    let value = u32::from_le_bytes(
        bytes[15..19]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    match bytes[11] {
        2 if [0, 1, 2, 4, 8, 16].contains(&value) && (value == 0 || value & offered != 0) => {
            Ok(Negotiation::Selected {
                protocol: value,
                flags: bytes[12],
            })
        }
        3 => Ok(Negotiation::Rejected(value)),
        _ => Err(Error::InvalidResponse),
    }
}
fn confirmation(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = session.exact(4)?;
    if bytes[..2] != [3, 0] {
        return Err(Error::InvalidResponse);
    }
    let size = usize::from(u16::from_be_bytes([bytes[2], bytes[3]]));
    if ![11, 19].contains(&size) {
        return Err(Error::InvalidResponse);
    }
    bytes.extend(session.exact(size - 4)?);
    Ok(bytes)
}
fn initial() -> Vec<u8> {
    let token = tlv(4, &crate::auth_attempt::ntlm_type1());
    let item = tlv(0x30, &tlv(0xa0, &token));
    let mut body = tlv(0xa0, &[2, 1, 6]);
    body.extend(tlv(0xa1, &tlv(0x30, &item)));
    tlv(0x30, &body)
}
fn scalar(bytes: &[u8], tag: u8) -> Result<u32, Error> {
    let mut value = Der { bytes, at: 0 };
    let number = unsigned(value.expected(tag)?)?;
    value.done()?;
    Ok(number)
}
struct Challenge {
    version: u32,
    details: Option<BTreeMap<String, Vec<String>>>,
    error: Option<u32>,
}
fn parse(bytes: &[u8]) -> Result<Challenge, Error> {
    if bytes.len() > 16384 {
        return Err(Error::ByteLimit);
    }
    let mut wrapper = Der { bytes, at: 0 };
    let mut fields = Der {
        bytes: wrapper.expected(0x30)?,
        at: 0,
    };
    wrapper.done()?;
    let version = scalar(fields.expected(0xa0)?, 2)?;
    if version < 2 {
        return Err(Error::InvalidResponse);
    }
    let mut token = None;
    let mut error = None;
    let mut previous = 0xa0;
    while fields.at < fields.bytes.len() {
        let (tag, body) = fields.take()?;
        if tag <= previous {
            return Err(Error::InvalidResponse);
        }
        previous = tag;
        match tag {
            0xa1 => {
                let mut wrapper = Der { bytes: body, at: 0 };
                let mut data = Der {
                    bytes: wrapper.expected(0x30)?,
                    at: 0,
                };
                wrapper.done()?;
                let mut item = Der {
                    bytes: data.expected(0x30)?,
                    at: 0,
                };
                data.done()?;
                let mut context = Der {
                    bytes: item.expected(0xa0)?,
                    at: 0,
                };
                item.done()?;
                token = Some(context.expected(4)?);
                context.done()?;
            }
            0xa4 => error = Some(scalar(body, 2)?),
            _ => return Err(Error::InvalidResponse),
        }
    }
    let details = if error.is_some_and(|code| code != 0) {
        None
    } else {
        Some(crate::native_ntlm::parse(spnego(
            token.ok_or(Error::InvalidResponse)?,
        )?)?)
    };
    Ok(Challenge {
        version,
        details,
        error,
    })
}
fn frame(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = session.exact(2)?;
    if bytes[0] != 0x30 {
        return Err(Error::InvalidResponse);
    }
    let size = if bytes[1] < 128 {
        usize::from(bytes[1])
    } else {
        let count = usize::from(bytes[1] & 127);
        if count == 0 || count > 2 {
            return Err(Error::InvalidResponse);
        }
        let tail = session.exact(count)?;
        if tail[0] == 0 {
            return Err(Error::InvalidResponse);
        }
        let length = tail
            .iter()
            .fold(0usize, |value, byte| value * 256 + usize::from(*byte));
        if length < 128 {
            return Err(Error::InvalidResponse);
        }
        bytes.extend(tail);
        length
    };
    if size > 16380 {
        return Err(Error::ByteLimit);
    }
    bytes.extend(session.exact(size)?);
    Ok(bytes)
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow{id:"native-rdp-ntlm-info".into(),title:"RDP pre-authentication target metadata".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned X.224 CredSSP offer and, only after compatible selection and a real same-connection TLS upgrade, one TSRequest carrying credential-free NTLM Type-1. Complete bounded DER/SPNEGO and NTLM Type-2 metadata are validated; challenge/token bytes are discarded. No Type-3, username/password, delegated credentials, public-key binding proof, MCS/GCC exchange, input or desktop request was sent. TLS trust, effective NLA policy, OS identity and CVE applicability are not established".into(),recommendation:"Review intentional target-name/version disclosure; independently verify trusted TLS, effective access policy and product/patch inventory".into()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let result = (|| {
        if endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&negotiation_request(OFFER))?;
        let confirmation = negotiation(&confirmation(&mut session)?, OFFER)?;
        let mut details = BTreeMap::new();
        match confirmation {
            Negotiation::Selected { protocol, flags } if matches!(protocol, 2 | 8) => {
                details.insert(
                    "X.224 selection".into(),
                    vec![format!("protocol {protocol}; flags 0x{flags:02x}")],
                );
            }
            other => {
                details.insert(
                    "Assessment".into(),
                    vec![format!(
                        "CredSSP was not selected: {other:?}; no TLS/NTLM continuation sent"
                    )],
                );
                return Ok(row(details, false));
            }
        };
        session.start_tls(endpoint.host)?;
        session.send(&initial())?;
        let challenge = parse(&frame(&mut session)?)?;
        details.insert(
            "CredSSP version advertisement".into(),
            vec![challenge.version.to_string()],
        );
        if let Some(error) = challenge.error {
            details.insert("CredSSP result".into(), vec![format!("0x{error:08x}")]);
        }
        let observed = challenge.details.is_some();
        if let Some(metadata) = challenge.details {
            details.extend(metadata);
        } else {
            details.insert("Assessment".into(),vec!["CredSSP returned an error; no target metadata inferred and no fallback authentication attempted".into()]);
        }
        Ok(row(details, observed))
    })();
    result.unwrap_or_else(|error| {
        crate::native_wire::failed(
            "native-rdp-ntlm-info",
            "RDP pre-authentication target metadata",
            error,
        )
    })
}
#[cfg(test)]
#[path = "native_rdp_tests.rs"]
mod tests;
