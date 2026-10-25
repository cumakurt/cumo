// SPDX-License-Identifier: AGPL-3.0-only
//! ONC RPC mapper DUMP only. Registrations are advertisements, never new targets.
use crate::{
    native_wire::{Datagram, Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
const LIMIT: usize = 32768;
pub(crate) struct Xdr<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) at: usize,
}
impl<'a> Xdr<'a> {
    pub(crate) fn number(&mut self) -> Result<u32, Error> {
        let bytes = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or(Error::InvalidResponse)?;
        self.at += 4;
        Ok(u32::from_be_bytes(
            bytes.try_into().map_err(|_| Error::InvalidResponse)?,
        ))
    }
    pub(crate) fn opaque(&mut self, maximum: usize) -> Result<&'a [u8], Error> {
        let length = usize::try_from(self.number()?).map_err(|_| Error::InvalidResponse)?;
        if length > maximum {
            return Err(Error::ByteLimit);
        }
        let end = self.at.checked_add(length).ok_or(Error::InvalidResponse)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        let padded = end
            .checked_add((4 - length % 4) % 4)
            .ok_or(Error::InvalidResponse)?;
        if self
            .bytes
            .get(end..padded)
            .ok_or(Error::InvalidResponse)?
            .iter()
            .any(|byte| *byte != 0)
        {
            return Err(Error::InvalidResponse);
        }
        self.at = padded;
        Ok(value)
    }
    pub(crate) fn text(&mut self, maximum: usize) -> Result<&'a str, Error> {
        let text =
            std::str::from_utf8(self.opaque(maximum)?).map_err(|_| Error::InvalidResponse)?;
        if text.chars().any(char::is_control) {
            return Err(Error::InvalidResponse);
        }
        Ok(text)
    }
    pub(crate) fn finished(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
#[derive(Debug)]
enum Reply {
    Mappings(Vec<String>),
    Unsupported(String),
    Rejected(String),
}
fn request(id: u32, version: u32) -> Vec<u8> {
    [id, 0, 2, 100000, version, 4, 0, 0, 0, 0]
        .into_iter()
        .flat_map(u32::to_be_bytes)
        .collect()
}
fn parse(id: u32, version: u32, bytes: &[u8]) -> Result<Reply, Error> {
    if bytes.len() > LIMIT {
        return Err(Error::ByteLimit);
    }
    let mut xdr = Xdr { bytes, at: 0 };
    if xdr.number()? != id || xdr.number()? != 1 {
        return Err(Error::InvalidResponse);
    }
    let result = match xdr.number()? {
        0 => {
            let _flavor = xdr.number()?;
            let _verifier = xdr.opaque(400)?;
            match xdr.number()? {
                0 => {
                    let mut mappings = Vec::new();
                    loop {
                        match xdr.number()? {
                            0 => break,
                            1 => {}
                            _ => return Err(Error::InvalidResponse),
                        }
                        if mappings.len() >= 128 {
                            return Err(Error::ByteLimit);
                        }
                        let program = xdr.number()?;
                        let service_version = xdr.number()?;
                        let advertisement = if version == 2 {
                            let transport = xdr.number()?;
                            let port = xdr.number()?;
                            if port > 65535 {
                                return Err(Error::InvalidResponse);
                            }
                            let transport = match transport {
                                6 => "TCP".into(),
                                17 => "UDP".into(),
                                other => format!("IP protocol {other}"),
                            };
                            format!(
                                "program {program}; version {service_version}; {transport}; advertised port {port}"
                            )
                        } else {
                            let netid = xdr.text(32)?;
                            if netid.is_empty()
                                || !netid
                                    .bytes()
                                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                            {
                                return Err(Error::InvalidResponse);
                            }
                            let address = xdr.text(256)?;
                            let _owner = xdr.text(256)?;
                            if matches!(netid, "tcp" | "udp" | "tcp6" | "udp6") {
                                let (prefix, low) =
                                    address.rsplit_once('.').ok_or(Error::InvalidResponse)?;
                                let (ip, high) =
                                    prefix.rsplit_once('.').ok_or(Error::InvalidResponse)?;
                                let ip = ip
                                    .parse::<std::net::IpAddr>()
                                    .map_err(|_| Error::InvalidResponse)?;
                                if ip.is_ipv6() != netid.ends_with('6')
                                    || high.is_empty()
                                    || low.is_empty()
                                    || !high.bytes().chain(low.bytes()).all(|b| b.is_ascii_digit())
                                {
                                    return Err(Error::InvalidResponse);
                                }
                                let _high =
                                    high.parse::<u8>().map_err(|_| Error::InvalidResponse)?;
                                let _low = low.parse::<u8>().map_err(|_| Error::InvalidResponse)?;
                            }
                            format!(
                                "program {program}; version {service_version}; network {netid}; advertised universal address {address}"
                            )
                        };
                        mappings.push(advertisement);
                    }
                    Reply::Mappings(mappings)
                }
                1 => Reply::Unsupported("Mapper program unavailable".into()),
                2 => {
                    let low = xdr.number()?;
                    let high = xdr.number()?;
                    if low > high {
                        return Err(Error::InvalidResponse);
                    }
                    Reply::Unsupported(format!(
                        "Mapper version rejected; advertised supported interval {low}..{high}"
                    ))
                }
                3 => Reply::Unsupported("DUMP procedure unavailable".into()),
                4 => Reply::Rejected("Server rejected DUMP arguments".into()),
                5 => Reply::Rejected("Server reported a DUMP system error".into()),
                _ => return Err(Error::InvalidResponse),
            }
        }
        1 => match xdr.number()? {
            0 => {
                let low = xdr.number()?;
                let high = xdr.number()?;
                if low > high {
                    return Err(Error::InvalidResponse);
                }
                Reply::Rejected(format!(
                    "RPC protocol rejected; advertised version interval {low}..{high}"
                ))
            }
            1 => Reply::Rejected(format!(
                "RPC authentication rejected; numeric status {}",
                xdr.number()?
            )),
            _ => return Err(Error::InvalidResponse),
        },
        _ => return Err(Error::InvalidResponse),
    };
    xdr.finished()?;
    Ok(result)
}
pub(crate) fn tcp_reply(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    for _ in 0..32 {
        let marker = u32::from_be_bytes(
            session
                .exact(4)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        );
        let length = (marker & 0x7fff_ffff) as usize;
        if length > LIMIT - bytes.len() {
            return Err(Error::ByteLimit);
        }
        bytes.extend(session.exact(length)?);
        if marker & 0x8000_0000 != 0 {
            return Ok(bytes);
        }
    }
    Err(Error::ByteLimit)
}
fn assess(
    mut exchange: impl FnMut(u32, u32) -> Result<Vec<u8>, Error>,
    id: u32,
) -> Result<ResultRow, Error> {
    let mut assessment = Vec::new();
    let mut registrations = None;
    let mut confirmed = false;
    for (index, version) in [4, 3, 2].into_iter().enumerate() {
        let xid = id.wrapping_add(index as u32);
        let reply = match exchange(xid, version).and_then(|bytes| parse(xid, version, &bytes)) {
            Ok(reply) => reply,
            Err(error) => {
                assessment.push(format!("Version {version}: {}", error.reason()));
                break;
            }
        };
        confirmed = true;
        match reply {
            Reply::Mappings(values) => {
                assessment.push(format!("Complete mapper version {version} DUMP; registration values are unverified advertisements"));
                registrations = Some(values);
                break;
            }
            Reply::Unsupported(reason) => assessment.push(format!("Version {version}: {reason}")),
            Reply::Rejected(reason) => {
                assessment.push(format!(
                    "Version {version}: {reason}; no fallback after access/protocol rejection"
                ));
                break;
            }
        }
    }
    let complete = registrations.is_some();
    let mut details = BTreeMap::from([("Assessment".into(), assessment)]);
    if confirmed {
        details.insert(
            "Response validation".into(),
            vec!["At least one complete correlated RPC reply".into()],
        );
    }
    if let Some(values) = registrations {
        details.insert(
            "Registrations".into(),
            if values.is_empty() {
                vec!["Complete selected DUMP response contained no registrations".into()]
            } else {
                values
            },
        );
    }
    Ok(ResultRow{id:"native-rpc-info".into(),title:"RPC service registration inventory".into(),status:if complete{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"Endpoint-pinned ONC RPC mapper DUMP with fresh transaction IDs, null credential/verifier, complete XDR and bounded TCP record assembly or correlated UDP reply. Versions 4, 3 and 2 are attempted only after explicit program/version/procedure unavailability; access/protocol rejection and incomplete replies stop fallback. At most 128 registrations are accepted. No registration change, indirect call, broadcast, service operation or returned endpoint connection was performed".into(),recommendation:"Review exposed RPC registrations and network access policy; a mapping does not prove that the advertised service is reachable or vulnerable".into()})
}
pub(crate) fn nonce() -> Result<u32, Error> {
    let mut bytes = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Connection)?;
    Ok(u32::from_be_bytes(bytes))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let id = nonce()?;
    assess(
        |xid, version| {
            let mut request = request(xid, version);
            let mut framed = ((request.len() as u32) | 0x8000_0000)
                .to_be_bytes()
                .to_vec();
            framed.append(&mut request);
            session.send(&framed)?;
            tcp_reply(&mut session)
        },
        id,
    )
}
pub fn udp(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> crate::advanced::UdpObservation {
    let result = (|| {
        if endpoint.tls {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let id = nonce()?;
        assess(
            |xid, version| {
                session.send(&request(xid, version))?;
                for _ in 0..8 {
                    let bytes = session.receive()?;
                    if bytes.get(..4) == Some(xid.to_be_bytes().as_slice()) {
                        return Ok(bytes);
                    }
                }
                Err(Error::InvalidResponse)
            },
            id,
        )
    })();
    match result{
        Ok(row)=>crate::advanced::UdpObservation{port:endpoint.address.port(),status:if row.details.contains_key("Response validation"){"responded"}else{"unknown"}.into(),protocol:"ONC RPC mapper".into(),records:row.details.into_iter().flat_map(|(name,values)|values.into_iter().map(move|value|crate::advanced::Record{kind:"RPC registration".into(),name:name.clone(),value})).collect(),evidence:row.evidence},
        Err(error)=>crate::advanced::UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"ONC RPC mapper (unverified)".into(),records:vec![crate::advanced::Record{kind:"RPC registration".into(),name:"Assessment".into(),value:error.reason().into()}],evidence:"No complete correlated mapper assessment; this does not establish port state or an empty registration inventory".into()},
    }
}
#[cfg(test)]
#[path = "native_rpc_tests.rs"]
mod tests;
