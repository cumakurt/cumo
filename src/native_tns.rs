// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed listener VERSION inquiry; never database login, SQL, service enumeration or redirection.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
fn request() -> Vec<u8> {
    let descriptor = b"(CONNECT_DATA=(COMMAND=version))";
    let mut bytes = vec![0; 8];
    bytes[4] = 1;
    for value in [
        319u16,
        300,
        1,
        8192,
        8192,
        0x4f98,
        0,
        1,
        descriptor.len() as u16,
        74,
    ] {
        bytes.extend(value.to_be_bytes());
    }
    bytes.extend([0; 4]);
    bytes.extend([0x84, 0x84]);
    bytes.extend([0; 24]);
    for value in [8192u32, 8192, 0, 0] {
        bytes.extend(value.to_be_bytes());
    }
    bytes.extend(descriptor);
    let size = bytes.len() as u16;
    bytes[..2].copy_from_slice(&size.to_be_bytes());
    bytes
}
struct Frame {
    kind: u8,
    body: Vec<u8>,
}
fn frame(session: &mut Session<'_>) -> Result<Frame, Error> {
    let header = session.exact(8)?;
    let length = u16::from_be_bytes([header[0], header[1]]) as usize;
    if !(8..=8192).contains(&length) {
        return Err(Error::ByteLimit);
    }
    if header[2..4] != [0, 0]
        || header[5..8] != [0, 0, 0]
        || !matches!(header[4], 2 | 4 | 5 | 6 | 11)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(Frame {
        kind: header[4],
        body: session.exact(length - 8)?,
    })
}
#[derive(Default, Debug)]
struct Advertisements {
    version: Option<u32>,
    errors: Vec<u32>,
}
struct Descriptor<'a> {
    bytes: &'a [u8],
    at: usize,
    nodes: usize,
    advertisements: Advertisements,
}
impl Descriptor<'_> {
    fn spaces(&mut self) {
        while self.bytes.get(self.at).is_some_and(u8::is_ascii_whitespace) {
            self.at += 1;
        }
    }
    fn node(&mut self, depth: usize) -> Result<(), Error> {
        self.nodes += 1;
        if depth > 16 || self.nodes > 128 {
            return Err(Error::ByteLimit);
        }
        self.spaces();
        if self.bytes.get(self.at) != Some(&b'(') {
            return Err(Error::InvalidResponse);
        }
        self.at += 1;
        self.spaces();
        let start = self.at;
        while self
            .bytes
            .get(self.at)
            .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            self.at += 1;
        }
        if self.at == start || self.at - start > 64 {
            return Err(Error::InvalidResponse);
        }
        let key = &self.bytes[start..self.at];
        self.spaces();
        if self.bytes.get(self.at) != Some(&b'=') {
            return Err(Error::InvalidResponse);
        }
        self.at += 1;
        self.spaces();
        if self.bytes.get(self.at) == Some(&b'(') {
            if key.eq_ignore_ascii_case(b"VSNNUM") || key.eq_ignore_ascii_case(b"ERR") {
                return Err(Error::InvalidResponse);
            }
            while self.bytes.get(self.at) == Some(&b'(') {
                self.node(depth + 1)?;
                self.spaces();
            }
        } else {
            let start = self.at;
            while self
                .bytes
                .get(self.at)
                .is_some_and(|b| !matches!(b, b'(' | b')'))
            {
                self.at += 1;
            }
            let value = std::str::from_utf8(&self.bytes[start..self.at])
                .map_err(|_| Error::InvalidResponse)?
                .trim();
            if key.eq_ignore_ascii_case(b"VSNNUM") || key.eq_ignore_ascii_case(b"ERR") {
                if value.is_empty()
                    || value.len() > 10
                    || !value.bytes().all(|b| b.is_ascii_digit())
                {
                    return Err(Error::InvalidResponse);
                }
                let number = value.parse::<u32>().map_err(|_| Error::InvalidResponse)?;
                if key.eq_ignore_ascii_case(b"VSNNUM") {
                    if number >> 24 == 0 || self.advertisements.version.replace(number).is_some() {
                        return Err(Error::InvalidResponse);
                    }
                } else {
                    if self.advertisements.errors.len() >= 16 {
                        return Err(Error::ByteLimit);
                    }
                    self.advertisements.errors.push(number);
                }
            }
        }
        if self.bytes.get(self.at) != Some(&b')') {
            return Err(Error::InvalidResponse);
        }
        self.at += 1;
        Ok(())
    }
}
fn descriptor(bytes: &[u8]) -> Result<Advertisements, Error> {
    if bytes.is_empty()
        || bytes.len() > 16384
        || bytes
            .iter()
            .any(|b| b.is_ascii_control() && !b.is_ascii_whitespace())
    {
        return Err(Error::InvalidResponse);
    }
    std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)?;
    let mut parser = Descriptor {
        bytes,
        at: 0,
        nodes: 0,
        advertisements: Advertisements::default(),
    };
    parser.spaces();
    while parser.at < bytes.len() {
        parser.node(0)?;
        parser.spaces();
    }
    if parser.nodes == 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(parser.advertisements)
}
fn version(value: u32) -> String {
    format!(
        "{}.{}.{}.{}.{}",
        value >> 24,
        (value >> 20) & 15,
        (value >> 12) & 255,
        (value >> 8) & 15,
        value & 255
    )
}
fn advertisements(
    details: &mut BTreeMap<String, Vec<String>>,
    bytes: &[u8],
) -> Result<bool, Error> {
    let fields = descriptor(bytes)?;
    if let Some(value) = fields.version {
        details.insert(
            "Listener version advertisement".into(),
            vec![version(value)],
        );
    }
    if !fields.errors.is_empty() {
        details.insert(
            "Listener error-code advertisements".into(),
            fields
                .errors
                .into_iter()
                .map(|code| code.to_string())
                .collect(),
        );
    }
    Ok(fields.version.is_some())
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let inquiry = request();
    session.send(&inquiry)?;
    let mut details = BTreeMap::new();
    let mut resent = false;
    let mut data = Vec::new();
    let mut observed = false;
    for _ in 0..10 {
        let response = frame(&mut session)?;
        match response.kind {
            11 if !resent && data.is_empty() && response.body.is_empty() => {
                resent = true;
                session.send(&inquiry)?;
            }
            4 if data.is_empty() => {
                if response.body.len() < 4
                    || u16::from_be_bytes([response.body[2], response.body[3]]) as usize
                        != response.body.len() - 4
                {
                    return Err(Error::InvalidResponse);
                }
                details.insert(
                    "TNS refusal reason bytes".into(),
                    vec![format!(
                        "user={}; system={}; no authentication-policy inference",
                        response.body[0], response.body[1]
                    )],
                );
                observed = advertisements(&mut details, &response.body[4..])?;
                break;
            }
            5 if data.is_empty() => {
                if response.body.len() < 2
                    || u16::from_be_bytes([response.body[0], response.body[1]]) as usize
                        != response.body.len() - 2
                {
                    return Err(Error::InvalidResponse);
                }
                details.insert("Inquiry outcome".into(),vec!["Listener redirected the inquiry; target descriptor discarded and no redirection followed".into()]);
                break;
            }
            2 if data.is_empty() => {
                if response.body.len() < 16 {
                    return Err(Error::InvalidResponse);
                }
                let protocol = u16::from_be_bytes([response.body[0], response.body[1]]);
                if !(300..=319).contains(&protocol) {
                    return Err(Error::InvalidResponse);
                }
                details.insert(
                    "TNS protocol version advertisement".into(),
                    vec![format!(
                        "{protocol}; this is not an installed database or listener release"
                    )],
                );
                details.insert("Inquiry outcome".into(),vec!["Connect accepted without a complete supported listener VERSION response; stopped before application negotiation".into()]);
                break;
            }
            6 => {
                if response.body.len() < 2 {
                    return Err(Error::InvalidResponse);
                }
                let flags = u16::from_be_bytes([response.body[0], response.body[1]]);
                if flags & !0x2040 != 0 || data.len() + response.body.len() - 2 > 16384 {
                    return Err(Error::InvalidResponse);
                }
                data.extend_from_slice(&response.body[2..]);
                if flags & 0x2040 != 0 {
                    observed = advertisements(&mut details, &data)?;
                    break;
                }
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    if details.is_empty() {
        return Err(Error::InvalidResponse);
    }
    details.insert("Assessment scope".into(),vec!["Selected listener VERSION response only; numeric error codes are separate advertisements, not successful authentication, database inventory or vulnerability evidence".into()]);
    Ok(ResultRow{id:"native-oracle-tns-version".into(),title:"TNS listener VERSION inquiry".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned cancellable connection sends a fixed listener VERSION CONNECT descriptor and permits one identical resend only after an explicit supported RESEND packet. Complete bounded TNS frames and parenthesized descriptor grammar are required; duplicate VSNNUM fields are rejected. Direct DATA requires an explicit EOF/end-of-response flag. Redirects are never followed; raw addresses, paths, aliases, errors and unknown scalar contents are discarded. No database service/SID selection, SQL, account enumeration, credentials, listener administration/state change or application negotiation is sent. A listener release advertisement is not a database-server CPE, installed OS, authenticated product identity or CVE proof. Observed TLS is preserved; no plaintext fallback or TLS renegotiation is attempted".into(),recommendation:"Review intended listener exposure and validate actual database/service inventory, authentication and patch status independently".into()})
}
#[cfg(test)]
#[path = "native_tns_tests.rs"]
mod tests;
