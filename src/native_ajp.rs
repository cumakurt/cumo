// SPDX-License-Identifier: AGPL-3.0-only
//! Endpoint-pinned AJP HEAD/OPTIONS and gated root GET; no attributes or credentials.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};
fn string(bytes: &mut Vec<u8>, value: &str) -> Result<(), Error> {
    if value.len() > 1024 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    bytes.extend((value.len() as u16).to_be_bytes());
    bytes.extend(value.as_bytes());
    bytes.push(0);
    Ok(())
}
fn request(
    endpoint: Endpoint<'_>,
    source: std::net::SocketAddr,
    method: u8,
) -> Result<Vec<u8>, Error> {
    if ![1, 2, 3].contains(&method) {
        return Err(Error::InvalidResponse);
    }
    let target =
        crate::targets::Target::parse(endpoint.host).map_err(|_| Error::InvalidResponse)?;
    if target.scheme.is_some() || !target.host.is_ascii() {
        return Err(Error::InvalidResponse);
    }
    let mut body = vec![2, method];
    for value in ["HTTP/1.1", "/", &source.ip().to_string(), "", &target.host] {
        string(&mut body, value)?;
    }
    body.extend(endpoint.address.port().to_be_bytes());
    body.push(0);
    body.extend(3u16.to_be_bytes());
    for (code, value) in [
        (
            0xa00b,
            format!(
                "{}:{}",
                crate::targets::authority(&target.host),
                endpoint.address.port()
            ),
        ),
        (0xa00e, "Cumo-Inventory".into()),
        (0xa008, "0".into()),
    ] {
        body.extend((code as u16).to_be_bytes());
        string(&mut body, &value)?;
    }
    body.push(255);
    let mut bytes = vec![0x12, 0x34];
    bytes.extend((body.len() as u16).to_be_bytes());
    bytes.extend(body);
    Ok(bytes)
}
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Cursor<'a> {
    fn number(&mut self) -> Result<u16, Error> {
        let value = u16::from_be_bytes(
            self.bytes
                .get(self.at..self.at + 2)
                .ok_or(Error::InvalidResponse)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        );
        self.at += 2;
        Ok(value)
    }
    fn string_with_length(&mut self, length: u16) -> Result<Option<String>, Error> {
        if length == 65535 {
            return Ok(None);
        }
        let end = self.at + usize::from(length);
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        if self.bytes.get(end) != Some(&0) || value.contains(&0) {
            return Err(Error::InvalidResponse);
        }
        self.at = end + 1;
        let value = std::str::from_utf8(value)
            .map(str::to_owned)
            .unwrap_or_else(|_| value.iter().map(|byte| char::from(*byte)).collect());
        if value.chars().any(|ch| ch.is_control() && ch != '\t') {
            return Err(Error::InvalidResponse);
        }
        Ok(Some(value))
    }
    fn string(&mut self) -> Result<Option<String>, Error> {
        let length = self.number()?;
        self.string_with_length(length)
    }
    fn done(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
struct Response {
    status: u16,
    fields: Vec<(String, String)>,
    body_bytes: usize,
    body: Vec<u8>,
}
fn header_frame(bytes: &[u8]) -> Result<Response, Error> {
    if bytes.first() != Some(&4) {
        return Err(Error::InvalidResponse);
    }
    let mut cursor = Cursor { bytes, at: 1 };
    let status = cursor.number()?;
    if !(200..=599).contains(&status) {
        return Err(Error::InvalidResponse);
    }
    let _reason = cursor.string()?;
    let count = usize::from(cursor.number()?);
    if count > 64 {
        return Err(Error::ByteLimit);
    }
    let mut fields = Vec::new();
    for _ in 0..count {
        let code = cursor.number()?;
        let name = if code & 0xff00 == 0xa000 {
            match code & 255 {
                1 => "content-type",
                2 => "content-language",
                3 => "content-length",
                4 => "date",
                5 => "last-modified",
                6 => "location",
                7 => "set-cookie",
                8 => "set-cookie2",
                9 => "servlet-engine",
                10 => "status",
                11 => "www-authenticate",
                _ => return Err(Error::InvalidResponse),
            }
            .into()
        } else {
            cursor
                .string_with_length(code)?
                .ok_or(Error::InvalidResponse)?
                .to_ascii_lowercase()
        };
        if name.is_empty()
            || name.len() > 100
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        {
            return Err(Error::InvalidResponse);
        }
        let value = cursor.string()?.ok_or(Error::InvalidResponse)?;
        if value.len() > 2048 {
            return Err(Error::ByteLimit);
        }
        fields.push((name, value));
    }
    cursor.done()?;
    Ok(Response {
        status,
        fields,
        body_bytes: 0,
        body: Vec::new(),
    })
}
fn frame(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let head = session.exact(4)?;
    if head[..2] != *b"AB" {
        return Err(Error::InvalidResponse);
    }
    let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
    if !(1..=8188).contains(&length) {
        return Err(Error::ByteLimit);
    }
    session.exact(length)
}
fn exchange(
    endpoint: Endpoint<'_>,
    method: u8,
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Response, Error> {
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(&request(endpoint, session.local_address()?, method)?)?;
    let mut response = None;
    for _ in 0..32 {
        let bytes = frame(&mut session)?;
        match bytes[0] {
            4 => {
                if response.is_some() {
                    return Err(Error::InvalidResponse);
                }
                response = Some(header_frame(&bytes)?);
            }
            3 => {
                let response = response.as_mut().ok_or(Error::InvalidResponse)?;
                if bytes.len() < 4 {
                    return Err(Error::InvalidResponse);
                }
                let length = usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
                if bytes.len() != length + 4 || bytes.last() != Some(&0) {
                    return Err(Error::InvalidResponse);
                }
                response.body_bytes += length;
                if response.body_bytes > 32768 {
                    return Err(Error::ByteLimit);
                }
                if method == 2 {
                    response.body.extend_from_slice(&bytes[3..3 + length]);
                }
            }
            5 => {
                if bytes.len() != 2 || bytes[1] > 1 {
                    return Err(Error::InvalidResponse);
                }
                return response.ok_or(Error::InvalidResponse);
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    Err(Error::ByteLimit)
}
fn methods(response: Response) -> ResultRow {
    let mut details =
        BTreeMap::from([("Response status".into(), vec![response.status.to_string()])]);
    let result = (|| {
        if response.status != 200 {
            return Err(Error::InvalidResponse);
        }
        let mut methods = BTreeSet::new();
        let mut found = false;
        for (_, value) in response.fields.iter().filter(|(name, _)| name == "allow") {
            found = true;
            for value in value.split(',') {
                let value = value.trim();
                if value.is_empty()
                    || value.len() > 40
                    || !value
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
                {
                    return Err(Error::InvalidResponse);
                }
                methods.insert(value.to_ascii_uppercase());
                if methods.len() > 32 {
                    return Err(Error::ByteLimit);
                }
            }
        }
        if !found || methods.is_empty() {
            return Err(Error::InvalidResponse);
        }
        Ok(methods.into_iter().collect::<Vec<_>>())
    })();
    let observed = result.is_ok();
    match result {
        Ok(methods) => {
            details.insert("Advertised methods".into(), methods);
        }
        Err(error) => {
            details.insert(
                "Assessment".into(),
                vec![format!(
                    "{}; no complete supported Allow advertisement inferred",
                    error.reason()
                )],
            );
        }
    }
    ResultRow{id:"native-ajp-methods".into(),title:"AJP method advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One root-path AJP ForwardRequest using OPTIONS with zero content length and no request attributes. Complete bounded SEND_HEADERS/body-frame/END_RESPONSE framing is required. Only advertised method tokens are retained; no advertised method was executed, and method presence does not establish write access, authentication bypass or CVE applicability".into(),recommendation:"Restrict connector access and review effective per-method authorization independently".into()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let deadline = crate::native_wire::deadline(timeout);
    let mut rows = Vec::new();
    let mut get_permitted = false;
    for (method, id, title) in [
        (3, "native-ajp-headers", "AJP response header inventory"),
        (1, "native-ajp-methods", "AJP method advertisements"),
    ] {
        match exchange(endpoint, method, deadline, &mut *active) {
            Ok(response) if method == 3 => {
                get_permitted =
                    crate::native_ajp_context::permits_get(response.status, &response.fields);
                let authentication =
                    crate::native_ajp_context::authentication(response.status, &response.fields);
                let mut row = crate::native_http_metadata::headers(
                    response.status,
                    &response.fields,
                    &BTreeSet::new(),
                    0,
                    "ajp",
                )
                .remove(0);
                row.id = id.into();
                row.title = title.into();
                row.evidence="One root-path AJP HEAD request with zero content length, actual local source address and selected host/port; no request attributes, credentials or connector secret were sent. Complete bounded AJP framing and END_RESPONSE are required. Repeated headers retain order; known sensitive values are redacted and long values are explicitly truncated. Returned locations are not followed and body content is discarded. Advertisements do not establish effective authentication, product identity or vulnerabilities".into();
                row.details.insert(
                    "Discarded body bytes".into(),
                    vec![response.body_bytes.to_string()],
                );
                rows.push(row);
                if let Some(authentication) = authentication {
                    rows.push(authentication);
                }
            }
            Ok(response) => rows.push(methods(response)),
            Err(error) => rows.push(crate::native_wire::failed(id, title, error)),
        }
    }
    if get_permitted {
        let row = match exchange(endpoint, 2, deadline, &mut *active) {
            Ok(response) => crate::native_ajp_context::representation(
                response.status,
                &response.fields,
                &response.body,
            ),
            Err(_) => crate::native_ajp_context::unavailable(),
        };
        rows.push(row);
    }
    rows
}
#[cfg(test)]
#[path = "native_ajp_tests.rs"]
mod tests;
