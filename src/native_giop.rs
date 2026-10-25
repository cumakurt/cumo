// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded GIOP 1.0 NamingContext.list; never resolve bindings or follow IOR endpoints.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};
const LIMIT: usize = 16384;
const ROOT: &[u8] = b"NameService";
type Details = BTreeMap<String, Vec<String>>;

struct Cdr<'a> {
    bytes: &'a [u8],
    at: usize,
    little: bool,
}
impl<'a> Cdr<'a> {
    fn take(&mut self, length: usize) -> Result<&'a [u8], Error> {
        let end = self.at.checked_add(length).ok_or(Error::ByteLimit)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok(value)
    }
    fn align(&mut self, alignment: usize) -> Result<(), Error> {
        // CDR padding has unspecified contents. Both message offset 12 and body 0 align to four.
        self.take((alignment - self.at % alignment) % alignment)?;
        Ok(())
    }
    fn long(&mut self) -> Result<u32, Error> {
        self.align(4)?;
        let word = self.take(4)?.try_into().unwrap();
        Ok(if self.little {
            u32::from_le_bytes(word)
        } else {
            u32::from_be_bytes(word)
        })
    }
    fn short(&mut self) -> Result<u16, Error> {
        self.align(2)?;
        let word = self.take(2)?.try_into().unwrap();
        Ok(if self.little {
            u16::from_le_bytes(word)
        } else {
            u16::from_be_bytes(word)
        })
    }
    fn sequence(&mut self, maximum: usize) -> Result<&'a [u8], Error> {
        let length = self.long()? as usize;
        if length > maximum {
            return Err(Error::ByteLimit);
        }
        self.take(length)
    }
    fn string(&mut self, maximum: usize) -> Result<&'a [u8], Error> {
        let bytes = self.sequence(maximum + 1)?;
        let Some((&0, text)) = bytes.split_last() else {
            return Err(Error::InvalidResponse);
        };
        if text.contains(&0) {
            return Err(Error::InvalidResponse);
        }
        Ok(text)
    }
    fn end(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
fn long(output: &mut Vec<u8>, word: u32) {
    output.resize((output.len() + 3) & !3, 0);
    output.extend(word.to_be_bytes());
}
fn sequence(output: &mut Vec<u8>, bytes: &[u8]) {
    long(output, bytes.len() as u32);
    output.extend(bytes);
}
fn request(id: u32, key: &[u8], listing: bool) -> Vec<u8> {
    let mut body = Vec::new();
    long(&mut body, 0); // No security, callback or code-set service contexts.
    long(&mut body, id);
    body.push(1); // Reply required.
    sequence(&mut body, key);
    sequence(&mut body, if listing { b"list\0" } else { b"destroy\0" });
    sequence(&mut body, &[]); // Empty deprecated requesting_principal.
    if listing {
        long(&mut body, 32);
    }
    let mut message = b"GIOP\x01\x00\x00\x00".to_vec();
    message.extend((body.len() as u32).to_be_bytes());
    message.extend(body);
    message
}
fn frame(session: &mut Session<'_>) -> Result<(Vec<u8>, bool), Error> {
    let header = session.exact(12)?;
    if header[..6] != *b"GIOP\x01\x00" || header[6] > 1 || header[7] != 1 {
        return Err(Error::InvalidResponse);
    }
    let little = header[6] == 1;
    let word = header[8..].try_into().unwrap();
    let length = if little {
        u32::from_le_bytes(word)
    } else {
        u32::from_be_bytes(word)
    } as usize;
    if !(12..=LIMIT).contains(&length) {
        return Err(Error::ByteLimit);
    }
    Ok((session.exact(length)?, little))
}
fn reply<'a>(body: &'a [u8], little: bool, id: u32) -> Result<(Cdr<'a>, u32), Error> {
    let mut cdr = Cdr {
        bytes: body,
        at: 0,
        little,
    };
    let count = cdr.long()?;
    if count > 16 {
        return Err(Error::ByteLimit);
    }
    let mut contexts = BTreeSet::new();
    for _ in 0..count {
        if !contexts.insert(cdr.long()?) {
            return Err(Error::InvalidResponse);
        }
        cdr.sequence(1024)?;
    }
    if cdr.long()? != id {
        return Err(Error::InvalidResponse);
    }
    let status = cdr.long()?;
    if status > 3 {
        return Err(Error::InvalidResponse);
    }
    Ok((cdr, status))
}
struct Bindings {
    names: Vec<String>,
    count: u32,
    objects: u32,
    contexts: u32,
    omitted: u32,
}
fn bindings(cdr: &mut Cdr<'_>) -> Result<Bindings, Error> {
    let count = cdr.long()?;
    if count > 32 {
        return Err(Error::ByteLimit);
    }
    let mut result = Bindings {
        names: Vec::new(),
        count,
        objects: 0,
        contexts: 0,
        omitted: 0,
    };
    for index in 0..count {
        // NamingContext.list returns single-component names, not arbitrary resolved paths.
        if cdr.long()? != 1 {
            return Err(Error::InvalidResponse);
        }
        let id = cdr.string(256)?;
        let kind = cdr.string(256)?;
        let binding_type = match cdr.long()? {
            0 => {
                result.objects += 1;
                "object"
            }
            1 => {
                result.contexts += 1;
                "context"
            }
            _ => return Err(Error::InvalidResponse),
        };
        let inert = |value: &[u8]| {
            value.iter().all(|byte| (32..=126).contains(byte))
                && !value.windows(3).any(|part| part == b"://")
                && !value.contains(&b'@')
        };
        if index < 16 && inert(id) && inert(kind) && !(id.is_empty() && kind.is_empty()) {
            let tuple = serde_json::to_string(&[
                std::str::from_utf8(id).unwrap(),
                std::str::from_utf8(kind).unwrap(),
            ])
            .map_err(|_| Error::InvalidResponse)?;
            let display = format!("{tuple} ({binding_type})");
            if display.len() <= 512 {
                result.names.push(display);
            } else {
                result.omitted += 1;
            }
        } else {
            result.omitted += 1;
        }
    }
    Ok(result)
}
enum IteratorRef {
    Nil,
    Local(Vec<u8>),
    Unsupported,
}
fn local_profile(bytes: &[u8], endpoint: Endpoint<'_>) -> Result<Option<Vec<u8>>, Error> {
    let Some(&order @ (0 | 1)) = bytes.first() else {
        return Err(Error::InvalidResponse);
    };
    let mut cdr = Cdr {
        bytes,
        at: 1,
        little: order == 1,
    };
    if cdr.take(2)? != [1, 0] {
        return Ok(None);
    }
    let host = cdr.string(253)?;
    let port = cdr.short()?;
    let key = cdr.sequence(256)?;
    cdr.end()?;
    let host = std::str::from_utf8(host).map_err(|_| Error::InvalidResponse)?;
    let selected = host.eq_ignore_ascii_case(endpoint.host)
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip == endpoint.address.ip());
    Ok(
        (selected && port == endpoint.address.port() && !key.is_empty() && key != ROOT)
            .then(|| key.to_vec()),
    )
}
fn iterator(cdr: &mut Cdr<'_>, endpoint: Endpoint<'_>) -> Result<IteratorRef, Error> {
    let type_id = cdr.string(256)?;
    let count = cdr.long()?;
    if count > 16 {
        return Err(Error::ByteLimit);
    }
    let mut local = None;
    let mut internet_profiles = 0;
    for _ in 0..count {
        let tag = cdr.long()?;
        let bytes = cdr.sequence(2048)?;
        if tag == 0 {
            internet_profiles += 1;
            if internet_profiles == 1 {
                local = local_profile(bytes, endpoint)?;
            }
        }
    }
    cdr.end()?;
    if count == 0 && type_id.is_empty() {
        return Ok(IteratorRef::Nil);
    }
    if type_id == b"IDL:omg.org/CosNaming/BindingIterator:1.0"
        && internet_profiles == 1
        && let Some(key) = local
    {
        return Ok(IteratorRef::Local(key));
    }
    Ok(IteratorRef::Unsupported)
}
fn row(details: Details, observed: bool) -> ResultRow {
    ResultRow { id: "native-giop-naming-list".into(), title: "CORBA naming binding advertisements".into(), status: if observed { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details,
        evidence: "One pinned cancellable GIOP 1.0 NameService list(32) request, empty principal/service contexts and strict correlated bounded CDR reply. At most 32 single-component bindings and 16 inert ASCII name/kind pairs are displayed; private address-like, control, non-ASCII and oversized displays are omitted. An explicitly typed same-peer IIOP 1.0 iterator may receive one same-connection destroy solely for transient cleanup; the root key is excluded. No binding resolve, next-page traversal, arbitrary application call, context/binding modification, credential, code loading, callback, endpoint resolution, returned target or plaintext fallback occurs. List and cleanup/IOR failures stay separate. Advertised names/types do not prove reachability, authorization, product/OS identity or vulnerability. A non-nil/unsupported iterator means incomplete inventory and may leave transient server resources until collection".into(),
        recommendation: "Review intended naming-service exposure, binding metadata and iterator cleanup; verify application authorization separately".into() }
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut nonce = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut nonce))
        .map_err(|_| Error::Crypto)?;
    let id = u32::from_be_bytes(nonce);
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&request(id, ROOT, true))?;
    let (body, little) = frame(&mut session)?;
    let (mut cdr, status) = reply(&body, little, id)?;
    let mut details = Details::new();
    details.insert(
        "Validated transport".into(),
        vec![if endpoint.tls { "tls" } else { "tcp" }.into()],
    );
    if status != 0 {
        details.insert("List assessment".into(), vec![format!("Not assessed: GIOP reply status {status}; exception/forward contents discarded without interpretation or follow-up")]);
        return Ok(row(details, false));
    }
    let bindings = bindings(&mut cdr)?;
    details.insert("Advertised binding names/kinds".into(), bindings.names);
    details.insert(
        "Returned binding counts".into(),
        vec![format!(
            "{} bindings: {} object, {} context; {} names omitted from display",
            bindings.count, bindings.objects, bindings.contexts, bindings.omitted
        )],
    );
    details.insert("Display coverage".into(), vec!["One list page, at most 32 bindings and first 16 safe ASCII name/kind pairs; no recursive or complete application inventory".into()]);
    let cleanup = match iterator(&mut cdr, endpoint) {
        Ok(IteratorRef::Nil) => "Nil iterator: returned list covers this context at response time only".into(),
        Ok(IteratorRef::Unsupported) => "Partial inventory: non-nil iterator; cleanup not assessed for unsupported type/profile or off-scope endpoint; no returned target followed".into(),
        Err(error) => format!("Partial inventory: iterator framing not assessed: {}; completed binding list preserved", error.reason()),
        Ok(IteratorRef::Local(key)) => {
            let cleanup = (|| {
                let cleanup_id = id.wrapping_add(1);
                session.send(&request(cleanup_id, &key, false))?;
                let (body, little) = frame(&mut session)?;
                let (cdr, status) = reply(&body, little, cleanup_id)?;
                if status != 0 { return Err(Error::InvalidResponse); }
                cdr.end()
            })();
            match cleanup {
                Ok(()) => "Partial inventory: returned same-peer iterator destroyed; no subsequent bindings requested".into(),
                Err(error) => format!("Partial inventory: same-connection iterator cleanup not assessed: {}; completed binding list preserved", error.reason()),
            }
        }
    };
    details.insert("Iterator/cleanup assessment".into(), vec![cleanup]);
    Ok(row(details, true))
}
#[cfg(test)]
#[path = "native_giop_tests.rs"]
mod tests;
