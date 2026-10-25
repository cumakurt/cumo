// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed metadata-store reads over the native v3 protocol; no application-store or write operations.
use crate::{
    native_wire::{Endpoint, Error, Session},
    native_xml::Element,
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
type Details = BTreeMap<String, Vec<String>>;
#[derive(Clone, Copy)]
enum Metadata {
    Cluster,
    Stores,
}
impl Metadata {
    fn key(self) -> &'static [u8] {
        match self {
            Self::Cluster => b"cluster.xml",
            Self::Stores => b"stores.xml",
        }
    }
}
fn request(metadata: Metadata) -> Vec<u8> {
    let mut bytes = vec![1, 0, 8];
    bytes.extend(b"metadata");
    bytes.extend([0, 0]);
    bytes.extend((metadata.key().len() as u32).to_be_bytes());
    bytes.extend(metadata.key());
    bytes.push(0);
    bytes
}
fn value(bytes: &[u8]) -> Result<&[u8], Error> {
    if bytes.len() < 11 || bytes.len() > 24576 {
        return Err(Error::InvalidResponse);
    }
    let entries = usize::from(u16::from_be_bytes([bytes[0], bytes[1]]));
    let width = usize::from(bytes[2]);
    if entries > 64 || !(1..=8).contains(&width) {
        return Err(Error::InvalidResponse);
    }
    let end = 3 + entries * (2 + width) + 8;
    if end >= bytes.len() {
        return Err(Error::InvalidResponse);
    }
    let mut previous = None;
    for entry in bytes[3..end - 8].chunks_exact(2 + width) {
        let node = u16::from_be_bytes([entry[0], entry[1]]);
        if node > 32767
            || previous.is_some_and(|last| node <= last)
            || (width == 8 && entry[2] & 128 != 0)
        {
            return Err(Error::InvalidResponse);
        }
        previous = Some(node);
    }
    Ok(&bytes[end..])
}
enum Response {
    Value(Vec<u8>),
    Denied(i16),
    Empty,
}
fn receive(session: &mut Session<'_>) -> Result<Response, Error> {
    let code = i16::from_be_bytes(session.exact(2)?.try_into().unwrap());
    if code != 0 {
        let length = u16::from_be_bytes(session.exact(2)?.try_into().unwrap()) as usize;
        if length > 2048 {
            return Err(Error::ByteLimit);
        }
        session.exact(length)?;
        return Ok(Response::Denied(code));
    }
    let count = u32::from_be_bytes(session.exact(4)?.try_into().unwrap());
    if count == 0 {
        return Ok(Response::Empty);
    }
    if count != 1 {
        return Err(Error::InvalidResponse);
    }
    let length = u32::from_be_bytes(session.exact(4)?.try_into().unwrap()) as usize;
    if !(11..=24576).contains(&length) {
        return Err(Error::ByteLimit);
    }
    let bytes = session.exact(length)?;
    Ok(Response::Value(value(&bytes)?.to_vec()))
}
fn scalar<'a>(element: &'a Element, name: &str) -> Result<&'a str, Error> {
    let value = element
        .child("", name)
        .and_then(Element::scalar)
        .ok_or(Error::InvalidResponse)?;
    if value.is_empty() || value.len() > 256 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
fn integer(element: &Element, name: &str) -> Result<u16, Error> {
    scalar(element, name)?
        .parse()
        .map_err(|_| Error::InvalidResponse)
}
fn xml(bytes: &[u8], name: &str) -> Result<Element, Error> {
    let root = crate::native_xml::parse(bytes).ok_or(Error::InvalidResponse)?;
    if !root.uri.is_empty() || root.name != name || !root.text.trim().is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(root)
}
fn cluster(bytes: &[u8]) -> Result<Details, Error> {
    let root = xml(bytes, "cluster")?;
    let name = scalar(&root, "name")?;
    let servers = root
        .children
        .iter()
        .filter(|child| child.uri.is_empty() && child.name == "server")
        .collect::<Vec<_>>();
    if servers.is_empty() || servers.len() > 64 {
        return Err(Error::InvalidResponse);
    }
    let mut ids = BTreeSet::new();
    let mut partitions = BTreeSet::new();
    let mut nodes = Vec::new();
    for server in &servers {
        let id = integer(server, "id")?;
        if id > 32767 || !ids.insert(id) {
            return Err(Error::InvalidResponse);
        }
        let host = crate::targets::valid_host(scalar(server, "host")?)
            .map_err(|_| Error::InvalidResponse)?;
        let socket = integer(server, "socket-port")?;
        let admin = integer(server, "admin-port")?;
        if socket == 0 || admin == 0 {
            return Err(Error::InvalidResponse);
        }
        let list = server
            .child("", "partitions")
            .and_then(Element::scalar)
            .ok_or(Error::InvalidResponse)?;
        if list.len() > 8192 {
            return Err(Error::ByteLimit);
        }
        let mut partition_count = 0;
        for token in list.split(',').filter(|_| !list.is_empty()) {
            let partition: u32 = token.trim().parse().map_err(|_| Error::InvalidResponse)?;
            if partition > i32::MAX as u32 || !partitions.insert(partition) {
                return Err(Error::InvalidResponse);
            }
            partition_count += 1;
            if partition_count > 1024 {
                return Err(Error::ByteLimit);
            }
        }
        if nodes.len() < 16 {
            nodes.push(format!("id={id}; host={host}; socket_port={socket}; admin_port={admin}; partitions={partition_count}"));
        }
    }
    Ok(Details::from([
        ("Cluster name advertisement".into(), vec![name.into()]),
        ("Node advertisements".into(), nodes),
        (
            "Cluster inventory coverage".into(),
            vec![format!(
                "{} nodes, {} unique partitions parsed; at most 16 nodes displayed; returned hosts/ports never contacted",
                servers.len(),
                partitions.len()
            )],
        ),
    ]))
}
fn stores(bytes: &[u8]) -> Result<Details, Error> {
    let root = xml(bytes, "stores")?;
    let mut names = BTreeSet::new();
    let mut entries = Vec::new();
    let mut count = 0;
    for store in root
        .children
        .iter()
        .filter(|child| child.uri.is_empty() && child.name == "store")
    {
        count += 1;
        if count > 64 {
            return Err(Error::ByteLimit);
        }
        let name = scalar(store, "name")?;
        if !names.insert(name) {
            return Err(Error::InvalidResponse);
        }
        let persistence = scalar(store, "persistence")?;
        let routing = scalar(store, "routing")?;
        if !matches!(routing, "client" | "server") {
            return Err(Error::InvalidResponse);
        }
        if entries.len() < 16 {
            let entry = format!("name={name}; persistence={persistence}; routing={routing}");
            if entry.len() > 512 {
                return Err(Error::ByteLimit);
            }
            entries.push(entry);
        }
    }
    let views = root
        .children
        .iter()
        .filter(|child| child.uri.is_empty() && child.name == "view")
        .count();
    Ok(Details::from([
        ("Store definition advertisements".into(), entries),
        (
            "Store inventory coverage".into(),
            vec![format!(
                "{count} store definitions parsed; at most 16 displayed; {views} view definitions not expanded; owners, descriptions, serializer/configuration and data contents discarded"
            )],
        ),
    ]))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(b"vp3")?;
    if session.exact(2)? != b"ok" {
        return Err(Error::InvalidResponse);
    }
    let mut details = Details::new();
    let mut complete = false;
    for metadata in [Metadata::Cluster, Metadata::Stores] {
        session.send(&request(metadata))?;
        let result = match receive(&mut session) {
            Ok(Response::Value(bytes)) => match metadata {
                Metadata::Cluster => cluster(&bytes),
                Metadata::Stores => stores(&bytes),
            },
            Ok(Response::Denied(code)) => {
                details.insert("Metadata response code".into(),vec![format!("{code}; raw server error text discarded; authentication policy not established")]);
                break;
            }
            Ok(Response::Empty) => {
                details.insert("Metadata assessment".into(),vec!["No versioned metadata value returned; not a complete cluster/store inventory".into()]);
                break;
            }
            Err(error) => Err(error),
        };
        match result {
            Ok(values) => {
                details.extend(values);
                complete = matches!(metadata, Metadata::Stores);
            }
            Err(error) => {
                details.insert("Metadata assessment".into(), vec![error.reason().into()]);
                break;
            }
        }
    }
    let observed = details.contains_key("Cluster name advertisement");
    details.insert("Assessment coverage".into(),vec![if complete {"Selected cluster.xml and stores.xml profiles parsed; not a complete configuration or data assessment"}else{"Metadata assessment incomplete; completed advertisements retained and subsequent metadata operations stopped"}.into()]);
    Ok(ResultRow{id:"native-voldemort-info".into(),title:"Voldemort native metadata-store advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"One pinned cancellable native v3 connection, exact protocol acceptance and at most two fixed GETs in the metadata namespace: cluster.xml and stores.xml. Normal local routing with no transforms, no application store selection, key enumeration, data traversal, credential, write, delete, repair, administrative operation or returned-target query. Bounded versioned response/clock framing and complete XML are required; DTD and external/custom entities are rejected. Vector-clock contents and error text are discarded. Advertisements do not prove effective access policy, vendor, operating system or a vulnerability".into(),recommendation:"Review intended metadata exposure and independently verify network access controls and application-store authorization".into()})
}
#[cfg(test)]
#[path = "native_voldemort_tests.rs"]
mod tests;
