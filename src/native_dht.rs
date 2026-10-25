// SPDX-License-Identifier: AGPL-3.0-only
//! BEP 5/32 metadata on the selected UDP peer; no bootstrap, torrents or announcements.
use crate::{
    advanced::{Record, UdpObservation},
    native_bencode::{self, Value},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};
fn request(id: &[u8; 20], transaction: &[u8; 8], find: bool) -> Vec<u8> {
    let mut out = b"d1:ad2:id".to_vec();
    native_bencode::string(id, &mut out);
    if find {
        out.extend(b"6:target");
        native_bencode::string(id, &mut out);
        out.extend(b"4:wantl2:n42:n6e");
    }
    out.extend(b"e1:q");
    native_bencode::string(if find { b"find_node" } else { b"ping" }, &mut out);
    out.extend(b"1:t");
    native_bencode::string(transaction, &mut out);
    out.extend(b"1:v");
    native_bencode::string(b"CU01", &mut out);
    out.extend(b"1:y1:qe");
    out
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "DHT selected-peer metadata".into(),
        name: name.into(),
        value,
    }
}
fn field<'a, 'b>(
    values: &'b BTreeMap<&'a [u8], Value<'a>>,
    name: &[u8],
) -> Result<&'b Value<'a>, Error> {
    values.get(name).ok_or(Error::InvalidResponse)
}
fn contacts(bytes: &[u8], v6: bool) -> Result<Vec<String>, Error> {
    let size = if v6 { 38 } else { 26 };
    if !bytes.len().is_multiple_of(size) || bytes.len() / size > 128 {
        return Err(Error::InvalidResponse);
    }
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for chunk in bytes.chunks_exact(size) {
        let port = u16::from_be_bytes([chunk[size - 2], chunk[size - 1]]);
        let ip = if v6 {
            IpAddr::V6(Ipv6Addr::from(
                <[u8; 16]>::try_from(&chunk[20..36]).map_err(|_| Error::InvalidResponse)?,
            ))
        } else {
            IpAddr::V4(Ipv4Addr::new(chunk[20], chunk[21], chunk[22], chunk[23]))
        };
        if port == 0
            || ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip,IpAddr::V4(a)if a.is_broadcast())
        {
            return Err(Error::InvalidResponse);
        }
        if seen.insert((ip, port)) && out.len() < 16 {
            out.push(format!(
                "{}; port {port}; node ID discarded; advertisement only",
                ip
            ));
        }
    }
    Ok(out)
}
#[derive(Debug)]
enum Reply {
    Response {
        node: [u8; 20],
        records: Vec<Record>,
    },
    Denied(u16),
}
fn parse(
    bytes: &[u8],
    transaction: &[u8; 8],
    find: bool,
    expected_node: Option<&[u8; 20]>,
) -> Result<Reply, Error> {
    let decoded = native_bencode::parse(bytes)?;
    let top = decoded.dictionary()?;
    if field(top, b"t")?.bytes()? != transaction {
        return Err(Error::InvalidResponse);
    }
    let kind = field(top, b"y")?.bytes()?;
    if kind == b"e" {
        if top.contains_key(b"r".as_slice()) {
            return Err(Error::InvalidResponse);
        }
        let Value::List(error) = field(top, b"e")? else {
            return Err(Error::InvalidResponse);
        };
        if error.len() != 2 {
            return Err(Error::InvalidResponse);
        }
        let Value::Integer(code) = error[0] else {
            return Err(Error::InvalidResponse);
        };
        if !(201..=204).contains(&code) || error[1].bytes()?.len() > 512 {
            return Err(Error::InvalidResponse);
        }
        return Ok(Reply::Denied(code as u16));
    }
    if kind != b"r"
        || top.contains_key(b"e".as_slice())
        || top.contains_key(b"q".as_slice())
        || top.contains_key(b"a".as_slice())
    {
        return Err(Error::InvalidResponse);
    }
    let response = field(top, b"r")?.dictionary()?;
    let node = <[u8; 20]>::try_from(field(response, b"id")?.bytes()?)
        .map_err(|_| Error::InvalidResponse)?;
    if expected_node.is_some_and(|expected| expected != &node) {
        return Err(Error::InvalidResponse);
    }
    let mut records = Vec::new();
    if let Some(version) = top.get(b"v".as_slice()) {
        let version = version.bytes()?;
        if version.len() == 4 && version[..2].iter().all(u8::is_ascii_alphabetic) {
            records.push(record(
                "client_identifier_advertisement",
                format!(
                    "{}; raw version bytes {}, {}; not installed-product proof",
                    std::str::from_utf8(&version[..2]).map_err(|_| Error::InvalidResponse)?,
                    version[2],
                    version[3]
                ),
            ));
        }
    }
    if find {
        if response.contains_key(b"values".as_slice()) || response.contains_key(b"token".as_slice())
        {
            return Err(Error::InvalidResponse);
        }
        let mut present = false;
        for (key, v6) in [(b"nodes".as_slice(), false), (b"nodes6".as_slice(), true)] {
            if let Some(nodes) = response.get(key) {
                present = true;
                let bytes = nodes.bytes()?;
                let values = contacts(bytes, v6)?;
                records.push(record(
                    if v6 {
                        "ipv6_contact_count"
                    } else {
                        "ipv4_contact_count"
                    },
                    format!(
                        "{} advertised contacts; first 16 distinct displayed; not verified peers",
                        bytes.len() / if v6 { 38 } else { 26 }
                    ),
                ));
                records.extend(values.into_iter().map(|value| {
                    record(
                        if v6 {
                            "ipv6_contact_advertisement"
                        } else {
                            "ipv4_contact_advertisement"
                        },
                        value,
                    )
                }));
            }
        }
        if !present {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(Reply::Response { node, records })
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let mut records = vec![record("native-dht-discovery/status", "not_assessed".into())];
    let mut confirmed = false;
    let outcome = (|| {
        if endpoint.tls || !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let mut random = [0u8; 36];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Connection)?;
        let id = random[..20]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?;
        let first = random[20..28]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?;
        let mut second: [u8; 8] = random[28..36]
            .try_into()
            .map_err(|_| Error::InvalidResponse)?;
        if second == first {
            second[7] ^= 1;
        }
        session.send(&request(&id, &first, false))?;
        let (node, initial) = match parse(&session.receive()?, &first, false, None)? {
            Reply::Response { node, records } => (node, records),
            Reply::Denied(code) => {
                records.push(record("ping_error_code", code.to_string()));
                return Ok(());
            }
        };
        confirmed = true;
        records.extend(initial);
        records[0].value = "observed".into();
        session.send(&request(&id, &second, true))?;
        match parse(&session.receive()?, &second, true, Some(&node))? {
            Reply::Response {
                records: contacts, ..
            } => records.extend(contacts),
            Reply::Denied(code) => records.push(record(
                "contact_inventory_assessment",
                format!("Server error code {code}; raw message discarded; earlier ping retained"),
            )),
        }
        Ok::<(), Error>(())
    })();
    if let Err(error) = outcome {
        records.push(record("remaining_assessment", error.reason().into()));
    }
    UdpObservation{port:endpoint.address.port(),status:if confirmed{"responded"}else{"unknown"}.into(),protocol:if confirmed{"BitTorrent DHT"}else{"DHT (unverified)"}.into(),records,evidence:"At most one BEP 5 ping and one BEP 5/32 find_node query to the same selected connected UDP endpoint, with fresh transaction IDs, stable 20-byte responder ID and canonical bounded bencoding. Find target is this probe's random node ID; both address families are requested. At most 128 contacts per family are parsed and first 16 distinct advertisements displayed; returned IDs are discarded. No public bootstrap, get_peers, infohash/file/user lookup, token use, announce_peer, torrent download, network traversal or returned endpoint connection occurs. Ping survives a failed later inventory; advertisements are not verified identity, reachable peers, installed clients, files or vulnerability proof".into()}
}
#[cfg(test)]
#[path = "native_dht_tests.rs"]
mod tests;
