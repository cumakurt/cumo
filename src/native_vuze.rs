// SPDX-License-Identifier: AGPL-3.0-only
//! Azureus/Vuze DHT PING advertisement: one correlated ping, no traversal.
//!
//! Wire layout follows the published Vuze DHT packet format: a request header
//! with connection/action/transaction/version/vendor/network/local-version
//! fields, the local node address, instance identifier and time, and a reply
//! header that echoes the transaction and connection identifiers. Only the
//! advertised protocol version, vendor and network are retained.
use crate::{
    native_wire::{Datagram, Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Read,
    net::{IpAddr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const ID: &str = "native-vuze-dht-info";
const TITLE: &str = "Vuze/Azureus DHT ping advertisement";

const ACTION_PING_REQUEST: u32 = 1024;
const ACTION_PING_REPLY: u32 = 1025;
const ACTION_ERROR_REPLY: u32 = 1032;
const ERROR_WRONG_ADDRESS: u32 = 1;
/// `RESTRICT_ID3`; the reference helper advertises this version.
const PROTOCOL_VERSION: u8 = 50;
const VERSION_VENDOR_ID: u8 = 14;
const VERSION_NETWORKS: u8 = 9;
/// `VIVALDI`: from this version the PING reply body may carry coordinates.
const VERSION_VIVALDI: u8 = 10;
const MAX_RESPONSE: usize = 1024;

const SCOPE: &str = "One Azureus/Vuze DHT PING request (action 1024) to the selected connected unicast UDP endpoint: fresh random connection, transaction and instance identifiers, a connection ID with its most significant bit set, the local socket address and port, protocol version 50, vendor 0 and network 0. One reply datagram of at most 1024 bytes is accepted only as a PING reply (action 1025) whose transaction and connection identifiers equal the request with a complete version-dependent header. Only the advertised protocol version, vendor and network are retained; connection, transaction and instance identifiers, Vivaldi coordinates, other reply bodies and error addresses are discarded. Advertised values are unverified self-declarations that do not prove installed software, NAT state, peer inventory or a vulnerability. No FIND_NODE, FIND_VALUE, STORE, KEY_BLOCK, bootstrap, returned-peer connection, alternate-address retry, credential or state change was sent";

const RECOMMENDATION: &str = "Restrict DHT node reachability when public peer discovery is not intended and verify the advertised implementation independently";

/// Fresh per-run identifiers. The published format requires a random
/// connection ID whose most significant bit is set.
struct Identifiers {
    connection: [u8; 8],
    transaction: u32,
    instance: u32,
}

#[derive(Debug)]
struct Reply {
    protocol: u8,
    vendor: Option<u8>,
    network: Option<u32>,
}

#[derive(Debug)]
enum Outcome {
    Ping(Reply),
    Error(Option<u32>),
}

fn identifiers() -> Result<Identifiers, Error> {
    let mut random = [0u8; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let mut connection = [0u8; 8];
    connection.copy_from_slice(&random[..8]);
    connection[0] |= 0x80;
    Ok(Identifiers {
        connection,
        transaction: u32::from_be_bytes([random[8], random[9], random[10], random[11]]),
        instance: u32::from_be_bytes([random[12], random[13], random[14], random[15]]),
    })
}

fn word32(bytes: &[u8], at: usize) -> Result<u32, Error> {
    let value = bytes.get(at..at + 4).ok_or(Error::InvalidResponse)?;
    Ok(u32::from_be_bytes([value[0], value[1], value[2], value[3]]))
}

fn address(local: SocketAddr) -> Vec<u8> {
    match local.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    }
}

fn timestamp() -> Result<u64, Error> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::Connection)?;
    u64::try_from(elapsed.as_millis()).map_err(|_| Error::Connection)
}

/// The published request header order: connection, action, transaction,
/// protocol version, vendor, network, local protocol version, address, instance
/// and time in milliseconds since the epoch. The reference helper sends
/// seconds; the documented field is milliseconds, which is what is sent here.
fn request(ids: &Identifiers, local: SocketAddr) -> Result<Vec<u8>, Error> {
    let ip = address(local);
    let time = timestamp()?;
    let mut out = Vec::with_capacity(42);
    out.extend(ids.connection);
    out.extend(ACTION_PING_REQUEST.to_be_bytes());
    out.extend(ids.transaction.to_be_bytes());
    out.push(PROTOCOL_VERSION);
    out.push(0);
    out.extend(0u32.to_be_bytes());
    out.push(PROTOCOL_VERSION);
    out.push(ip.len() as u8);
    out.extend(ip);
    out.extend(local.port().to_be_bytes());
    out.extend(ids.instance.to_be_bytes());
    out.extend(time.to_be_bytes());
    Ok(out)
}

/// Parses the reply header. Vendor and network fields only exist from their
/// documented protocol versions onwards; the instance identifier is read to
/// keep the framing exact and then discarded.
fn parse(bytes: &[u8], ids: &Identifiers) -> Result<Outcome, Error> {
    if bytes.len() > MAX_RESPONSE {
        return Err(Error::ByteLimit);
    }
    let action = word32(bytes, 0)?;
    if word32(bytes, 4)? != ids.transaction {
        return Err(Error::InvalidResponse);
    }
    if bytes.get(8..16) != Some(ids.connection.as_slice()) {
        return Err(Error::InvalidResponse);
    }
    let protocol = *bytes.get(16).ok_or(Error::InvalidResponse)?;
    let mut at = 17;
    let vendor = if protocol >= VERSION_VENDOR_ID {
        let vendor = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        at += 1;
        Some(vendor)
    } else {
        None
    };
    let network = if protocol >= VERSION_NETWORKS {
        let network = word32(bytes, at)?;
        at += 4;
        Some(network)
    } else {
        None
    };
    word32(bytes, at)?;
    at += 4;
    if action == ACTION_ERROR_REPLY {
        let kind = if bytes.len() >= at + 4 {
            Some(word32(bytes, at)?)
        } else {
            None
        };
        return Ok(Outcome::Error(kind));
    }
    if action != ACTION_PING_REPLY {
        return Err(Error::InvalidResponse);
    }
    // Below VIVALDI a PING reply body must be empty; from VIVALDI on it may
    // carry opaque network coordinates, which are neither parsed nor retained.
    if protocol < VERSION_VIVALDI && at != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    Ok(Outcome::Ping(Reply {
        protocol,
        vendor,
        network,
    }))
}

fn observed(reply: &Reply) -> ResultRow {
    let vendor = match reply.vendor {
        Some(0) => "Azureus (0)".to_owned(),
        Some(1) => "ShareNet (1)".to_owned(),
        Some(255) => "unknown (255)".to_owned(),
        Some(value) => format!("unrecognized ({value})"),
        None => format!("not present below protocol version {VERSION_VENDOR_ID}"),
    };
    let network = match reply.network {
        Some(0) => "Stable (0)".to_owned(),
        Some(1) => "CVS (1)".to_owned(),
        Some(value) => format!("unrecognized ({value})"),
        None => format!("not present below protocol version {VERSION_NETWORKS}"),
    };
    let details = BTreeMap::from([
        (
            "Advertised protocol version".to_owned(),
            vec![reply.protocol.to_string()],
        ),
        ("Advertised vendor".to_owned(), vec![vendor]),
        ("Advertised network".to_owned(), vec![network]),
        (
            "Response correlation".to_owned(),
            vec![
                "Reply transaction and connection identifiers matched the PING request; both identifiers were discarded"
                    .to_owned(),
            ],
        ),
    ]);
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details,
        evidence: SCOPE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn unassessed(reason: &str) -> Vec<ResultRow> {
    vec![ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        details: BTreeMap::from([("Assessment".into(), vec![reason.into()])]),
        evidence: format!(
            "Vuze DHT ping assessment not completed: {reason}. No bootstrap, traversal, returned-peer connection, alternate-address retry, credential or state change was sent"
        ),
        recommendation: RECOMMENDATION.into(),
    }]
}

fn rejected(kind: Option<u32>) -> Vec<ResultRow> {
    // The reference script retries with the address carried by this error. That
    // would trust target-provided addressing, so the reply is only reported.
    match kind {
        Some(ERROR_WRONG_ADDRESS) => unassessed(
            "Node replied with ERROR type 1, rejecting the advertised source address (typically NAT); the returned address was discarded and no retry with it was performed",
        ),
        Some(kind) => unassessed(&format!(
            "Node replied with ERROR type {kind}; the advertised address was not reused and no retry was performed"
        )),
        None => unassessed(
            "Node replied with an ERROR message without a complete error type; no retry was performed",
        ),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if endpoint.tls || !endpoint.is_unicast() {
        return unassessed(
            "Non-unicast or TLS endpoint rejected before transport; no datagram was sent",
        );
    }
    let ids = match identifiers() {
        Ok(ids) => ids,
        Err(error) => return unassessed(error.reason()),
    };
    let outcome = (|| {
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        let request = request(&ids, session.local_address())?;
        session.send(&request)?;
        parse(&session.receive()?, &ids)
    })();
    match outcome {
        Ok(Outcome::Ping(reply)) => vec![observed(&reply)],
        Ok(Outcome::Error(kind)) => rejected(kind),
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => unassessed(error.reason()),
    }
}

#[cfg(test)]
#[path = "native_vuze_tests.rs"]
mod tests;
