// SPDX-License-Identifier: AGPL-3.0-only
//! Directed DHCPDISCOVER offer metadata; no address commit, renewal or release.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{net::Ipv4Addr, time::Duration};

/// BOOTP fixed header plus the DHCP magic cookie.
const FIXED_SIZE: usize = 240;
const MIN_REQUEST_SIZE: usize = 300;
const MAX_REQUEST_SIZE: usize = 576;
const MAX_REPLY_SIZE: usize = 1500;
const MAX_OPTIONS: usize = 64;
const MAX_DOMAIN_NAME: usize = 128;
const MAX_ADDRESSES: usize = 4;
const MAGIC_COOKIE: [u8; 4] = [99, 130, 83, 99];
const PARAMETER_REQUEST_LIST: [u8; 7] = [1, 3, 6, 15, 28, 51, 54];
/// Records are prefixed with the workflow identifier, matching the other
/// directed-UDP profiles so saved analysis can attribute each advertisement.
const RECORD_KIND: &str = "native-dhcp-offer";
const OFFER: u8 = 2;
const ACK: u8 = 5;
const NAK: u8 = 6;

#[derive(Clone, Copy)]
enum Failure {
    Wire(Error),
    Protocol(&'static str),
}

impl Failure {
    fn reason(self) -> &'static str {
        match self {
            Self::Wire(error) => error.reason(),
            Self::Protocol(reason) => reason,
        }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Wire(error)
    }
}

fn unknown(port: u16, reason: &str) -> UdpObservation {
    UdpObservation {
        port,
        status: "unknown".into(),
        protocol: "DHCP offer (unverified)".into(),
        records: vec![],
        evidence: format!(
            "DHCP offer advertisement not assessed: {reason}; no lease, address or route change and no configuration inference"
        ),
    }
}

fn record(name: &str, value: String) -> Record {
    Record {
        kind: RECORD_KIND.into(),
        name: name.into(),
        value,
    }
}

fn request(xid: [u8; 4], chaddr: [u8; 6]) -> Vec<u8> {
    let mut bytes = vec![0; 236];
    bytes[0] = 1;
    bytes[1] = 1;
    bytes[2] = 6;
    bytes[4..8].copy_from_slice(&xid);
    bytes[28..34].copy_from_slice(&chaddr);
    bytes.extend_from_slice(&MAGIC_COOKIE);
    bytes.extend([53, 1, 1]);
    bytes.extend([55, PARAMETER_REQUEST_LIST.len() as u8]);
    bytes.extend(PARAMETER_REQUEST_LIST);
    bytes.push(255);
    // Padding keeps the datagram above the historical BOOTP minimum without
    // approaching the DHCP maximum that some relays refuse to forward.
    bytes.resize(MIN_REQUEST_SIZE, 0);
    bytes
}

fn address(value: &[u8], reason: &'static str) -> Result<Ipv4Addr, Failure> {
    let octets: [u8; 4] = value.try_into().map_err(|_| Failure::Protocol(reason))?;
    Ok(Ipv4Addr::from(octets))
}

fn addresses(value: &[u8], reason: &'static str) -> Result<Vec<Ipv4Addr>, Failure> {
    if value.is_empty() || !value.len().is_multiple_of(4) {
        return Err(Failure::Protocol(reason));
    }
    Ok(value
        .chunks_exact(4)
        .take(MAX_ADDRESSES)
        .map(|chunk| Ipv4Addr::new(chunk[0], chunk[1], chunk[2], chunk[3]))
        .collect())
}

fn domain(value: &[u8]) -> Result<String, Failure> {
    if value.is_empty()
        || value.len() > MAX_DOMAIN_NAME
        || !value.is_ascii()
        || value
            .iter()
            .any(|byte| byte.is_ascii_control() || *byte == 0x7f)
    {
        return Err(Failure::Protocol("reply domain name option is malformed"));
    }
    String::from_utf8(value.to_vec())
        .map_err(|_| Failure::Protocol("reply domain name option is malformed"))
}

struct Advertisements {
    message_type: u8,
    mask: Option<Ipv4Addr>,
    routers: Vec<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
    domain: Option<String>,
    broadcast: Option<Ipv4Addr>,
    lease_seconds: Option<u32>,
    server: Option<Ipv4Addr>,
}

fn parse(reply: &[u8], xid: [u8; 4], chaddr: [u8; 6]) -> Result<Vec<Record>, Failure> {
    if reply.len() < FIXED_SIZE {
        return Err(Failure::Protocol(
            "reply datagram is shorter than the BOOTP header and magic cookie",
        ));
    }
    if reply.len() > MAX_REPLY_SIZE {
        return Err(Failure::Protocol(
            "reply datagram exceeds the DHCP size bound",
        ));
    }
    if reply[0] != 2 {
        return Err(Failure::Protocol("reply op is not BOOTREPLY"));
    }
    if reply[1] != 1 {
        return Err(Failure::Protocol("reply hardware type is not Ethernet"));
    }
    if reply[2] != 6 {
        return Err(Failure::Protocol(
            "reply hardware address length is not six octets",
        ));
    }
    if reply[4..8] != xid {
        return Err(Failure::Protocol(
            "reply transaction identifier does not match the request",
        ));
    }
    if reply[28..34] != chaddr {
        return Err(Failure::Protocol(
            "reply client hardware address does not match the request",
        ));
    }
    if reply[236..240] != MAGIC_COOKIE {
        return Err(Failure::Protocol("reply magic cookie is not DHCP"));
    }
    let mut advertisements = Advertisements {
        message_type: 0,
        mask: None,
        routers: Vec::new(),
        dns: Vec::new(),
        domain: None,
        broadcast: None,
        lease_seconds: None,
        server: None,
    };
    let mut offset = FIXED_SIZE;
    let mut count = 0;
    let mut ended = false;
    while offset < reply.len() {
        let code = reply[offset];
        offset += 1;
        if code == 0 {
            continue;
        }
        if code == 255 {
            ended = true;
            break;
        }
        count += 1;
        if count > MAX_OPTIONS {
            return Err(Failure::Protocol(
                "reply option stream exceeds the DHCP option bound",
            ));
        }
        if offset >= reply.len() {
            return Err(Failure::Protocol("reply option length is missing"));
        }
        let length = reply[offset] as usize;
        offset += 1;
        let end = offset
            .checked_add(length)
            .ok_or(Failure::Protocol("reply option overruns the datagram"))?;
        if end > reply.len() {
            return Err(Failure::Protocol("reply option overruns the datagram"));
        }
        let value = &reply[offset..end];
        offset = end;
        match code {
            53 => {
                if value.len() != 1 {
                    return Err(Failure::Protocol(
                        "reply DHCP message type option is malformed",
                    ));
                }
                if advertisements.message_type == 0 {
                    advertisements.message_type = value[0];
                }
            }
            1 => {
                if advertisements.mask.is_none() {
                    advertisements.mask =
                        Some(address(value, "reply subnet mask option is malformed")?);
                }
            }
            3 => {
                if advertisements.routers.is_empty() {
                    advertisements.routers = addresses(value, "reply router option is malformed")?;
                }
            }
            6 => {
                if advertisements.dns.is_empty() {
                    advertisements.dns = addresses(value, "reply DNS server option is malformed")?;
                }
            }
            15 => {
                if advertisements.domain.is_none() {
                    advertisements.domain = Some(domain(value)?);
                }
            }
            28 => {
                if advertisements.broadcast.is_none() {
                    advertisements.broadcast = Some(address(
                        value,
                        "reply broadcast address option is malformed",
                    )?);
                }
            }
            51 => {
                if advertisements.lease_seconds.is_none() {
                    let seconds: [u8; 4] = value
                        .try_into()
                        .map_err(|_| Failure::Protocol("reply lease time option is malformed"))?;
                    advertisements.lease_seconds = Some(u32::from_be_bytes(seconds));
                }
            }
            54 => {
                if advertisements.server.is_none() {
                    advertisements.server = Some(address(
                        value,
                        "reply server identifier option is malformed",
                    )?);
                }
            }
            _ => {}
        }
    }
    if !ended {
        return Err(Failure::Protocol(
            "reply option stream lacks the end option",
        ));
    }
    match advertisements.message_type {
        OFFER | ACK => {}
        NAK => return Err(Failure::Protocol("reply is DHCPNAK, not an offer")),
        0 => {
            return Err(Failure::Protocol(
                "reply lacks the DHCP message type option",
            ));
        }
        _ => {
            return Err(Failure::Protocol(
                "reply DHCP message type is neither DHCPOFFER nor DHCPACK",
            ));
        }
    }
    let offered = Ipv4Addr::new(reply[16], reply[17], reply[18], reply[19]);
    let mut records = vec![record("offered_address", offered.to_string())];
    if let Some(mask) = advertisements.mask {
        records.push(record("subnet_mask", mask.to_string()));
    }
    records.extend(
        advertisements
            .routers
            .into_iter()
            .map(|router| record("router", router.to_string())),
    );
    records.extend(
        advertisements
            .dns
            .into_iter()
            .map(|server| record("dns_server", server.to_string())),
    );
    if let Some(name) = advertisements.domain {
        records.push(record("domain_name", name));
    }
    if let Some(broadcast) = advertisements.broadcast {
        records.push(record("broadcast_address", broadcast.to_string()));
    }
    if let Some(seconds) = advertisements.lease_seconds {
        records.push(record("lease_time_seconds", seconds.to_string()));
    }
    if let Some(server) = advertisements.server {
        records.push(record("server_identifier", server.to_string()));
    }
    Ok(records)
}

pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let port = endpoint.address.port();
    let result = (|| {
        if !endpoint.is_unicast() {
            return Err(Failure::Protocol(
                "selected endpoint is not a unicast address; no datagram was sent",
            ));
        }
        if endpoint.tls {
            return Err(Failure::Protocol(
                "TLS is not supported on this DHCP probe; no datagram was sent",
            ));
        }
        if !active() {
            return Err(Failure::Wire(Error::Cancelled));
        }
        let mut random = [0; 10];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| {
                use std::io::Read;
                file.read_exact(&mut random)
            })
            .map_err(|_| Failure::Protocol("random identifier source is unavailable"))?;
        let xid = [random[0], random[1], random[2], random[3]];
        let chaddr = [
            random[4], random[5], random[6], random[7], random[8], random[9],
        ];
        let request = request(xid, chaddr);
        if request.len() < MIN_REQUEST_SIZE || request.len() > MAX_REQUEST_SIZE {
            return Err(Failure::Protocol(
                "request framing is outside the DHCP bound",
            ));
        }
        if !active() {
            return Err(Failure::Wire(Error::Cancelled));
        }
        let mut session =
            Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        // Datagram::send and Datagram::receive re-check the cancellation callback
        // before every I/O slice, so no further step can run after cancellation.
        session.send(&request)?;
        let reply = session.receive()?;
        parse(&reply, xid, chaddr)
    })();
    match result {
        Ok(records) => UdpObservation {
            port,
            status: "responded".into(),
            protocol: "DHCP offer advertisement".into(),
            records,
            evidence: "One connected selected-peer DHCPDISCOVER with a fresh 32-bit xid; the single bounded reply was validated for BOOTP framing, xid, chaddr, magic cookie, a complete bounded option stream and a DHCPOFFER or DHCPACK message type. Only offered address, subnet mask, routers, DNS servers, domain name, broadcast address, lease time and server identifier are retained; xid, chaddr, client identifier, hostname, vendor class and relay data are discarded. No DHCPREQUEST/commit, lease renewal/release/decline, address or route change, second datagram, broadcast, relay or retry occurred. Servers that require source port 68 or ignore unicast DISCOVER remain unassessed; an offer does not prove reachability, authorization, DHCP security or pool availability".into(),
        },
        Err(failure) => unknown(port, failure.reason()),
    }
}

#[cfg(test)]
#[path = "native_dhcp_tests.rs"]
mod tests;
