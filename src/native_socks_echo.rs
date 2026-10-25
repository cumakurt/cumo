// SPDX-License-Identifier: AGPL-3.0-only
//! Opt-in forwarding to one explicit operator-controlled TCP echo peer.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    io::Read,
    net::{IpAddr, SocketAddr},
    time::Duration,
};
fn destination(value: &str) -> Result<SocketAddr, Error> {
    if value.is_empty() || value.len() > 64 {
        return Err(Error::InvalidResponse);
    }
    let address: SocketAddr = value.parse().map_err(|_| Error::InvalidResponse)?;
    let ip = address.ip();
    if address.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || matches!(ip,IpAddr::V4(ip)if ip.is_broadcast())
        || matches!(address,SocketAddr::V6(ip)if ip.scope_id()!=0 || ip.ip().is_unicast_link_local())
    {
        return Err(Error::InvalidResponse);
    }
    Ok(address)
}
pub fn validate(value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Ok(());
    }
    destination(value).map(|_|()).map_err(|_|"SOCKS echo target requires one explicit unicast IP:port (IPv6 in brackets), without DNS, zone IDs or link-local IPv6".into())
}
fn connect_request(address: SocketAddr) -> Vec<u8> {
    let mut bytes = vec![5, 1, 0];
    match address.ip() {
        IpAddr::V4(ip) => {
            bytes.push(1);
            bytes.extend(ip.octets());
        }
        IpAddr::V6(ip) => {
            bytes.push(4);
            bytes.extend(ip.octets());
        }
    }
    bytes.extend(address.port().to_be_bytes());
    bytes
}
fn reply(session: &mut Session<'_>) -> Result<u8, Error> {
    let header = session.exact(4)?;
    if header[0] != 5 || header[1] > 8 || header[2] != 0 {
        return Err(Error::InvalidResponse);
    }
    match header[3] {
        1 => {
            session.exact(4)?;
        }
        4 => {
            session.exact(16)?;
        }
        3 => {
            let size = usize::from(session.exact(1)?[0]);
            if size == 0 || size > 253 {
                return Err(Error::InvalidResponse);
            }
            let raw = session.exact(size)?;
            let host = std::str::from_utf8(&raw).map_err(|_| Error::InvalidResponse)?;
            crate::targets::valid_host(host).map_err(|_| Error::InvalidResponse)?;
        }
        _ => return Err(Error::InvalidResponse),
    }
    session.exact(2)?; // BND endpoint is framing only: discard, never resolve/connect.
    Ok(header[1])
}
pub fn run(
    endpoint: Endpoint<'_>,
    echo: &str,
    exclusions: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row=ResultRow{id:"native-socks-controlled-echo".into(),title:"SOCKS5 controlled destination forwarding assessment".into(),status:"not_assessed".into(),severity:"info".into(),details:BTreeMap::new(),evidence:"Opt-in fresh SOCKS5 session offering only no-auth, followed by at most one CONNECT to the operator-supplied literal unicast TCP echo endpoint. Task exclusions apply to both selected proxy and echo destination. Only after a complete successful CONNECT reply is one small fresh random nonce line sent and its exact echo required. Complete version/method/reserved/address/reply framing is checked. Bind advertisements and nonce bytes are discarded; closing the connection releases this forwarding channel. An echoed nonce is controlled-path evidence, not authenticated destination identity, unrestricted Internet proxy access or a CVE; intentional proxy policy and synthetic/malicious proxy replies remain possible. No default/public destination, DNS, credentials, BIND, UDP association, HTTP request, arbitrary command, retry, returned endpoint, scope expansion or persistent proxy state is used".into(),recommendation:"Use an owned TCP echo service and correlate its logs; verify whether unauthenticated forwarding to this destination is intended by proxy policy".into()};
    let outcome = (|| {
        if !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let destination = destination(echo)?;
        let scope = crate::targets::NetworkScope::from_exclusions(exclusions)
            .map_err(|_| Error::InvalidResponse)?;
        if scope.contains(&destination.ip().to_string())
            || scope.contains(&endpoint.address.ip().to_string())
            || scope.contains(endpoint.host)
        {
            row.details.insert(
                "Scope assessment".into(),
                vec![
                    "Proxy or echo destination excluded; no connection or forwarding request sent"
                        .into(),
                ],
            );
            return Ok(());
        }
        row.details.insert(
            "Explicit echo destination".into(),
            vec![destination.to_string()],
        );
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&[5, 1, 0])?;
        match session.exact(2)?.as_slice() {
            [5, 0] => {}
            [5, 255] => {
                row.status = "observed".into();
                row.details.insert(
                    "No-auth policy".into(),
                    vec!["Declined; no CONNECT or echo sent".into()],
                );
                return Ok(());
            }
            _ => return Err(Error::InvalidResponse),
        }
        session.send(&connect_request(destination))?;
        let status = reply(&mut session)?;
        row.status = "observed".into();
        row.details.insert(
            "CONNECT reply".into(),
            vec![format!(
                "Numeric status {status}; scoped to this destination and exchange only"
            )],
        );
        if status != 0 {
            return Ok(());
        }
        let mut random = [0; 16];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Crypto)?;
        let nonce = format!(
            "CUMO-ECHO:{}\r\n",
            random
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        );
        session.send(nonce.as_bytes())?;
        if session.exact(nonce.len())? != nonce.as_bytes() {
            return Err(Error::InvalidResponse);
        }
        row.status = "risk_indicator".into();
        row.severity = "low".into();
        row.details.insert("Controlled forwarding observation".into(),vec!["Exact fresh nonce echo received after unauthenticated CONNECT; destination identity and broader forwarding scope unverified".into()]);
        Ok::<(), Error>(())
    })();
    if let Err(error) = outcome {
        row.details.insert(
            "Remaining assessment".into(),
            vec![format!(
                "{}; any earlier CONNECT advertisement retained without assuming actual forwarding",
                error.reason()
            )],
        );
    }
    row
}
#[cfg(test)]
#[path = "native_socks_echo_tests.rs"]
mod tests;
