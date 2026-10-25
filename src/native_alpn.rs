// SPDX-License-Identifier: AGPL-3.0-only
//! Real TLS ALPN selections, with bounded elimination and no application data.
use crate::{native_wire::Error, protocol_checks::ResultRow};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    time::{Duration, Instant},
};
const PROTOCOLS: &[&str] = &[
    "h2",
    "http/1.1",
    "http/1.0",
    "http/0.9",
    "spdy/3",
    "spdy/2",
    "spdy/1",
    "stun.turn",
    "stun.nat-discovery",
    "webrtc",
    "c-webrtc",
    "ftp",
    "imap",
    "pop3",
    "managesieve",
    "coap",
    "xmpp-client",
    "xmpp-server",
    "acme-tls/1",
    "mqtt",
    "dot",
    "ntske/1",
    "sunrpc",
    "smb",
    "irc",
    "nntp",
    "nnsp",
    "sip/2",
    "tds/8.0",
    "dicom",
    "postgresql",
    "radius/1.0",
    "radius/1.1",
];
pub fn run(
    address: SocketAddr,
    host: &str,
    interface: &str,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> ResultRow {
    let deadline = crate::native_wire::deadline(timeout);
    let mut pending = PROTOCOLS.to_vec();
    let mut selected = Vec::new();
    let mut sessions = Vec::new();
    let mut limitations = Vec::new();
    let mut attempts = 0;
    let mut failure = Error::Connection;
    for _ in 0..8 {
        if !active() {
            failure = Error::Cancelled;
            limitations.push(failure.reason().into());
            break;
        }
        if Instant::now() >= deadline {
            failure = Error::Deadline;
            limitations.push(failure.reason().into());
            break;
        }
        attempts += 1;
        let budget = timeout
            .max(Duration::from_millis(1))
            .min(Duration::from_millis(650))
            .min(deadline.saturating_duration_since(Instant::now()));
        let probe_deadline = Instant::now() + budget;
        let outcome: Result<_, Error> = (|| {
            let socket = crate::net_policy::tcp_connect(address, budget, interface)
                .map_err(|_| Error::Connection)?;
            let tls = crate::tls::TlsStream::wrap_socket_alpn_cancellable(
                socket,
                host,
                &pending,
                probe_deadline,
                &mut active,
            )
            .map_err(|_| Error::Connection)?;
            let protocol = tls.negotiated_alpn().map_err(|_| Error::InvalidResponse)?;
            Ok((protocol, tls.description()))
        })();
        match outcome {
            Ok((protocol, (version, cipher))) => {
                sessions.push(format!("{version}: {cipher}"));
                let Some(protocol) = protocol else {
                    limitations.push("This TLS handshake selected no ALPN from the remaining offer; this does not prove those protocols are unsupported".into());
                    break;
                };
                let Some(index) = pending.iter().position(|offered| *offered == protocol) else {
                    limitations.push("An unoffered ALPN selection was rejected".into());
                    break;
                };
                pending.remove(index);
                selected.push(protocol);
                if pending.is_empty() {
                    break;
                }
            }
            Err(error) => {
                failure = error;
                limitations.push(format!("Remaining offers not assessed: {}. A failed negotiation is not an unsupported-protocol result",error.reason()));
                break;
            }
        }
    }
    if sessions.is_empty() {
        return crate::native_wire::failed(
            "native-tls-alpn",
            "TLS application protocol negotiation",
            failure,
        );
    }
    if attempts == 8 && !pending.is_empty() {
        limitations.push("The eight-handshake enumeration limit was reached".into());
    }
    let details = BTreeMap::from([
        ("Selected application protocols".into(), selected),
        ("Completed TLS handshakes".into(), sessions),
        (
            "Remaining candidate protocols".into(),
            pending.into_iter().map(str::to_owned).collect(),
        ),
        ("Assessment limits".into(), limitations),
        ("Connection attempts".into(), vec![attempts.to_string()]),
    ]);
    ResultRow{id:"native-tls-alpn".into(),title:"TLS application protocol negotiation".into(),status:"observed".into(),severity:"info".into(),details,
        evidence:"Completed TLS handshakes exposed validated ALPN selections from bounded explicit offers. Each selected protocol was removed before the next offer. TLS 1.3 encrypted extensions are decoded by the TLS stack. No application data or credentials were sent; selections do not establish protocol authorization or certificate trust. Unselected candidates are not negative findings".into(),
        recommendation:"Review intended application protocols and verify application authorization and certificate trust separately".into()}
}
#[cfg(test)]
#[path = "native_alpn_tests.rs"]
mod tests;
