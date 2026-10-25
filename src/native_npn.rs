// SPDX-License-Identifier: AGPL-3.0-only
//! Deprecated NPN advertisements from one completed TLS handshake; no application data.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let outcome = (|| {
        if !active() {
            return Err(Error::Cancelled);
        }
        let budget = timeout.clamp(Duration::from_millis(1), Duration::from_millis(650));
        let deadline = Instant::now() + budget;
        let socket = crate::net_policy::tcp_connect(endpoint.address, budget, endpoint.interface)
            .map_err(|_| Error::Connection)?;
        let tls = crate::tls::TlsStream::wrap_socket_npn_cancellable(
            socket,
            endpoint.host,
            deadline,
            active,
        )
        .map_err(|_| Error::Connection)?;
        let advertised = tls.advertised_npn();
        let (version, cipher) = tls.description();
        Ok((advertised, version, cipher))
    })();
    match outcome {
        Ok((advertised, version, cipher)) => {
            let offered = advertised.is_some();
            ResultRow{id:"native-tls-npn".into(),title:"TLS legacy next-protocol advertisements".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([("Server-advertised protocols".into(),advertised.unwrap_or_default()),("Completed TLS handshake".into(),vec![format!("{version}: {cipher}")]),("NPN extension observed".into(),vec![offered.to_string()])]),evidence:"One completed pinned inventory TLS handshake with NPN enabled and TLS at most 1.2; default cipher/security policy preserved. At most 32 distinct printable length-prefixed advertisements and 4 KiB are accepted. The first advertisement is selected only to complete transport negotiation; no application data or credential is sent. Advertisements do not establish a usable application, authorization or certificate trust. No NPN offer in this handshake is not proof of unsupported protocols. ALPN remains a separate analysis".into(),..Default::default()}
        }
        Err(error) => crate::native_wire::failed(
            "native-tls-npn",
            "TLS legacy next-protocol advertisements",
            error,
        ),
    }
}
