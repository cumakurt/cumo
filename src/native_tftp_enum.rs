// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit TFTP RRQ inventory; first packet only, without ACK or retained file contents.
use crate::{
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    net::{SocketAddr, UdpSocket},
    time::{Duration, Instant},
};
fn filename(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b':'))
        && !name.starts_with('/')
        && !name.split('/').any(|part| part == ".." || part.is_empty())
}
pub fn validate(filenames: &[String], allowed_ports: &[u16]) -> Result<(), String> {
    if filenames.len() > 8 || filenames.iter().any(|name| !filename(name)) {
        return Err("TFTP filenames require at most eight relative printable ASCII paths of at most 128 bytes without empty or parent components, backslashes, colons or controls".into());
    }
    if filenames.iter().collect::<BTreeSet<_>>().len() != filenames.len() {
        return Err("TFTP filenames must be distinct".into());
    }
    if allowed_ports.len() > 16
        || allowed_ports.contains(&0)
        || allowed_ports.iter().collect::<BTreeSet<_>>().len() != allowed_ports.len()
    {
        return Err("TFTP transfer ports require at most 16 distinct nonzero port numbers".into());
    }
    Ok(())
}
fn response(bytes: &[u8]) -> Result<(String, bool), Error> {
    match bytes {
        [0, 3, 0, 1, contents @ ..] if contents.len() <= 512 => Ok((
            "Initial DATA block 1 advertised; contents discarded, file transfer not completed"
                .into(),
            true,
        )),
        [0, 5, high, low, text @ ..]
            if *high == 0
                && *low <= 8
                && (2..=512).contains(&text.len())
                && text.last() == Some(&0)
                && text[..text.len() - 1]
                    .iter()
                    .all(|b| (32..=126).contains(b)) =>
        {
            Ok((
                match low {
                    1 => "ERROR/1: filename reported missing",
                    2 => "ERROR/2: access denied; existence unverified",
                    _ => "Other complete TFTP ERROR; existence unverified",
                }
                .into(),
                false,
            ))
        }
        [0, 6, options @ ..] => {
            if options.last() != Some(&0) || options.len() > 128 {
                return Err(Error::InvalidResponse);
            }
            let fields: Vec<_> = options[..options.len() - 1].split(|b| *b == 0).collect();
            if fields.is_empty() || fields.len() % 2 != 0 {
                return Err(Error::InvalidResponse);
            }
            let mut seen = BTreeSet::new();
            for pair in fields.chunks_exact(2) {
                let key = std::str::from_utf8(pair[0])
                    .map_err(|_| Error::InvalidResponse)?
                    .to_ascii_lowercase();
                if !seen.insert(key.clone())
                    || pair[1].is_empty()
                    || !pair[1].iter().all(u8::is_ascii_digit)
                {
                    return Err(Error::InvalidResponse);
                }
                let value: u64 = std::str::from_utf8(pair[1])
                    .map_err(|_| Error::InvalidResponse)?
                    .parse()
                    .map_err(|_| Error::InvalidResponse)?;
                if !matches!(key.as_str(), "blksize" | "tsize") || (key == "blksize" && value != 8)
                {
                    return Err(Error::InvalidResponse);
                }
            }
            Ok(("Valid requested-option OACK advertised; no ACK sent, file existence/size unverified".into(), true))
        }
        _ => Err(Error::InvalidResponse),
    }
}
fn budget(deadline: Instant, active: &mut dyn FnMut() -> bool) -> Result<Duration, Error> {
    if !active() {
        return Err(Error::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(Error::Deadline);
    }
    Ok(deadline
        .saturating_duration_since(Instant::now())
        .min(Duration::from_millis(50))
        .max(Duration::from_millis(1)))
}
fn retryable(error: &std::io::Error) -> bool {
    matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::Interrupted
    )
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    filenames: &[String],
    allowed_transfer_ports: &[u16],
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if endpoint.tls
        || !endpoint.is_unicast()
        || filenames.is_empty()
        || validate(filenames, allowed_transfer_ports).is_err()
    {
        return Err(Error::InvalidResponse);
    }
    let deadline = crate::native_wire::deadline(timeout);
    let selected = crate::net_policy::scoped_address(
        endpoint.address.ip(),
        endpoint.address.port(),
        endpoint.interface,
    )
    .map_err(|_| Error::Connection)?;
    let mut details = BTreeMap::new();
    // Retain every local binding through the sequence: a stale response cannot be
    // mistaken for the next filename after OS ephemeral-port reuse.
    let mut bindings: Vec<UdpSocket> = Vec::new();
    let mut completed = 0;
    let exchange = (|| {
        for name in filenames {
            budget(deadline, active)?;
            let socket =
                crate::net_policy::udp_bind(endpoint.interface, endpoint.address.is_ipv6())
                    .map_err(|_| Error::Connection)?;
            let mut request = vec![0, 1];
            request.extend_from_slice(name.as_bytes());
            request.extend_from_slice(b"\x00octet\x00blksize\x008\x00tsize\x000\x00");
            socket
                .set_write_timeout(Some(budget(deadline, active)?))
                .map_err(|_| Error::Connection)?;
            if socket
                .send_to(&request, selected)
                .map_err(|_| Error::Connection)?
                != request.len()
            {
                return Err(Error::Connection);
            }
            let mut bytes = [0; 517];
            let mut packets = 0;
            let result = loop {
                socket
                    .set_read_timeout(Some(budget(deadline, active)?))
                    .map_err(|_| Error::Connection)?;
                let (size, source) = match socket.recv_from(&mut bytes) {
                    Ok(reply) => reply,
                    Err(error) if retryable(&error) => continue,
                    Err(_) => return Err(Error::Connection),
                };
                packets += 1;
                if packets > 32 {
                    return Err(Error::ByteLimit);
                }
                if !same_ip(source, selected) {
                    continue;
                }
                if source.port() != selected.port()
                    && !allowed_transfer_ports.contains(&source.port())
                {
                    break "Selected IP replied from a transfer port outside the explicit port scope; not assessed and no follow-up sent".to_owned();
                }
                let (assessment, cancel) = response(&bytes[..size])?;
                completed += 1;
                details.insert(
                    name.clone(),
                    vec![format!("{assessment}; cleanup not completed")],
                );
                let cleanup = if cancel {
                    // ERROR/0 aborts only this client's first-packet exchange. Never
                    // acknowledge DATA/OACK: doing so would authorize more contents.
                    socket
                        .set_write_timeout(Some(budget(deadline, active)?))
                        .map_err(|_| Error::Connection)?;
                    let cancel = b"\x00\x05\x00\x00Inventory stopped\x00";
                    if socket
                        .send_to(cancel, source)
                        .map_err(|_| Error::Connection)?
                        != cancel.len()
                    {
                        return Err(Error::Connection);
                    }
                    "; ERROR/0 cancellation sent to explicitly scoped transfer peer"
                } else {
                    "; server error terminates this request"
                };
                break format!("{assessment}{cleanup}");
            };
            details.insert(name.clone(), vec![result]);
            bindings.push(socket);
        }
        Ok(())
    })();
    let coverage = match exchange {
        Ok(()) => format!(
            "{completed}/{} explicit filenames received complete supported first responses; remaining entries were outside transfer-port scope",
            filenames.len()
        ),
        Err(error) if completed > 0 => format!(
            "Incomplete filename exchange: {}; {completed}/{} validated first responses retained; remaining filenames unassessed",
            error.reason(),
            filenames.len()
        ),
        Err(error) => return Err(error),
    };
    details.insert("Query coverage".into(), vec![coverage]);
    Ok(ResultRow { id: "native-tftp-enum".into(), title: "TFTP explicit filename first-response inventory".into(), status: if completed > 0 { "observed" } else { "not_assessed" }.into(), severity: "info".into(), details, evidence: "At most eight explicit read requests to one selected IP, fresh retained local UDP bindings and one bounded first response each. Requested blksize=8/tsize=0; servers may ignore options and send up to one legacy 512-byte DATA block, which is discarded. Only exact selected or explicitly allowlisted transfer ports are accepted; response framing is not authentication. No WRQ, ACK, continuation, retries, path expansion or file contents/size retention. ERROR codes and OACK do not prove file availability or authorization".into(), recommendation: "Review intended TFTP read exposure and filename access policy; expand transfer-port scope only when explicitly authorized".into() })
}
fn same_ip(source: SocketAddr, selected: SocketAddr) -> bool {
    source.ip() == selected.ip()
        && match (source, selected) {
            (SocketAddr::V6(source), SocketAddr::V6(selected)) => {
                source.scope_id() == selected.scope_id()
            }
            _ => true,
        }
}
#[cfg(test)]
#[path = "native_tftp_enum_tests.rs"]
mod tests;
