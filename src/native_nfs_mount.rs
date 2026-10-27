// SPDX-License-Identifier: AGPL-3.0-only
//! Scoped mountd EXPORT inventory; no MOUNT, NFS handle or file operation.
use crate::{
    native_rpc::{self, Xdr},
    native_rpc_programs::{self, Reply},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

fn exchange(
    endpoint: Endpoint<'_>,
    id: u32,
    procedure: (u32, u32, u32),
    arguments: &[u8],
    deadline: Instant,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<u8>, Error> {
    let (program, version, number) = procedure;
    let mut request = native_rpc_programs::request(id, program, version, number);
    request.extend(arguments);
    let mut frame = ((request.len() as u32) | 0x80000000).to_be_bytes().to_vec();
    frame.extend(request);
    let mut session = Session::connect(endpoint, deadline, active)?;
    session.send(&frame)?;
    native_rpc::tcp_reply(&mut session)
}
fn flag(xdr: &mut Xdr<'_>) -> Result<bool, Error> {
    match xdr.number()? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(Error::InvalidResponse),
    }
}
fn exports(bytes: &[u8]) -> Result<(Vec<String>, usize), Error> {
    let mut xdr = Xdr { bytes, at: 0 };
    let mut values = Vec::new();
    let mut unrestricted = 0;
    while flag(&mut xdr)? {
        if values.len() >= 128 {
            return Err(Error::ByteLimit);
        }
        let path = xdr.text(1024)?;
        if !path.starts_with('/') {
            return Err(Error::InvalidResponse);
        }
        let mut clients = Vec::new();
        while flag(&mut xdr)? {
            if clients.len() >= 128 {
                return Err(Error::ByteLimit);
            }
            let client = xdr.text(255)?;
            if client.is_empty() {
                return Err(Error::InvalidResponse);
            }
            clients.push(client);
        }
        if clients.is_empty() || clients.contains(&"*") {
            unrestricted += 1;
        }
        let mut value = format!(
            "{path}: {}",
            if clients.is_empty() {
                "(everyone)".into()
            } else {
                clients.join(", ")
            }
        );
        if value.len() > 480 {
            while value.len() > 465 {
                value.pop();
            }
            value.push_str(" [truncated]");
        }
        values.push(value);
    }
    xdr.finished()?;
    Ok((values, unrestricted))
}
pub fn run(
    endpoint: Endpoint<'_>,
    allowed_ports: &[u16],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    run_profile(
        endpoint,
        endpoint.address.port() == 111,
        allowed_ports,
        timeout,
        active,
    )
}
fn run_profile(
    endpoint: Endpoint<'_>,
    mapper: bool,
    allowed_ports: &[u16],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let deadline = crate::native_wire::deadline(timeout);
    let mut details = BTreeMap::new();
    let mut observed = false;
    let mut attempts = Vec::new();
    let result = (|| {
        if !endpoint.is_unicast() || endpoint.tls || allowed_ports.contains(&0) {
            return Err(Error::InvalidResponse);
        }
        let initial = native_rpc::nonce()?;
        for (index, version) in [3, 1].into_iter().enumerate() {
            let mut target = endpoint;
            let id = initial.wrapping_add((index * 2) as u32);
            if mapper {
                let arguments = [100005u32, version, 6, 0]
                    .into_iter()
                    .flat_map(u32::to_be_bytes)
                    .collect::<Vec<_>>();
                let reply = exchange(
                    endpoint,
                    id,
                    (100000, 2, 3),
                    &arguments,
                    deadline,
                    &mut *active,
                )?;
                match native_rpc_programs::envelope(id, &reply)? {
                    Reply::Success(body) => {
                        let mut xdr = Xdr { bytes: body, at: 0 };
                        let port = xdr.number()?;
                        xdr.finished()?;
                        if port > 65535 {
                            return Err(Error::InvalidResponse);
                        }
                        if port == 0 {
                            attempts.push(format!("Mount v{version}: mapper returned port zero; availability unassessed"));
                            continue;
                        }
                        attempts.push(format!("Mount v{version}: TCP port {port} advertised"));
                        if !allowed_ports.contains(&(port as u16)) {
                            attempts.push("Returned mountd port outside explicitly selected TCP ports; no follow-up connection".into());
                            break;
                        }
                        target.address.set_port(port as u16);
                    }
                    other => {
                        attempts.push(format!(
                            "Mapper response {other:?}; no returned service contacted"
                        ));
                        break;
                    }
                }
            }
            let xid = id.wrapping_add(1);
            let reply = exchange(
                target,
                xid,
                (100005, version, 5),
                &[],
                deadline,
                &mut *active,
            )?;
            match native_rpc_programs::envelope(xid, &reply)? {
                Reply::Success(body) => {
                    let (values, world) = exports(body)?;
                    details.insert("Export paths and client policy".into(), values);
                    details.insert("Export summary".into(),vec![format!("{world} export(s) advertise no client restriction or wildcard policy; effective authorization unverified")]);
                    attempts.push(format!(
                        "Mount v{version} EXPORT complete on selected same-peer TCP port {}",
                        target.address.port()
                    ));
                    observed = true;
                    break;
                }
                Reply::Unavailable | Reply::Version(_, _) => {
                    attempts.push(format!(
                        "Mount v{version}: explicit program/version/procedure unavailability"
                    ));
                }
                other => {
                    attempts.push(format!(
                        "Mount v{version}: {other:?}; no fallback after rejection"
                    ));
                    break;
                }
            }
        }
        Ok::<(), Error>(())
    })();
    details.insert("Protocol and scope outcomes".into(), attempts);
    if let Err(error) = result {
        details.insert(
            "Remaining assessment".into(),
            vec![format!("Not assessed: {}", error.reason())],
        );
    }
    ResultRow {id:"native-nfs-showmount".into(),title:"NFS mountd export paths and client policies".into(),status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"Selected TCP endpoint only: port 111 queries portmapper GETPORT specifically for mountd program 100005, TCP, versions 3 then 1. Returned ports are followed only on the same pinned IP/interface and within explicitly selected TCP ports. Direct selected mountd endpoints receive EXPORT procedure 5. Version fallback requires port zero or explicit program/version/procedure unavailability; malformed, denied or incomplete replies stop. Complete transaction-correlated bounded RPC records and strict XDR lists required. Only export paths and advertised client policies are retained; no MOUNT, UNMOUNT, NFS file/handle operation, credential, write or returned-host connection. Export policy is an unverified advertisement, not effective authorization proof".into(),
        recommendation:"Review intended export visibility and independently verify effective NFS client and file permissions".into()}
}
#[cfg(test)]
#[path = "native_nfs_mount_tests.rs"]
mod tests;
