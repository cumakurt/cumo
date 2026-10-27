// SPDX-License-Identifier: AGPL-3.0-only
//! Directed SQL resolution and DAC advertisements, without contacting advertised ports.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{
    collections::BTreeSet,
    time::{Duration, Instant},
};

#[derive(Debug, PartialEq)]
struct Instance {
    name: String,
    version: String,
    clustered: bool,
    port: Option<u16>,
    server: String,
    pipe: Option<String>,
}
fn instances(packet: &[u8]) -> Result<Vec<Instance>, Error> {
    if packet.len() < 3
        || packet.len() > 8192
        || packet[0] != 5
        || usize::from(u16::from_le_bytes([packet[1], packet[2]])) != packet.len() - 3
    {
        return Err(Error::InvalidResponse);
    }
    let body = std::str::from_utf8(&packet[3..]).map_err(|_| Error::InvalidResponse)?;
    if !body.ends_with(";;") || !body.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(Error::InvalidResponse);
    }
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in body[..body.len() - 2].split(";;") {
        if raw.len() + 2 > 1024 || result.len() == 16 {
            return Err(Error::ByteLimit);
        }
        let fields: Vec<_> = raw.split(';').collect();
        if fields.len() < 8
            || fields[0] != "ServerName"
            || fields[2] != "InstanceName"
            || fields[4] != "IsClustered"
            || fields[6] != "Version"
            || fields[1].is_empty()
            || fields[1].len() > 255
            || fields[3].is_empty()
            || fields[3].len() > 255
            || fields[3].trim() != fields[3]
            || !seen.insert(fields[3].to_ascii_lowercase())
            || !matches!(fields[5], "Yes" | "No")
            || !(3..=4).contains(&fields[7].split('.').count())
            || fields[7]
                .split('.')
                .any(|part| part.is_empty() || part.parse::<u16>().is_err())
            || fields[7].len() > 23
            || fields[7].is_empty()
            || !fields[7].bytes().all(|b| b.is_ascii_digit() || b == b'.')
        {
            return Err(Error::InvalidResponse);
        }
        let mut at = 8;
        let mut protocols = BTreeSet::new();
        let mut port = None;
        let mut pipe = None;
        while at < fields.len() {
            let key = fields[at];
            let count = match key {
                "np" | "tcp" | "via" | "rpc" | "spx" | "adsp" => 1,
                "bv" => 5,
                _ => return Err(Error::InvalidResponse),
            };
            if !protocols.insert(key)
                || at + count >= fields.len()
                || fields[at + 1..=at + count]
                    .iter()
                    .any(|value| value.is_empty())
            {
                return Err(Error::InvalidResponse);
            }
            if key == "np" {
                if fields[at + 1].len() > 255 {
                    return Err(Error::ByteLimit);
                }
                pipe = Some(fields[at + 1].into());
            }
            if key == "tcp" {
                let value = fields[at + 1];
                if value.len() > 5 || !value.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(Error::InvalidResponse);
                }
                port = Some(
                    value
                        .parse::<u16>()
                        .ok()
                        .filter(|p| *p != 0)
                        .ok_or(Error::InvalidResponse)?,
                );
            }
            at += count + 1;
        }
        result.push(Instance {
            name: fields[3].into(),
            version: fields[7].into(),
            clustered: fields[5] == "Yes",
            port,
            server: fields[1].into(),
            pipe,
        });
    }
    Ok(result)
}
/// Version advertisements are mapped only to product families and explicitly
/// known base service-pack builds; unknown update levels are never guessed.
pub(crate) fn release(version: &str) -> String {
    let components = version.split('.').collect::<Vec<_>>();
    let family = match components.first().copied().unwrap_or("") {
        "17" => "SQL Server 2025",
        "16" => "SQL Server 2022",
        "15" => "SQL Server 2019",
        "14" => "SQL Server 2017",
        "13" => "SQL Server 2016",
        "12" => "SQL Server 2014",
        "11" => "SQL Server 2012",
        "10" if components.get(1) == Some(&"50") => "SQL Server 2008 R2",
        "10" => "SQL Server 2008",
        "9" => "SQL Server 2005",
        "8" => "SQL Server 2000",
        _ => return "Unmapped advertised release; installed identity unverified".into(),
    };
    let level = match version {
        "13.0.6300.2" => "SP3 base build",
        "13.0.5026.0" => "SP2 base build",
        "13.0.4001.0" => "SP1 base build",
        _ => "update/service-pack level not established",
    };
    format!("{family}; {level}")
}
pub(crate) fn instance_count(packet: &[u8]) -> Result<usize, Error> {
    instances(packet).map(|records| records.len())
}
fn dac_request(name: &str) -> Result<Vec<u8>, Error> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b';' || b == b' ')
    {
        return Err(Error::InvalidResponse);
    }
    let mut request = vec![0x0f, 1];
    request.extend(name.as_bytes());
    request.push(0);
    Ok(request)
}
fn dac_port(packet: &[u8]) -> Result<u16, Error> {
    // Unlike normal resolution replies, DAC's length includes the header.
    if packet.len() != 6 || packet[..4] != [5, 6, 0, 1] {
        return Err(Error::InvalidResponse);
    }
    Ok(u16::from_le_bytes([packet[4], packet[5]]))
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "SQL Browser selected-peer metadata".into(),
        name: name.into(),
        value,
    }
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let deadline = crate::native_wire::deadline(timeout);
    let mut confirmed = false;
    let mut records = vec![record("native-mssql-dac/status", "not_assessed".into())];
    let outcome = (|| {
        if endpoint.tls || !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut ports = BTreeSet::new();
        let mut bindings = Vec::new();
        let discovered = {
            let mut session = Datagram::connect(
                endpoint,
                deadline.min(Instant::now() + Duration::from_millis(500)),
                &mut *active,
            )?;
            ports.insert(session.local_address().port());
            bindings.push(session.retain_local_binding()?);
            session.send(&[3])?;
            instances(&session.receive()?)?
        };
        confirmed = true;
        records.push(record("instance_count", discovered.len().to_string()));
        let mut observed = 0;
        for (index, instance) in discovered.iter().enumerate() {
            records.push(record(
                &format!("instance_{}_advertisement", index + 1),
                format!(
                    "{} / {}; version {} ({}); clustered {}; TCP port {}; named pipe {}; unverified advertisement",
                    instance.server,
                    instance.name,
                    instance.version,
                    release(&instance.version),
                    instance.clustered,
                    instance
                        .port
                        .map_or_else(|| "not advertised".into(), |p| p.to_string()),
                    instance.pipe.as_deref().unwrap_or("not advertised")
                ),
            ));
            if index >= 4 {
                continue;
            }
            let result = (|| {
                let request = dac_request(&instance.name)?;
                // DAC has no echoed instance/transaction. A new distinct local UDP port
                // prevents a late reply from another instance being accepted as this one.
                let mut session = Datagram::connect(
                    endpoint,
                    deadline.min(Instant::now() + Duration::from_millis(350)),
                    &mut *active,
                )?;
                if !ports.insert(session.local_address().port()) {
                    return Err(Error::InvalidResponse);
                }
                bindings.push(session.retain_local_binding()?);
                session.send(&request)?;
                dac_port(&session.receive()?)
            })();
            let value = match result {
                Ok(port) => {
                    observed += 1;
                    if port == 0 {
                        "Port zero advertised; DAC availability unassessed".into()
                    } else {
                        format!("TCP port {port} advertised; not contacted; access unassessed")
                    }
                }
                Err(error) => format!(
                    "Not assessed: {}; earlier instance advertisement retained",
                    error.reason()
                ),
            };
            records.push(record(&format!("instance_{}_dac", index + 1), value));
        }
        if observed > 0 {
            records[0].value = "observed".into();
        }
        records.push(record(
            "dac_query_limit",
            format!(
                "First {} of {} instance advertisements selected; at most four DAC requests",
                discovered.len().min(4),
                discovered.len()
            ),
        ));
        Ok::<(), Error>(())
    })();
    if let Err(error) = outcome {
        records.push(record("remaining_assessment", error.reason().into()));
    }
    UdpObservation { port:endpoint.address.port(), status:if confirmed {"responded"} else {"unknown"}.into(), protocol:if confirmed {"SQL Browser"} else {"SQL Browser (unverified)"}.into(), records, evidence:"One directed SQL Browser instance query and at most four DAC port queries to the selected endpoint, within one cancellation/deadline budget. Complete bounded ASCII instance records and exact DAC version/length are required. Distinct fresh local UDP ports separate DAC replies; this protocol has no authenticated identity or echoed instance/nonce. Unsupported encodings, oversized records and failed queries remain unassessed. Server names and optional transport paths are retained as metadata without following them. Returned names, versions and ports are advertisements only; no TCP connection to advertised ports, login, SQL execution, administrative session, endpoint expansion, multicast or state change occurs. Port zero and silence do not establish disabled or secure DAC".into() }
}
#[cfg(test)]
#[path = "native_sql_browser_tests.rs"]
mod tests;
