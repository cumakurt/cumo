// SPDX-License-Identifier: AGPL-3.0-only
//! Ephemeral fixed broker-version subscription; no application topic or publication.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{io::Read, time::Duration};
const TOPIC: &[u8] = b"$SYS/broker/version";
fn field(bytes: &[u8]) -> Vec<u8> {
    let mut out = (bytes.len() as u16).to_be_bytes().to_vec();
    out.extend(bytes);
    out
}
fn packet(session: &mut Session<'_>) -> Result<(u8, Vec<u8>), Error> {
    let header = session.exact(1)?[0];
    let mut length = 0usize;
    let mut scale = 1usize;
    for index in 0..4 {
        let byte = session.exact(1)?[0];
        length = length
            .checked_add(usize::from(byte & 127) * scale)
            .ok_or(Error::ByteLimit)?;
        if byte & 128 == 0 {
            if index > 0 && byte == 0 || length > 4096 {
                return Err(Error::ByteLimit);
            }
            return Ok((header, session.exact(length)?));
        }
        scale *= 128;
    }
    Err(Error::InvalidResponse)
}
fn send(session: &mut Session<'_>, header: u8, body: &[u8]) -> Result<(), Error> {
    if body.len() > 127 {
        return Err(Error::ByteLimit);
    }
    let mut bytes = vec![header, body.len() as u8];
    bytes.extend(body);
    session.send(&bytes)
}
fn version(header: u8, body: &[u8]) -> Result<Option<String>, Error> {
    if !matches!(header, 48 | 49) || body.len() < 2 {
        return Err(Error::InvalidResponse);
    }
    let size = u16::from_be_bytes([body[0], body[1]]) as usize;
    let topic = body.get(2..2 + size).ok_or(Error::InvalidResponse)?;
    if topic != TOPIC {
        return Ok(None);
    }
    let text = std::str::from_utf8(body.get(2 + size..).ok_or(Error::InvalidResponse)?)
        .map_err(|_| Error::InvalidResponse)?;
    if text.is_empty()
        || text.len() > 128
        || !text
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" ._-/".contains(&b))
        || !text.bytes().any(|b| b.is_ascii_digit())
    {
        return Ok(None);
    }
    Ok(Some(text.into()))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut random = [0; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Crypto)?;
    let client = format!(
        "cumo{}",
        random
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    );
    let mut connect = vec![0, 4, b'M', b'Q', b'T', b'T', 4, 2, 0, 3];
    connect.extend(field(client.as_bytes()));
    send(&mut session, 16, &connect)?;
    let (header, reply) = packet(&mut session)?;
    if header != 32 || reply.len() != 2 || reply[0] != 0 || reply[1] > 5 {
        return Err(Error::InvalidResponse);
    }
    let mut row = crate::native_wire::failed(
        "native-mqtt-system-version",
        "MQTT fixed system-topic metadata",
        Error::InvalidResponse,
    );
    row.details
        .insert("Connection return code".into(), vec![reply[1].to_string()]);
    if reply[1] != 0 {
        return Ok(row);
    }
    let mut subscribe = vec![0, 17];
    subscribe.extend(field(TOPIC));
    subscribe.push(0);
    send(&mut session, 130, &subscribe)?;
    let mut acknowledged = false;
    let mut observed = None;
    let result = (|| {
        for _ in 0..4 {
            let (header, body) = packet(&mut session)?;
            match header {
                144 => {
                    if body != [0, 17, 0] {
                        return Err(Error::InvalidResponse);
                    }
                    acknowledged = true;
                }
                48 | 49 => {
                    if let Some(value) = version(header, &body)? {
                        observed = Some(value);
                    }
                }
                _ => return Err(Error::InvalidResponse),
            }
            if acknowledged && observed.is_some() {
                break;
            }
        }
        Ok(())
    })();
    if acknowledged {
        row.status = "observed".into();
        row.details.insert(
            "Validated transport".into(),
            vec![if endpoint.tls { "tls" } else { "tcp" }.into()],
        );
        row.details.insert("Subscription assessment".into(),vec!["Fixed system-version topic accepted at QoS 0; other topics and authorization unassessed".into()]);
    }
    if let Some(version) = observed.filter(|_| acknowledged) {
        row.details
            .insert("Broker version advertisement".into(), vec![version]);
    } else {
        row.details.insert("Version assessment".into(),vec!["Not assessed: no supported fixed-topic value obtained; no empty version or secure state inferred".into()]);
    }
    if let Err(error) = result {
        row.details
            .insert("Receive coverage".into(), vec![error.reason().into()]);
    }
    let cleanup = if acknowledged {
        (|| {
            let mut body = vec![0, 18];
            body.extend(field(TOPIC));
            send(&mut session, 162, &body)?;
            for _ in 0..4 {
                let (header, body) = packet(&mut session)?;
                if header == 176 && body == [0, 18] {
                    send(&mut session, 224, &[])?;
                    return Ok(());
                }
                if !matches!(header, 48 | 49) {
                    return Err(Error::InvalidResponse);
                }
            }
            Err(Error::InvalidResponse)
        })()
    } else {
        Err(Error::InvalidResponse)
    };
    row.details.insert("Cleanup assessment".into(),vec![match cleanup {Ok(())=>"Same-session unsubscribe acknowledged; DISCONNECT sent".into(),Err(error)=>format!("Explicit unsubscribe not confirmed: {}; connection closed with CleanSession=1; compliant peers discard ephemeral session state",error.reason())}]);
    row.evidence="One selected MQTT 3.1.1 connection with a fresh unique client identifier, CleanSession=1, no username/password/will and only one exact $SYS/broker/version subscription at QoS 0. Complete bounded framing, CONNACK, subscription/cleanup packet IDs and exact topic are checked. Other topic payloads are discarded. This temporarily allocates an ephemeral session/subscription; cleanup is explicit when possible and connection closure relies on compliant clean-session semantics. No wildcard, persistent session, PUBLISH, retained-message mutation, application-topic access, credential replay or returned-target connection occurs. Version text is an unverified broker advertisement, not OS, patch, general authorization or CVE proof; missing/denied data remains unassessed. Identified TLS is preserved without downgrade".into();
    row.recommendation="Review intended broker/system-topic exposure and independently validate access controls and maintenance".into();
    Ok(row)
}
#[cfg(test)]
#[path = "native_mqtt_tests.rs"]
mod tests;
