// SPDX-License-Identifier: AGPL-3.0-only
//! FINS/TCP node negotiation and fixed CPU Unit Data Read profile, never memory/program access.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
struct Frame {
    command: u32,
    error: u32,
    body: Vec<u8>,
}
fn int(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ))
}
fn packet(command: u32, body: &[u8]) -> Vec<u8> {
    let mut bytes = b"FINS".to_vec();
    bytes.extend(((body.len() + 8) as u32).to_be_bytes());
    bytes.extend(command.to_be_bytes());
    bytes.extend([0; 4]);
    bytes.extend_from_slice(body);
    bytes
}
fn receive(session: &mut Session<'_>) -> Result<Frame, Error> {
    for _ in 0..4 {
        let header = session.exact(8)?;
        if &header[..4] != b"FINS" {
            return Err(Error::InvalidResponse);
        }
        let length = int(&header, 4)? as usize;
        if !(8..=2020).contains(&length) {
            return Err(Error::ByteLimit);
        }
        let frame = session.exact(length)?;
        let command = int(&frame, 0)?;
        let error = int(&frame, 4)?;
        if command == 6 && frame.len() == 8 {
            continue;
        } // Protocol connection-confirmation notifications require no application reply.
        return Ok(Frame {
            command,
            error,
            body: frame[8..].to_vec(),
        });
    }
    Err(Error::ByteLimit)
}
fn nodes(frame: &Frame) -> Result<(u8, u8), Error> {
    if frame.command != 1 || frame.error != 0 || frame.body.len() != 8 {
        return Err(Error::InvalidResponse);
    }
    let client = int(&frame.body, 0)?;
    let server = int(&frame.body, 4)?;
    if !(1..=254).contains(&client) || !(1..=254).contains(&server) || client == server {
        return Err(Error::InvalidResponse);
    }
    Ok((client as u8, server as u8))
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    if bytes.len() != 20 {
        return Err(Error::InvalidResponse);
    }
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    if bytes[end..].iter().any(|byte| !matches!(*byte, 0 | b' '))
        || !bytes[..end]
            .iter()
            .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        return Err(Error::InvalidResponse);
    }
    let text = std::str::from_utf8(&bytes[..end])
        .map_err(|_| Error::InvalidResponse)?
        .trim();
    if text.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(text.into())
}
fn controller(
    frame: &Frame,
    client: u8,
    server: u8,
    sequence: u8,
) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if frame.command == 3 && frame.body.is_empty() {
        return Ok(BTreeMap::from([(
            "Controller metadata assessment".into(),
            vec![format!(
                "Frame-send error notification: 0x{:08x}; no controller identity established",
                frame.error
            )],
        )]));
    }
    let body = &frame.body;
    if frame.command != 2
        || frame.error != 0
        || body.len() < 14
        || !matches!(body[0], 0xc0 | 0xc1)
        || body[1] != 0
        || !(1..=7).contains(&body[2])
        || body[3..9] != [0, client, 0, 0, server, 0]
        || body[9] != sequence
        || body[10..12] != [5, 1]
    {
        return Err(Error::InvalidResponse);
    }
    let code = u16::from_be_bytes([body[12], body[13]]);
    let mut details = BTreeMap::from([(
        "Controller-data end code advertisement".into(),
        vec![format!("0x{code:04x}")],
    )]);
    if code != 0 {
        if body.len() != 14 {
            return Err(Error::InvalidResponse);
        }
        details.insert("Controller metadata assessment".into(),vec!["Selected CPU data query did not complete normally; no model/version/capacity conclusion made".into()]);
        return Ok(details);
    }
    if body.len() != 106 {
        return Err(Error::InvalidResponse);
    }
    details.insert(
        "Controller model advertisement".into(),
        vec![text(&body[14..34])?],
    );
    details.insert(
        "Internal system version advertisement".into(),
        vec![text(&body[34..54])?],
    );
    // Forty system-use bytes are intentionally discarded, even if printable.
    let area = &body[94..106];
    let word = |at| u16::from_be_bytes([area[at], area[at + 1]]);
    details.insert("Area capacity advertisements (raw protocol units)".into(),vec![format!("program_area_size={}; IOM_size={}; DM_words={}; timer_counter={}; expansion_DM_size={}; steps_transitions={}; memory_card_type={}; memory_card_size={}",word(0),area[2],word(3),area[5],area[6],word(7),area[9],word(10))]);
    Ok(details)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&packet(0, &[0; 4]))?;
    let frame = receive(&mut session)?;
    let mut details = if matches!(frame.command, 1 | 3) && frame.error != 0 {
        BTreeMap::from([(
            "Node negotiation error code advertisement".into(),
            vec![format!("0x{:08x}; no controller request sent", frame.error)],
        )])
    } else {
        let (client, server) = nodes(&frame)?;
        let mut details = BTreeMap::from([(
            "Assigned logical node advertisements".into(),
            vec![format!(
                "client={client}; server={server}; logical addresses only, no returned IP/port used"
            )],
        )]);
        let result = (|| {
            let mut sequence = [0];
            std::fs::File::open("/dev/urandom")
                .and_then(|mut file| file.read_exact(&mut sequence))
                .map_err(|_| Error::Connection)?;
            session.send(&packet(
                2,
                &[0x80, 0, 2, 0, server, 0, 0, client, 0, sequence[0], 5, 1, 0],
            ))?;
            controller(&receive(&mut session)?, client, server, sequence[0])
        })();
        match result {
            Ok(values) => details.extend(values),
            Err(error) => {
                details.insert(
                    "Controller metadata assessment".into(),
                    vec![format!(
                        "Not assessed: {}; node negotiation retained, connection closed",
                        error.reason()
                    )],
                );
            }
        }
        details
    };
    details.insert(
        "Transport".into(),
        vec![
            if endpoint.tls {
                "Previously identified TLS"
            } else {
                "Selected TCP profile"
            }
            .into(),
        ],
    );
    Ok(ResultRow{id:"native-fins-controller-info".into(),title:"FINS/TCP controller metadata advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned bounded FINS/TCP automatic logical-node negotiation followed only by CPU UNIT DATA READ 05/01 with selector 00. Exact supported outer framing, assigned node ranges and swapped response route, fresh service-ID, command/end-code and 92-byte selected metadata are validated. Up to three connection-confirmation notifications may be skipped. Node/transport errors and incomplete metadata remain explicit. Model/version/capacity values are unverified advertisements in raw protocol units; system-use bytes are discarded. The TCP profile is supported; UDP and other CPU data profiles remain pending. No memory/program read, RUN/STOP, access-right acquisition, clock/configuration write, credential, routing-table change or returned-target request is sent. TLS is preserved where identified; no OS, firmware correctness, health or CVE assertion is made".into(),recommendation:"Restrict controller management access and independently verify intended FINS node, transport and metadata access policy".into()})
}
#[cfg(test)]
#[path = "native_fins_tests.rs"]
mod tests;
