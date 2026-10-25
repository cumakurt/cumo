// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded Telnet option negotiation; no credentials or terminal commands.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
pub(crate) enum Event {
    Data(u8),
    EndOfRecord,
    Command,
    Negotiation { command: u8, option: u8 },
    Subnegotiation { option: u8, bytes: Vec<u8> },
}
pub(crate) fn event(session: &mut Session<'_>) -> Result<Event, Error> {
    let byte = session.exact(1)?[0];
    if byte != 255 {
        return Ok(Event::Data(byte));
    }
    let command = session.exact(1)?[0];
    match command {
        255 => Ok(Event::Data(255)),
        239 => Ok(Event::EndOfRecord),
        241..=249 => Ok(Event::Command),
        251..=254 => Ok(Event::Negotiation {
            command,
            option: session.exact(1)?[0],
        }),
        250 => {
            let option = session.exact(1)?[0];
            let mut bytes = Vec::new();
            loop {
                if bytes.len() >= 16384 {
                    return Err(Error::ByteLimit);
                }
                let byte = session.exact(1)?[0];
                if byte == 255 {
                    match session.exact(1)?[0] {
                        240 => return Ok(Event::Subnegotiation { option, bytes }),
                        255 => bytes.push(255),
                        _ => return Err(Error::InvalidResponse),
                    }
                } else {
                    bytes.push(byte);
                }
            }
        }
        _ => Err(Error::InvalidResponse),
    }
}
/// MS-TNAP IS/REPLY fields: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-tnap/00005f00-6007-4231-a4e8-bc028ca40f10
pub fn ntlm(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&[255, 251, 37])?;
    let mut sent = false;
    for _ in 0..4096 {
        match event(&mut session)? {
            Event::Negotiation {
                command: 254,
                option: 37,
            } => return Err(Error::InvalidResponse),
            Event::Negotiation {
                command: 251,
                option,
            } => session.send(&[255, 254, option])?,
            Event::Negotiation {
                command: 253,
                option,
            } if option != 37 => session.send(&[255, 252, option])?,
            Event::Subnegotiation { option: 37, bytes } if !sent && bytes.first() == Some(&1) => {
                if bytes.len() < 3
                    || !(bytes.len() - 1).is_multiple_of(2)
                    || !bytes[1..].chunks_exact(2).any(|pair| pair == [15, 0])
                {
                    return Err(Error::InvalidResponse);
                }
                let token = crate::auth_attempt::ntlm_type1();
                let mut payload = vec![0, 15, 0, 0];
                payload.extend((token.len() as u32).to_le_bytes());
                payload.extend(2_u32.to_le_bytes());
                payload.extend(token);
                let mut wire = vec![255, 250, 37];
                for byte in payload {
                    wire.push(byte);
                    if byte == 255 {
                        wire.push(255);
                    }
                }
                wire.extend([255, 240]);
                session.send(&wire)?;
                sent = true;
            }
            Event::Subnegotiation { option: 37, bytes } if sent => {
                if bytes.len() < 12
                    || bytes[..4] != [2, 15, 0, 1]
                    || bytes[8..12] != 2_u32.to_le_bytes()
                {
                    return Err(Error::InvalidResponse);
                }
                let size =
                    u32::from_le_bytes(bytes[4..8].try_into().map_err(|_| Error::InvalidResponse)?)
                        as usize;
                if size > 8192 || size + 12 != bytes.len() {
                    return Err(Error::InvalidResponse);
                }
                let details = crate::native_ntlm::parse(&bytes[12..])?;
                return Ok(ResultRow {id:"native-telnet-ntlm-info".into(),title:"Telnet NTLM target metadata".into(),status:"observed".into(),severity:"info".into(),details,
                    evidence:"The peer advertised NTLM with the supported MS-TNAP modifier and returned a complete Type-2 REPLY after a credential-free Type-1 IS request. Challenge bytes were discarded; no Type-3, password, terminal command or authenticated session was sent. Names, version and clock are unverified advertisements".into(),
                    recommendation:"Review intentional NTLM target metadata disclosure and independently verify effective transport and authentication policy".into()});
            }
            _ => {}
        }
    }
    Err(Error::ByteLimit)
}
pub fn inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    let encryption = run(endpoint, timeout, &mut active).unwrap_or_else(|error| {
        crate::native_wire::failed(
            "native-telnet-encryption",
            "Telnet encryption option advertisement",
            error,
        )
    });
    let metadata = ntlm(endpoint, timeout, &mut active).unwrap_or_else(|error| {
        crate::native_wire::failed(
            "native-telnet-ntlm-info",
            "Telnet NTLM target metadata",
            error,
        )
    });
    let screen =
        crate::native_tn3270::run(endpoint, timeout, &mut active).unwrap_or_else(|error| {
            crate::native_wire::failed(
                "native-tn3270-initial-screen",
                "TN3270 initial display projection",
                error,
            )
        });
    vec![encryption, metadata, screen]
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&[255, 253, 38, 255, 251, 38])?;
    let mut details = BTreeMap::new();
    let mut replies = 0;
    for _ in 0..4096 {
        let next = match event(&mut session) {
            Ok(next) => next,
            Err(error) if replies > 0 => {
                details.insert("Remaining negotiation".into(), vec![error.reason().into()]);
                break;
            }
            Err(error) => return Err(error),
        };
        match next {
            Event::Negotiation {
                command,
                option: 38,
            } => {
                let (direction, reply) = match command {
                    251 => ("Server direction", "WILL: encryption option advertised"),
                    252 => ("Server direction", "WONT: encryption option declined"),
                    253 => ("Client direction", "DO: encryption option requested"),
                    254 => ("Client direction", "DONT: encryption option declined"),
                    _ => unreachable!(),
                };
                if details.contains_key(direction) {
                    return Err(Error::InvalidResponse);
                }
                details.insert(direction.into(), vec![reply.into()]);
                replies += 1;
                if replies == 2 {
                    break;
                }
            }
            Event::Negotiation {
                command: 251,
                option,
            } => session.send(&[255, 254, option])?,
            Event::Negotiation {
                command: 253,
                option,
            } => session.send(&[255, 252, option])?,
            Event::Subnegotiation { option: 38, bytes } => {
                details.insert(
                    "Encryption subnegotiation".into(),
                    vec![format!(
                        "{} bytes observed; no algorithm or encrypted session was validated",
                        bytes.len()
                    )],
                );
            }
            _ => {}
        }
    }
    if replies == 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(ResultRow {id:"native-telnet-encryption".into(),title:"Telnet encryption option advertisement".into(),status:"observed".into(),severity:"info".into(),details,
        evidence:"Sent only ENCRYPT option offers and declined unrelated options; explicit replies are retained per direction. Missing directions remain unassessed. Option advertisement does not establish active encryption, strong algorithms or any specific vulnerability".into(),
        recommendation:"Prefer trusted encrypted management transport and independently validate the effective session security".into()})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn telnet_ntlm_validates_send_reply_and_escaped_iac_without_sending_type3() {
        use std::io::{Read, Write};
        for invalid_size in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = [0; 3];
                socket.read_exact(&mut request).unwrap();
                assert_eq!(request, [255, 251, 37]);
                socket
                    .write_all(&[255, 253, 37, 255, 250, 37, 1, 15, 0, 255, 240])
                    .unwrap();
                let mut request = [0; 57];
                socket.read_exact(&mut request).unwrap();
                assert_eq!(&request[..7], &[255, 250, 37, 0, 15, 0, 0]);
                assert_eq!(&request[7..11], &40_u32.to_le_bytes());
                assert_eq!(&request[11..15], &2_u32.to_le_bytes());
                assert_eq!(&request[15..27], b"NTLMSSP\0\x01\0\0\0");
                assert_eq!(&request[55..], &[255, 240]);
                let mut token = crate::native_ntlm::fixture();
                token[24] = 255;
                let mut payload = vec![2, 15, 0, 1];
                payload.extend(((token.len() + usize::from(invalid_size)) as u32).to_le_bytes());
                payload.extend(2_u32.to_le_bytes());
                payload.extend(token);
                let mut reply = vec![255, 250, 37];
                for byte in payload {
                    reply.push(byte);
                    if byte == 255 {
                        reply.push(255);
                    }
                }
                reply.extend([255, 240]);
                socket.write_all(&reply).unwrap();
                assert_eq!(socket.read(&mut [0]).unwrap(), 0);
            });
            let result = ntlm(
                Endpoint {
                    address,
                    host: "localhost",
                    interface: "",
                    tls: false,
                },
                Duration::from_millis(500),
                &mut || true,
            );
            server.join().unwrap();
            if invalid_size {
                assert!(result.is_err());
            } else {
                let row = result.unwrap();
                assert_eq!(row.details["DNS domain name"], ["lab.test"]);
                assert!(crate::protocol_checks::validate(&[row]));
            }
        }
    }
    fn fixture(response: &[u8]) -> ResultRow {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let response = response.to_vec();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket.set_nodelay(true).unwrap();
            let mut request = [0; 6];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request, [255, 253, 38, 255, 251, 38]);
            socket.write_all(b"Login banner\r\n").unwrap();
            for byte in response {
                socket.write_all(&[byte]).unwrap();
            }
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let mut rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "Telnet",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert!(crate::protocol_checks::validate(&rows));
        rows.remove(0)
    }
    #[test]
    fn fragmented_telnet_options_preserve_both_directions_without_authentication() {
        let positive = fixture(&[255, 251, 38, 255, 253, 38]);
        assert_eq!(positive.status, "observed");
        assert!(positive.details["Server direction"][0].starts_with("WILL"));
        assert!(positive.details["Client direction"][0].starts_with("DO:"));
        let negative = fixture(&[255, 252, 38, 255, 254, 38]);
        assert_eq!(negative.status, "observed");
        assert!(negative.details["Server direction"][0].starts_with("WONT"));
        let partial = fixture(&[255, 252, 38]);
        assert_eq!(partial.status, "observed");
        assert!(!partial.details.contains_key("Client direction"));
        assert!(partial.details.contains_key("Remaining negotiation"));
    }
    #[test]
    fn truncated_and_invalid_telnet_subnegotiations_remain_unassessed() {
        assert_eq!(fixture(&[255, 250, 38, 1, 255, 241]).status, "not_assessed");
        assert_eq!(fixture(&[255, 251]).status, "not_assessed");
    }
}
