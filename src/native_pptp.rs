// SPDX-License-Identifier: AGPL-3.0-only
//! PPTP control-start metadata only. No calls, PPP, GRE or authentication.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
fn packet() -> Vec<u8> {
    let mut bytes = vec![0; 156];
    bytes[..14].copy_from_slice(&[0, 156, 0, 1, 0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0, 1, 0]);
    bytes[16..20].copy_from_slice(&3_u32.to_be_bytes());
    bytes[20..24].copy_from_slice(&3_u32.to_be_bytes());
    bytes[28..40].copy_from_slice(b"cumo.invalid");
    bytes[92..96].copy_from_slice(b"Cumo");
    bytes
}
fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_be_bytes([bytes[at], bytes[at + 1]])
}
fn string(bytes: &[u8]) -> Result<String, Error> {
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    let value = std::str::from_utf8(&bytes[..end]).map_err(|_| Error::InvalidResponse)?;
    if value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    // Padding is unspecified in some implementations; it is never retained.
    Ok(value.into())
}
fn parse(bytes: &[u8]) -> Result<ResultRow, Error> {
    if bytes.len() != 156
        || bytes[..12] != [0, 156, 0, 1, 0x1a, 0x2b, 0x3c, 0x4d, 0, 2, 0, 0]
        || !(1..=5).contains(&bytes[14])
        || (bytes[14] != 2 && bytes[15] != 0)
    {
        return Err(Error::InvalidResponse);
    }
    let result = bytes[14];
    let mut details = BTreeMap::from([
        (
            "Protocol version advertisement".into(),
            vec![format!("{}.{}", bytes[12], bytes[13])],
        ),
        (
            "Control result".into(),
            vec![format!("result {result}; error {}", bytes[15])],
        ),
    ]);
    if result == 1 {
        for (name, value) in [
            ("Host name advertisement", string(&bytes[28..92])?),
            ("Vendor advertisement", string(&bytes[92..156])?),
            (
                "Firmware revision advertisement",
                word(bytes, 26).to_string(),
            ),
            (
                "Maximum channels advertisement",
                word(bytes, 24).to_string(),
            ),
            (
                "Framing capability bits",
                format!(
                    "0x{:08x}",
                    u32::from_be_bytes(
                        bytes[16..20]
                            .try_into()
                            .map_err(|_| Error::InvalidResponse)?
                    )
                ),
            ),
            (
                "Bearer capability bits",
                format!(
                    "0x{:08x}",
                    u32::from_be_bytes(
                        bytes[20..24]
                            .try_into()
                            .map_err(|_| Error::InvalidResponse)?
                    )
                ),
            ),
        ] {
            details.insert(name.into(), vec![value]);
        }
    }
    Ok(ResultRow { id:"native-pptp-version".into(),title:"PPTP control metadata".into(),status:"observed".into(),severity:"info".into(),details,
        evidence:format!("Validated complete Start-Control-Connection-Reply with result {result}. Identity/capability fields are advertisements; a rejected start does not establish a tunnel. No call, GRE/PPP data, credentials or authentication was sent"),
        recommendation:"Verify intentional VPN service exposure and effective tunnel/authentication policy independently".into() })
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(&packet())?;
    let mut reply = session.exact(12)?;
    if word(&reply, 0) != 156 {
        return Err(Error::InvalidResponse);
    }
    reply.extend(session.exact(144)?);
    parse(&reply)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    fn response() -> Vec<u8> {
        let mut bytes = packet();
        bytes[9] = 2;
        bytes[14] = 1;
        bytes[26..28].copy_from_slice(&32838_u16.to_be_bytes());
        bytes[28..92].fill(0);
        bytes[28..35].copy_from_slice(b"fixture");
        bytes[92..156].fill(0);
        bytes[92..103].copy_from_slice(b"Test vendor");
        bytes
    }
    #[test]
    fn pptp_metadata_requires_complete_control_reply_and_never_promotes_denied_identity() {
        let reply = response();
        let row = parse(&reply).unwrap();
        assert_eq!(row.details["Host name advertisement"], ["fixture"]);
        assert_eq!(row.details["Firmware revision advertisement"], ["32838"]);
        assert!(crate::protocol_checks::validate(&[row]));
        for end in 0..reply.len() {
            assert!(parse(&reply[..end]).is_err());
        }
        for at in [0, 2, 4, 5, 6, 7, 9, 11, 14, 15] {
            let mut bad = reply.clone();
            bad[at] = 255;
            assert!(parse(&bad).is_err());
        }
        let mut denied = reply;
        denied[14] = 3;
        denied[28..92].fill(255);
        let row = parse(&denied).unwrap();
        assert_eq!(row.details.len(), 2);
        assert!(row.evidence.contains("result 3"));
    }
    #[test]
    fn native_pptp_sends_only_start_control_request_and_closes_without_call_setup() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0; 156];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(request.as_slice(), packet());
            assert_eq!(request[24..28], [0; 4]);
            socket.write_all(&response()).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "PPTP",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].id, "native-pptp-version");
        assert_eq!(rows[0].status, "observed");
    }
}
