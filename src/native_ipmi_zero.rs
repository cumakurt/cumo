// SPDX-License-Identifier: AGPL-3.0-only
//! IPMI 2.0 tables 13-9..14: bounded RAKP-none proof, no management command.
use super::{Datagram, Error, Record, record};
use std::io::Read;
fn packet(kind: u8, session: u32, sequence: u32, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![6, 0, 255, 7, 6, kind];
    bytes.extend(session.to_le_bytes());
    bytes.extend(sequence.to_le_bytes());
    bytes.extend((payload.len() as u16).to_le_bytes());
    bytes.extend(payload);
    bytes
}
fn payload(bytes: &[u8], kind: u8) -> Result<&[u8], Error> {
    if bytes.len() < 16
        || bytes.len() > 128
        || bytes[..6] != [6, 0, 255, 7, 6, kind]
        || bytes[6..14] != [0; 8]
        || u16::from_le_bytes([bytes[14], bytes[15]]) as usize != bytes.len() - 16
    {
        return Err(Error::InvalidResponse);
    }
    Ok(&bytes[16..])
}
fn response(
    bytes: &[u8],
    kind: u8,
    tag: u8,
    console: u32,
    success: usize,
) -> Result<(u8, &[u8]), Error> {
    let body = payload(bytes, kind)?;
    if body.len() < 8
        || body[0] != tag
        || body[2..4] != [0, 0]
        || body[4..8] != console.to_le_bytes()
        || body[1] > 0x12
        || body.len() != if body[1] == 0 { success } else { 8 }
    {
        return Err(Error::InvalidResponse);
    }
    Ok((body[1], body))
}
fn algorithms() -> Vec<u8> {
    let mut bytes = Vec::new();
    for kind in 0..3 {
        bytes.extend([kind, 0, 0, 8, 0, 0, 0, 0]);
    }
    bytes
}
fn close_request(managed: u32, sequence: u8) -> Vec<u8> {
    let mut body = vec![0x20, 0x18, 0xc8, 0x81, (sequence & 63) << 2, 0x3c];
    body.extend(managed.to_le_bytes());
    body.push(super::checksum(&body[3..]));
    packet(0, managed, 1, &body)
}
pub(super) fn assess(session: &mut Datagram<'_>) -> Result<Vec<Record>, Error> {
    let mut random = [0u8; 21];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Crypto)?;
    let console = u32::from_le_bytes(random[..4].try_into().unwrap()) | 1;
    let tag = random[4];
    let mut open = vec![tag, 1, 0, 0];
    open.extend(console.to_le_bytes());
    open.extend(algorithms());
    session.send(&packet(0x10, 0, 0, &open))?;
    let wire = session.receive()?;
    let body = payload(&wire, 0x11)?;
    if body.len() < 8
        || body[0] != tag
        || body[3] != 0
        || body[4..8] != console.to_le_bytes()
        || body[1] > 0x12
    {
        return Err(Error::InvalidResponse);
    }
    if body[1] != 0 {
        if body.len() != 8 || body[2] != 0 {
            return Err(Error::InvalidResponse);
        }
        return Ok(vec![
            record("native-ipmi-cipher-zero/status", "observed".into()),
            record(
                "cipher_zero_session_assessment",
                format!(
                    "Open Session explicitly rejected cipher-zero callback profile with status 0x{:02x}; this does not prove other roles/user profiles are protected",
                    body[1]
                ),
            ),
        ]);
    }
    if body.len() != 36 || body[2] != 1 || body[12..] != algorithms() {
        return Err(Error::InvalidResponse);
    }
    let managed = u32::from_le_bytes(body[8..12].try_into().unwrap());
    if managed == 0 {
        return Err(Error::InvalidResponse);
    }
    let result = (|| {
        let first_tag = tag.wrapping_add(1);
        let mut first = vec![first_tag, 0, 0, 0];
        first.extend(managed.to_le_bytes());
        first.extend(&random[5..21]);
        first.extend([1, 0, 0, 0]);
        session.send(&packet(0x12, 0, 0, &first))?;
        let wire = session.receive()?;
        let (status, _) = response(&wire, 0x13, first_tag, console, 40)?;
        if status != 0 {
            return Ok((
                false,
                format!(
                    "RAKP Message 2 denied the empty-name callback profile with status 0x{status:02x}; Open Session alone is not proof of usable cipher zero"
                ),
            ));
        }
        let final_tag = tag.wrapping_add(2);
        let mut third = vec![final_tag, 0, 0, 0];
        third.extend(managed.to_le_bytes());
        session.send(&packet(0x14, 0, 0, &third))?;
        let wire = session.receive()?;
        let (status, _) = response(&wire, 0x15, final_tag, console, 8)?;
        if status != 0 {
            return Ok((
                false,
                format!(
                    "RAKP Message 4 denied session activation with status 0x{status:02x}; no usable cipher-zero session established"
                ),
            ));
        }
        Ok((true,"Genuine cipher-zero Open Session and RAKP 1/2/3/4 completed with authentication/integrity/confidentiality algorithm zero, empty user name and requested maximum callback role. RAKP-none required and received no authentication-code bytes. This confirms credential-free cipher-zero session activation for this exact profile; administrator/user privilege, command authorization and broader authentication bypass remain unassessed".into()))
    })();
    match result {
        Ok((true, evidence)) => {
            let closed = session.send(&close_request(managed, tag)).is_ok();
            Ok(vec![
                record("native-ipmi-cipher-zero/status", "risk_indicator".into()),
                record("cipher_zero_session_assessment", evidence),
                record(
                    "cipher_zero_own_session_cleanup",
                    format!(
                        "best_effort_Close_Session_request_sent={closed}; only the newly negotiated managed-session identifier was addressed; no privileged management command or privilege change was sent"
                    ),
                ),
            ])
        }
        other => {
            let mut abort = vec![tag.wrapping_add(3), 0x0f, 0, 0];
            abort.extend(managed.to_le_bytes());
            let _ = session.send(&packet(0x14, 0, 0, &abort));
            other.map(|(_, evidence)| {
                vec![
                    record("native-ipmi-cipher-zero/status", "observed".into()),
                    record("cipher_zero_session_assessment", evidence),
                ]
            })
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rakp_none_requires_exact_correlated_session_tags_and_absent_authenticator() {
        let mut body = vec![7, 0, 0, 0];
        body.extend(0x12345678u32.to_le_bytes());
        body.extend([0x31; 32]);
        let good = packet(0x13, 0, 0, &body);
        assert!(response(&good, 0x13, 7, 0x12345678, 40).is_ok());
        for size in 0..good.len() {
            assert!(response(&good[..size], 0x13, 7, 0x12345678, 40).is_err());
        }
        assert!(response(&good, 0x13, 8, 0x12345678, 40).is_err());
        assert!(response(&good, 0x13, 7, 1, 40).is_err());
        body.extend([0x99; 20]);
        assert!(response(&packet(0x13, 0, 0, &body), 0x13, 7, 0x12345678, 40).is_err());
    }
    #[test]
    fn independent_bmc_fixture_requires_all_rakp_messages_before_positive_and_only_closes_own_session()
     {
        use std::net::UdpSocket;
        let server = UdpSocket::bind("127.0.0.1:0").unwrap();
        let address = server.local_addr().unwrap();
        server
            .set_read_timeout(Some(std::time::Duration::from_secs(2)))
            .unwrap();
        let peer = std::thread::spawn(move || {
            let mut bytes = [0; 256];
            let (size, source) = server.recv_from(&mut bytes).unwrap();
            assert_eq!(&bytes[..6], &[6, 0, 255, 7, 6, 0x10]);
            assert_eq!(size, 48);
            let open = &bytes[16..size];
            assert_eq!(&open[1..4], &[1, 0, 0]);
            let tag = open[0];
            let console = &open[4..8];
            assert_eq!(
                &open[8..],
                &[
                    0, 0, 0, 8, 0, 0, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 2, 0, 0, 8, 0, 0, 0, 0
                ]
            );
            let console: [u8; 4] = console.try_into().unwrap();
            let managed = [0x78, 0x56, 0x34, 0x12];
            let mut reply = vec![tag, 0, 1, 0];
            reply.extend(console);
            reply.extend(managed);
            reply.extend([
                0, 0, 0, 8, 0, 0, 0, 0, 1, 0, 0, 8, 0, 0, 0, 0, 2, 0, 0, 8, 0, 0, 0, 0,
            ]);
            server.send_to(&packet(0x11, 0, 0, &reply), source).unwrap();
            let (size, again) = server.recv_from(&mut bytes).unwrap();
            assert_eq!(source, again);
            assert_eq!(size, 44);
            assert_eq!(bytes[5], 0x12);
            assert_eq!(&bytes[20..24], &managed);
            assert_eq!(&bytes[40..44], &[1, 0, 0, 0]);
            let mut second = vec![bytes[16], 0, 0, 0];
            second.extend(console);
            second.extend([0x61; 16]);
            second.extend([0x72; 16]);
            server
                .send_to(&packet(0x13, 0, 0, &second), source)
                .unwrap();
            let (size, _) = server.recv_from(&mut bytes).unwrap();
            assert_eq!(size, 24);
            assert_eq!(bytes[5], 0x14);
            assert_eq!(bytes[17], 0);
            assert_eq!(&bytes[20..24], &managed);
            let mut fourth = vec![bytes[16], 0, 0, 0];
            fourth.extend(console);
            server
                .send_to(&packet(0x15, 0, 0, &fourth), source)
                .unwrap();
            let (size, _) = server.recv_from(&mut bytes).unwrap();
            assert_eq!(bytes[5], 0);
            assert_eq!(&bytes[6..10], &managed);
            assert_eq!(&bytes[10..14], &[1, 0, 0, 0]);
            assert_eq!(bytes[21], 0x3c);
            assert_eq!(&bytes[22..26], &managed);
            assert_eq!(size, 27);
            assert_eq!(
                bytes[19..size]
                    .iter()
                    .fold(0u8, |sum, byte| sum.wrapping_add(*byte)),
                0
            );
            server
                .set_read_timeout(Some(std::time::Duration::from_millis(50)))
                .unwrap();
            assert!(server.recv_from(&mut bytes).is_err());
        });
        let mut active = || true;
        let mut session = Datagram::connect(
            crate::native_wire::Endpoint {
                address,
                host: "unused",
                interface: "",
                tls: false,
            },
            std::time::Instant::now() + std::time::Duration::from_secs(2),
            &mut active,
        )
        .unwrap();
        let records = assess(&mut session).unwrap();
        peer.join().unwrap();
        assert!(
            records
                .iter()
                .any(|record| record.name == "native-ipmi-cipher-zero/status"
                    && record.value == "risk_indicator")
        );
        let serialized = serde_json::to_string(&records).unwrap();
        assert!(!serialized.contains("61616161"));
        assert!(!serialized.contains("72727272"));
        assert!(!serialized.contains("12345678"));
    }
}
