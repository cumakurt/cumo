// SPDX-License-Identifier: AGPL-3.0-only
//! SSH2 algorithm inventory from native, pre-authentication transport negotiation.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const NAMES: [&str; 10] = [
    "Key exchange",
    "Host key algorithms",
    "Client to server encryption",
    "Server to client encryption",
    "Client to server MAC",
    "Server to client MAC",
    "Client to server compression",
    "Server to client compression",
    "Client to server language",
    "Server to client language",
];
pub(crate) fn string(input: &mut &[u8]) -> Result<Vec<u8>, Error> {
    let length = u32::from_be_bytes(
        input
            .get(..4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ) as usize;
    if length > 8192 {
        return Err(Error::ByteLimit);
    }
    let end = 4usize.checked_add(length).ok_or(Error::ByteLimit)?;
    let value = input.get(4..end).ok_or(Error::InvalidResponse)?.to_vec();
    *input = &input[end..];
    Ok(value)
}
pub fn algorithms(payload: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    if payload.first() != Some(&20) || payload.len() > 32768 {
        return Err(Error::InvalidResponse);
    }
    let mut input = payload.get(17..).ok_or(Error::InvalidResponse)?;
    let mut details = BTreeMap::new();
    for name in NAMES {
        let encoded = string(&mut input)?;
        let value = std::str::from_utf8(&encoded).map_err(|_| Error::InvalidResponse)?;
        let values: Vec<String> = if value.is_empty() {
            vec![]
        } else {
            value.split(',').map(str::to_owned).collect()
        };
        if values.len() > 128
            || values.iter().any(|value| {
                value.is_empty()
                    || value.len() > 128
                    || !value.bytes().all(|b| b.is_ascii_graphic() && b != b',')
            })
        {
            return Err(Error::InvalidResponse);
        }
        details.insert(name.into(), values);
    }
    if input.len() != 5 || input[0] > 1 || input[1..] != [0; 4] {
        return Err(Error::InvalidResponse);
    }
    if NAMES[..8].iter().any(|name| details[*name].is_empty()) {
        return Err(Error::InvalidResponse);
    }
    Ok(details)
}
pub(crate) fn encode_string(bytes: &[u8], out: &mut Vec<u8>) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}
fn proposal() -> Result<Vec<u8>, Error> {
    let mut bytes = vec![20];
    let mut cookie = [0; 16];
    std::io::Read::read_exact(
        &mut std::fs::File::open("/dev/urandom").map_err(|_| Error::Connection)?,
        &mut cookie,
    )
    .map_err(|_| Error::Connection)?;
    bytes.extend(cookie);
    for list in [
        "curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group14-sha256",
        "ssh-ed25519,ecdsa-sha2-nistp256,rsa-sha2-512,rsa-sha2-256",
        "aes128-ctr,aes256-ctr",
        "aes128-ctr,aes256-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        encode_string(list.as_bytes(), &mut bytes);
    }
    bytes.extend([0; 5]);
    Ok(bytes)
}
pub(crate) fn packet(payload: &[u8]) -> Vec<u8> {
    let padding = 8 - ((payload.len() + 5) % 8);
    let padding = if padding < 4 { padding + 8 } else { padding };
    let mut bytes = ((payload.len() + padding + 1) as u32)
        .to_be_bytes()
        .to_vec();
    bytes.push(padding as u8);
    bytes.extend(payload);
    bytes.resize(bytes.len() + padding, 0);
    bytes
}
pub(crate) fn receive(session: &mut Session<'_>) -> Result<Vec<u8>, Error> {
    let header = session.exact(5)?;
    let length =
        u32::from_be_bytes(header[..4].try_into().map_err(|_| Error::InvalidResponse)?) as usize;
    let padding = usize::from(header[4]);
    if !(6..=32768).contains(&length)
        || padding < 4
        || padding >= length
        || !(length + 4).is_multiple_of(8)
    {
        return Err(Error::InvalidResponse);
    }
    let bytes = session.exact(length - 1)?;
    Ok(bytes[..length - 1 - padding].to_vec())
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    let result = (|| {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), &mut active)?;
        session.send(b"SSH-2.0-Cumo\r\n")?;
        let mut banner = None;
        for _ in 0..16 {
            let line = session.line()?;
            if line.starts_with("SSH-2.0-") || line.starts_with("SSH-1.99-") {
                if line.len() > 255 {
                    return Err(Error::InvalidResponse);
                }
                banner = Some(line);
                break;
            }
            if line.starts_with("SSH-") {
                return Err(Error::InvalidResponse);
            }
        }
        let banner = banner.ok_or(Error::InvalidResponse)?;
        session.send(&packet(&proposal()?))?;
        for _ in 0..8 {
            let payload = receive(&mut session)?;
            if payload.first() == Some(&20) {
                let mut details = algorithms(&payload)?;
                details.insert("Server identification".into(), vec![banner]);
                let weak_values: std::collections::BTreeSet<String> = details
                    .iter()
                    .filter(|(name, _)| !name.contains("language"))
                    .flat_map(|(_, values)| values)
                    .filter(|value| {
                        matches!(
                            value.as_str(),
                            "diffie-hellman-group1-sha1"
                                | "ssh-dss"
                                | "3des-cbc"
                                | "arcfour"
                                | "hmac-md5"
                        ) || value.starts_with("arcfour")
                    })
                    .cloned()
                    .collect();
                let weak = !weak_values.is_empty();
                let mut evidence="Validated complete SSH_MSG_KEXINIT lists in both directions; no authentication or session was opened. Advertisements do not establish effective authentication or host-key trust policy".to_owned();
                if weak {
                    evidence.push_str(&format!(
                        ". Legacy algorithm indicators: {}",
                        weak_values
                            .iter()
                            .take(4)
                            .cloned()
                            .collect::<Vec<_>>()
                            .join(", ")
                    ));
                    details.insert(
                        "Legacy algorithm indicators".into(),
                        weak_values.into_iter().collect(),
                    );
                }
                return Ok(ResultRow {id:"native-ssh-algorithms".into(),title:"SSH2 server algorithms".into(),status:if weak {"risk_indicator"} else {"observed"}.into(),severity:if weak {"low"} else {"info"}.into(),evidence,recommendation:"Review legacy algorithm advertisements and require trusted host keys; validate compatibility before changes".into(),details});
            }
            if !matches!(payload.first(), Some(2 | 4)) {
                return Err(Error::InvalidResponse);
            }
        }
        Err(Error::InvalidResponse)
    })();
    vec![result.unwrap_or_else(|error| {
        crate::native_wire::failed("native-ssh-algorithms", "SSH2 server algorithms", error)
    })]
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> Vec<u8> {
        let mut bytes = vec![20];
        bytes.extend([7; 16]);
        for value in [
            "curve25519-sha256",
            "ssh-ed25519",
            "aes128-ctr",
            "aes256-ctr",
            "hmac-sha2-256",
            "hmac-sha2-512",
            "none",
            "none",
            "",
            "",
        ] {
            encode_string(value.as_bytes(), &mut bytes);
        }
        bytes.extend([0; 5]);
        bytes
    }
    #[test]
    fn all_directions_are_preserved_and_truncation_is_rejected() {
        let bytes = fixture();
        let result = algorithms(&bytes).unwrap();
        assert_eq!(result.len(), 10);
        assert_eq!(result["Server to client encryption"], ["aes256-ctr"]);
        for length in 0..bytes.len() {
            assert!(algorithms(&bytes[..length]).is_err());
        }
        let mut bad = bytes.clone();
        bad[17..21].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(algorithms(&bad).is_err());
    }
    #[test]
    fn loopback_negotiation_does_not_authenticate() {
        exchange(fixture(), false);
        let mut legacy = fixture();
        // Replace a single complete name-list, leaving the remaining wire payload intact.
        let old_end = 21 + "curve25519-sha256".len();
        let mut list = Vec::new();
        encode_string(b"diffie-hellman-group1-sha1", &mut list);
        legacy.splice(17..old_end, list);
        exchange(legacy, true);
    }
    fn exchange(payload: Vec<u8>, weak: bool) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut banner = [0; 14];
            socket.read_exact(&mut banner).unwrap();
            assert_eq!(&banner, b"SSH-2.0-Cumo\r\n");
            socket.write_all(b"SSH-2.0-Fixture\r\n").unwrap();
            let mut length = [0; 4];
            socket.read_exact(&mut length).unwrap();
            let length = u32::from_be_bytes(length) as usize;
            let mut proposal = vec![0; length];
            socket.read_exact(&mut proposal).unwrap();
            assert_eq!(proposal[1], 20);
            socket.write_all(&packet(&payload)).unwrap();
            let mut end = [0; 1];
            assert_eq!(socket.read(&mut end).unwrap(), 0);
        });
        let result = run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(
            result[0].status,
            if weak { "risk_indicator" } else { "observed" }
        );
        if weak {
            assert_eq!(
                result[0].details["Legacy algorithm indicators"],
                ["diffie-hellman-group1-sha1"]
            );
            assert!(result[0].evidence.contains("diffie-hellman-group1-sha1"));
        } else {
            assert_eq!(result[0].details.len(), 11);
        }
        assert!(crate::protocol_checks::validate(&result));
    }
}
