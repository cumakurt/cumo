// SPDX-License-Identifier: AGPL-3.0-only
//! Passive MySQL protocol-10 inventory. Challenges and connection IDs are discarded.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Result<&'a [u8], Error> {
    let value = bytes.get(..length).ok_or(Error::InvalidResponse)?;
    *bytes = &bytes[length..];
    Ok(value)
}
fn text(bytes: &[u8]) -> Result<String, Error> {
    if bytes.is_empty()
        || bytes.len() > 128
        || bytes.iter().any(|b| !b.is_ascii_graphic() && *b != b' ')
    {
        return Err(Error::InvalidResponse);
    }
    String::from_utf8(bytes.to_vec()).map_err(|_| Error::InvalidResponse)
}
fn parse(payload: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let mut input = payload;
    if take(&mut input, 1)? != [10] {
        return Err(Error::InvalidResponse);
    }
    let end = input
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(Error::InvalidResponse)?;
    let version = text(take(&mut input, end)?)?;
    take(&mut input, 1)?;
    take(&mut input, 12)?; // Connection ID and the first eight challenge bytes.
    if take(&mut input, 1)? != [0] {
        return Err(Error::InvalidResponse);
    }
    let low = u16::from_le_bytes(
        take(&mut input, 2)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    let mut details = BTreeMap::from([
        ("Protocol".into(), vec!["10".into()]),
        ("Server version advertisement".into(), vec![version]),
    ]);
    let mut capabilities = u32::from(low);
    if !input.is_empty() {
        let charset = take(&mut input, 1)?[0];
        let status = u16::from_le_bytes(
            take(&mut input, 2)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        );
        let high = u16::from_le_bytes(
            take(&mut input, 2)?
                .try_into()
                .map_err(|_| Error::InvalidResponse)?,
        );
        capabilities |= u32::from(high) << 16;
        let challenge_length = usize::from(take(&mut input, 1)?[0]);
        take(&mut input, 10)?;
        if capabilities & 0x8000 != 0 {
            take(&mut input, challenge_length.saturating_sub(8).max(13))?;
        }
        if capabilities & 0x80000 != 0 {
            let plugin_end = input
                .iter()
                .position(|byte| *byte == 0)
                .ok_or(Error::InvalidResponse)?;
            let plugin = text(take(&mut input, plugin_end)?)?;
            take(&mut input, 1)?;
            details.insert("Authentication plugin advertisement".into(), vec![plugin]);
        }
        if !input.is_empty() {
            return Err(Error::InvalidResponse);
        }
        details.insert("Character set ID".into(), vec![charset.to_string()]);
        details.insert(
            "Server status flags".into(),
            vec![format!("0x{status:04x}")],
        );
        details.insert(
            "Autocommit advertised".into(),
            vec![(status & 2 != 0).to_string()],
        );
    }
    let names = [
        (0x0001, "Long password"),
        (0x0002, "Found rows"),
        (0x0004, "Long flags"),
        (0x0008, "Connect with database"),
        (0x0010, "No schema"),
        (0x0020, "Compression"),
        (0x0040, "ODBC"),
        (0x0080, "Local files"),
        (0x0100, "Ignore space"),
        (0x0200, "Protocol 4.1"),
        (0x0400, "Interactive"),
        (0x0800, "TLS upgrade"),
        (0x1000, "Ignore SIGPIPE"),
        (0x2000, "Transactions"),
        (0x4000, "Reserved"),
        (0x8000, "Secure connection"),
        (0x10000, "Multiple statements"),
        (0x20000, "Multiple results"),
        (0x40000, "Prepared multiple results"),
        (0x80000, "Plugin authentication"),
        (0x100000, "Connect attributes"),
        (0x200000, "Length-encoded authentication"),
        (0x400000, "Expired passwords"),
        (0x800000, "Session tracking"),
        (0x1000000, "Deprecate EOF"),
        (0x2000000, "Optional result metadata"),
        (0x4000000, "Zstandard compression"),
        (0x8000000, "Query attributes"),
        (0x40000000, "SSL verification flag"),
        (0x80000000, "Remember options"),
    ];
    details.insert(
        "Capability flags".into(),
        vec![format!("0x{capabilities:08x}")],
    );
    details.insert(
        "Advertised capabilities".into(),
        names
            .iter()
            .filter(|(bit, _)| capabilities & bit != 0)
            .map(|(_, name)| (*name).into())
            .collect(),
    );
    Ok(details)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let header = session.exact(4)?;
    let size = usize::from(header[0]) | usize::from(header[1]) << 8 | usize::from(header[2]) << 16;
    if header[3] != 0 || !(16..=16384).contains(&size) {
        return Err(Error::InvalidResponse);
    }
    let details = parse(&session.exact(size)?)?;
    Ok(ResultRow {
        id: "native-mysql-info".into(), title: "MySQL server handshake inventory".into(),
        status: "observed".into(), severity: "info".into(), details,
        evidence: "Validated a complete protocol-10 server greeting; authentication plugin, capabilities and status are advertisements. Challenge bytes and connection identifiers were discarded; no authentication, TLS upgrade, query or file request was sent".into(),
        recommendation: "Review advertised database/TLS capabilities and supported authentication plugins; effective authorization and CVE applicability require separate assessment".into(),
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn greeting() -> Vec<u8> {
        let flags = 0x0008_aa00_u32;
        let mut bytes = b"\x0a8.4.2\0".to_vec();
        bytes.extend(7_u32.to_le_bytes());
        bytes.extend(b"SECRET12\0");
        bytes.extend((flags as u16).to_le_bytes());
        bytes.push(45);
        bytes.extend(2_u16.to_le_bytes());
        bytes.extend(((flags >> 16) as u16).to_le_bytes());
        bytes.push(21);
        bytes.extend([0; 10]);
        bytes.extend(b"CHALLENGE123\0");
        bytes.extend(b"caching_sha2_password\0");
        bytes
    }
    #[test]
    fn mysql_metadata_requires_complete_fields_and_never_retains_challenges() {
        let bytes = greeting();
        let details = parse(&bytes).unwrap();
        assert_eq!(
            details["Authentication plugin advertisement"],
            ["caching_sha2_password"]
        );
        assert!(details["Advertised capabilities"].contains(&"TLS upgrade".into()));
        assert_eq!(details["Autocommit advertised"], ["true"]);
        let encoded = serde_json::to_string(&details).unwrap();
        assert!(!encoded.contains("SECRET") && !encoded.contains("CHALLENGE"));
        for length in 0..bytes.len() {
            // The historical greeting format legitimately stops after lower capability flags.
            if length != 22 {
                assert!(parse(&bytes[..length]).is_err(), "accepted {length}");
            }
        }
        let mut bad = bytes.clone();
        bad[0] = 9;
        assert!(parse(&bad).is_err());
        let mut trailing = bytes;
        trailing.push(0);
        assert!(parse(&trailing).is_err());
    }
    #[test]
    fn loopback_mysql_inventory_sends_no_client_packet() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let payload = greeting();
            let size = payload.len();
            let mut bytes = vec![size as u8, (size >> 8) as u8, (size >> 16) as u8, 0];
            bytes.extend(payload);
            socket.write_all(&bytes).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "MySQL",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].status, "observed");
        assert!(crate::protocol_checks::validate(&rows));
    }
}
