// SPDX-License-Identifier: AGPL-3.0-only
//! Erlang port-mapper inventory never connects to advertised node ports.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
fn parse(bytes: &[u8]) -> Result<BTreeMap<String, Vec<String>>, Error> {
    let port = u32::from_be_bytes(
        bytes
            .get(..4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    );
    if !(1..=65535).contains(&port) {
        return Err(Error::InvalidResponse);
    }
    let text = std::str::from_utf8(&bytes[4..]).map_err(|_| Error::InvalidResponse)?;
    if !text.is_empty() && !text.ends_with('\n') {
        return Err(Error::InvalidResponse);
    }
    let mut nodes = Vec::new();
    let mut seen = BTreeSet::new();
    for line in text.split_terminator('\n') {
        let (name, port) = line
            .strip_prefix("name ")
            .and_then(|line| line.rsplit_once(" at port "))
            .ok_or(Error::InvalidResponse)?;
        if name.is_empty()
            || name.len() > 255
            || name.chars().any(char::is_control)
            || !seen.insert(name)
            || nodes.len() >= 128
            || port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Error::InvalidResponse);
        }
        let port = port.parse::<u16>().map_err(|_| Error::InvalidResponse)?;
        if port == 0 {
            return Err(Error::InvalidResponse);
        }
        nodes.push(format!("{name}: {port}"));
    }
    Ok(BTreeMap::from([
        ("Mapper port advertisement".into(), vec![port.to_string()]),
        ("Advertised nodes".into(), nodes),
    ]))
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(b"\0\x01n")?;
    let details = parse(&session.until_eof(16384)?)?;
    Ok(ResultRow {id:"native-epmd-info".into(),title:"Erlang port-mapper node inventory".into(),status:"observed".into(),severity:"info".into(),details,
        evidence:"Validated the mapper port prefix and complete terminated NAMES reply; advertised node ports are metadata and were not contacted. No registration, stop, kill, authentication or distribution operation was sent".into(),
        recommendation:"Restrict management-plane discovery to intended networks and assess node authorization separately".into()})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn epmd_requires_complete_valid_node_lines_and_accepts_empty_registries() {
        let mut bytes = 4369_u32.to_be_bytes().to_vec();
        assert!(parse(&bytes).unwrap()["Advertised nodes"].is_empty());
        bytes.extend(b"name rabbit at port 25672\nname api at port 30001\n");
        assert_eq!(
            parse(&bytes).unwrap()["Advertised nodes"],
            ["rabbit: 25672", "api: 30001"]
        );
        assert!(parse(&bytes[..bytes.len() - 1]).is_err());
        for invalid in [
            "name node at port 65536\n",
            "name node at port 0\n",
            "name a at port 1\nname a at port 2\n",
            "arbitrary text\n",
        ] {
            let mut bytes = 4369_u32.to_be_bytes().to_vec();
            bytes.extend(invalid.as_bytes());
            assert!(parse(&bytes).is_err());
        }
    }
    #[test]
    fn loopback_epmd_only_sends_the_names_request() {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = [0; 3];
            socket.read_exact(&mut request).unwrap();
            assert_eq!(&request, b"\0\x01n");
            socket.write_all(&4369_u32.to_be_bytes()).unwrap();
            socket.write_all(b"name rabbit at port 25672\n").unwrap();
            socket.shutdown(std::net::Shutdown::Write).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "EPMD",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].status, "observed");
        assert!(crate::protocol_checks::validate(&rows));
    }
}
