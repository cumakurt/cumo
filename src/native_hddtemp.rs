// SPDX-License-Identifier: AGPL-3.0-only
//! Passive disk sensor advertisements. Never opens a reported path or queries device data.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
fn parse(bytes: &[u8]) -> Result<Vec<String>, Error> {
    if bytes.len() > 16384 {
        return Err(Error::ByteLimit);
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::InvalidResponse)?
        .trim_end_matches(['\r', '\n']);
    let separator = text
        .as_bytes()
        .first()
        .copied()
        .ok_or(Error::InvalidResponse)?;
    if !separator.is_ascii_punctuation() {
        return Err(Error::InvalidResponse);
    }
    let fields = text.split(char::from(separator)).collect::<Vec<_>>();
    if fields.len() < 6 || !(fields.len() - 1).is_multiple_of(5) || fields.last() != Some(&"") {
        return Err(Error::InvalidResponse);
    }
    if (fields.len() - 1) / 5 > 32 {
        return Err(Error::ByteLimit);
    }
    let mut devices = Vec::new();
    for fields in fields[..fields.len() - 1].chunks_exact(5) {
        let (empty, device, model, value, unit) =
            (fields[0], fields[1], fields[2], fields[3], fields[4]);
        if !empty.is_empty()
            || !device.starts_with('/')
            || device.len() > 160
            || model.is_empty()
            || model.len() > 160
            || value.len() > 16
            || !matches!(unit, "C" | "F" | "*")
            || fields
                .iter()
                .any(|field| field.chars().any(char::is_control))
        {
            return Err(Error::InvalidResponse);
        }
        let sensor = if value.parse::<i16>().is_ok() && unit != "*" {
            format!("temperature advertisement: {value} {unit}")
        } else if matches!(value, "ERR" | "NA" | "UNK" | "NOS" | "SLP") {
            format!("sensor status advertisement: {value}")
        } else {
            return Err(Error::InvalidResponse);
        };
        devices.push(format!("{device} | {model} | {sensor}"));
    }
    Ok(devices)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let bytes = session.until_eof(16384)?;
    let devices = parse(&bytes)?;
    Ok(ResultRow{id:"native-hddtemp-info".into(),title:"Disk sensor advertisements".into(),status:"observed".into(),severity:"info".into(),
        evidence:"A complete EOF-terminated disk sensor banner was received without sending an application command. At most 32 records with typed numeric temperatures or explicit unavailable/sleep/error status were retained. Paths, models and readings are advertisements; no reported device path was opened, no SMART operation was requested and no hardware-health or OS conclusion was inferred".into(),
        recommendation:"Review intended sensor metadata exposure and independently verify device health and temperature accuracy".into(),details:BTreeMap::from([("Device advertisements".into(),devices)])})
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    #[test]
    fn hddtemp_requires_complete_records_and_keeps_unavailable_sensor_status_explicit() {
        let values =
            parse(b"|/dev/sda|Synthetic Disk|38|C||/dev/sdb|Sleeping Disk|SLP|*|").unwrap();
        assert_eq!(values.len(), 2);
        assert!(values[0].contains("38 C"));
        assert!(values[1].contains("status advertisement: SLP"));
        assert!(parse(b"#/dev/sda#Model#75#F#").is_ok());
        for bad in [
            b"|/dev/sda|Model|38|C".as_slice(),
            b"|/dev/sda|Model|38|C|/dev/sdb|Model|40|C|",
            b"|/dev/sda|Model|xx|C|",
            b"|/dev/sda|Model|38|*|",
            b"|relative|Model|38|C|",
            b"|/dev/sda|bad\0model|38|C|",
            b"|/dev/sda|Model|999999999|C|",
        ] {
            assert!(parse(bad).is_err());
        }
        assert!(parse("|/dev/sda|Model|38|C|".repeat(33).as_bytes()).is_err());
    }
    #[test]
    fn native_hddtemp_inventory_reads_only_a_complete_server_banner_and_never_sends_commands() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket.write_all(b"|/dev/sda|Fixture Disk|38|C|").unwrap();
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
            "HDDTEMP",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].id, "native-hddtemp-info");
        assert_eq!(rows[0].status, "observed");
        assert!(crate::protocol_checks::validate(&rows));
    }
}
