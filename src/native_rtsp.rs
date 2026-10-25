// SPDX-License-Identifier: AGPL-3.0-only
//! Correlated RTSP OPTIONS advertisement inventory; no media/session operations.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
fn token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 48
        && !value.starts_with('$')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}
fn parse(lines: &[String], sequence: u32) -> Result<ResultRow, Error> {
    let first = lines.first().ok_or(Error::InvalidResponse)?;
    let mut words = first.split_whitespace();
    if words.next() != Some("RTSP/1.0") {
        return Err(Error::InvalidResponse);
    }
    let status = words.next().ok_or(Error::InvalidResponse)?;
    if status.len() != 3 || !status.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    let status = status.parse::<u16>().map_err(|_| Error::InvalidResponse)?;
    if !(200..=599).contains(&status) {
        return Err(Error::InvalidResponse);
    }
    let mut fields = BTreeMap::<String, Vec<String>>::new();
    for line in &lines[1..] {
        let (name, value) = line.split_once(':').ok_or(Error::InvalidResponse)?;
        if name.is_empty()
            || name.len() > 100
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || value.chars().any(|c| c.is_control() && c != '\t')
        {
            return Err(Error::InvalidResponse);
        }
        fields
            .entry(name.to_ascii_lowercase())
            .or_default()
            .push(value.trim().into());
    }
    let sequences = fields.get("cseq").ok_or(Error::InvalidResponse)?;
    if sequences.len() != 1 || sequences[0] != sequence.to_string() {
        return Err(Error::InvalidResponse);
    }
    let mut details = BTreeMap::from([("OPTIONS status".into(), vec![status.to_string()])]);
    for (header, label) in [
        ("public", "Public method advertisements"),
        ("allow", "Allow method advertisements"),
    ] {
        if let Some(values) = fields.get(header) {
            let mut methods = Vec::new();
            for value in values.iter().flat_map(|value| value.split(',')) {
                let value = value.trim();
                if !token(value) || methods.len() >= 64 {
                    return Err(Error::InvalidResponse);
                }
                if !methods.iter().any(|method| method == value) {
                    methods.push(value.to_owned());
                }
            }
            details.insert(label.into(), methods);
        }
    }
    if let Some(values) = fields.get("server") {
        if values.len() > 4 || values.iter().any(|value| value.len() > 512) {
            return Err(Error::ByteLimit);
        }
        details.insert("Server advertisements".into(), values.clone());
    }
    Ok(ResultRow{id:"native-rtsp-methods".into(),title:"RTSP method advertisements".into(),status:"observed".into(),severity:"info".into(),details,
        evidence:format!("A complete RTSP/1.0 OPTIONS response matched the request CSeq and returned status {status}. Public/Allow values advertise methods; they do not prove access or execution. Missing advertisements are not a secure-policy result. No DESCRIBE, SETUP, PLAY, RECORD, redirect, authentication or media operation was sent"),
        recommendation:"Review intended streaming service exposure and independently verify session authorization".into()})
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut random = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let sequence = (u32::from_be_bytes(random) & 0x7fff_ffff).max(1);
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(
        format!("OPTIONS * RTSP/1.0\r\nCSeq: {sequence}\r\nUser-Agent: Cumo/0.1\r\n\r\n")
            .as_bytes(),
    )?;
    let mut lines = Vec::new();
    let mut size = 0;
    loop {
        let line = session.line()?;
        size += line.len() + 2;
        if line.is_empty() {
            break;
        }
        if lines.len() >= 129 || size > 16384 {
            return Err(Error::ByteLimit);
        }
        lines.push(line);
    }
    parse(&lines, sequence)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    #[test]
    fn rtsp_advertisements_correlate_cseq_and_keep_redirects_auth_and_sessions_out_of_evidence() {
        let lines = [
            "RTSP/1.0 200 OK",
            "CSeq: 15",
            "Public: OPTIONS, DESCRIBE",
            "Public: SETUP, PLAY, OPTIONS",
            "Allow: TEARDOWN",
            "Server: Synthetic/1",
            "Location: rtsp://outside.invalid/stream",
            "Session: PRIVATE_SESSION",
        ]
        .map(str::to_owned);
        let row = parse(&lines, 15).unwrap();
        assert_eq!(
            row.details["Public method advertisements"],
            ["OPTIONS", "DESCRIBE", "SETUP", "PLAY"]
        );
        assert!(crate::protocol_checks::validate(std::slice::from_ref(&row)));
        assert!(
            !serde_json::to_string(&row)
                .unwrap()
                .contains("PRIVATE_SESSION")
        );
        assert!(parse(&lines, 16).is_err());
        let mut duplicate = lines.to_vec();
        duplicate.push("cseq: 15".into());
        assert!(parse(&duplicate, 15).is_err());
        for bad in [
            "Public: PLAY METHOD",
            "Public: OPTIONS,",
            "CSeq: +15",
            "Public: $INVALID",
        ] {
            let mut invalid = lines.to_vec();
            invalid.push(bad.into());
            assert!(parse(&invalid, 15).is_err());
        }
        let denied = [
            "RTSP/1.0 401 Authentication required".into(),
            "CSeq: 15".into(),
            "WWW-Authenticate: Basic realm=PRIVATE_REALM".into(),
        ];
        let row = parse(&denied, 15).unwrap();
        assert_eq!(row.details.len(), 1);
        assert!(
            !serde_json::to_string(&row)
                .unwrap()
                .contains("PRIVATE_REALM")
        );
    }
    #[test]
    fn native_rtsp_sends_only_options_and_stops_after_the_complete_response_headers() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            let mut lines = Vec::new();
            loop {
                let mut line = String::new();
                assert!(socket.read_line(&mut line).unwrap() > 0);
                if line == "\r\n" {
                    break;
                }
                lines.push(line);
                assert!(lines.len() < 10);
            }
            assert_eq!(lines[0], "OPTIONS * RTSP/1.0\r\n");
            let sequence = lines
                .iter()
                .find_map(|line| line.strip_prefix("CSeq: "))
                .unwrap()
                .trim();
            socket.get_mut().write_all(format!("RTSP/1.0 200 OK\r\nCSeq: {sequence}\r\nPublic: OPTIONS, DESCRIBE, PLAY\r\nContent-Length: 100000\r\n\r\n").as_bytes()).unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "RTSP",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            rows[0].details["Public method advertisements"],
            ["OPTIONS", "DESCRIBE", "PLAY"]
        );
    }
}
