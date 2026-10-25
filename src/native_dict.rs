// SPDX-License-Identifier: AGPL-3.0-only
//! DICT SHOW SERVER metadata only; no definitions, credentials or database queries.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
fn code(line: &str) -> Result<u16, Error> {
    if line.len() < 4
        || line.as_bytes()[3] != b' '
        || !line.as_bytes()[..3].iter().all(u8::is_ascii_digit)
    {
        return Err(Error::InvalidResponse);
    }
    line[..3].parse().map_err(|_| Error::InvalidResponse)
}
pub fn greeting(line: &str) -> bool {
    if code(line) != Ok(220) {
        return false;
    }
    let Some(last) = line.split_whitespace().last() else {
        return false;
    };
    let Some(id) = last.strip_prefix('<').and_then(|id| id.strip_suffix('>')) else {
        return false;
    };
    let Some((local, domain)) = id.split_once('@') else {
        return false;
    };
    [local, domain].iter().all(|part| {
        part.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !b"<>\\@".contains(&b))
        })
    })
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    if !greeting(&session.line()?) {
        return Err(Error::InvalidResponse);
    }
    session.send(b"SHOW SERVER\r\n")?;
    let status = code(&session.line()?)?;
    let mut details = BTreeMap::from([("SHOW SERVER status".into(), vec![status.to_string()])]);
    let evidence = if status == 114 {
        let mut lines = Vec::new();
        loop {
            let line = session.line()?;
            if line == "." {
                break;
            }
            if lines.len() >= 128 || line.len() > 512 {
                return Err(Error::ByteLimit);
            }
            lines.push(if line.starts_with("..") {
                line[1..].into()
            } else {
                line
            });
        }
        if code(&session.line()?)? != 250 {
            return Err(Error::InvalidResponse);
        }
        details.insert("Server advertisements".into(), lines);
        "Validated the complete dot-terminated SHOW SERVER response and final success status. Server text is an advertisement; the greeting challenge was discarded. No authentication, database selection, definitions or other returned resource was requested"
    } else if (400..=599).contains(&status) {
        "SHOW SERVER returned an explicit failure status; no server metadata or empty server information was inferred. No credentials or dictionary content was requested"
    } else {
        return Err(Error::InvalidResponse);
    };
    Ok(ResultRow{id:"native-dict-info".into(),title:"Dictionary server metadata".into(),status:"observed".into(),severity:"info".into(),details,evidence:evidence.into(),recommendation:"Review intentional service metadata disclosure and verify advertised identity independently".into()})
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Read, Write};
    #[test]
    fn dict_greeting_requires_a_complete_dictionary_message_identifier() {
        assert!(greeting("220 node dictd <12345.99@node.example>"));
        for line in [
            "220 SMTP ready",
            "220 node <no-at>",
            "220 node <@host>",
            "220 node <a@>",
            "220 node <a@@b>",
            "220 node <a..b@host>",
            "220 node <a@host> trailing",
        ] {
            assert!(!greeting(line));
        }
        assert_eq!(
            crate::service_detect::greeting(b"220 node dictd <123@node>\r\n")
                .service_name
                .as_deref(),
            Some("DICT")
        );
        assert!(
            crate::service_detect::greeting(b"220 node dictd <123@node>")
                .service_name
                .is_none()
        );
    }
    fn fixture(reply: &'static [u8]) -> Vec<ResultRow> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut socket = BufReader::new(socket);
            socket
                .get_mut()
                .write_all(b"220 dictd synthetic <PRIVATE_CHALLENGE@node>\r\n")
                .unwrap();
            let mut request = String::new();
            socket.read_line(&mut request).unwrap();
            assert_eq!(request, "SHOW SERVER\r\n");
            socket.get_mut().write_all(reply).unwrap();
            socket
                .get_mut()
                .shutdown(std::net::Shutdown::Write)
                .unwrap();
            assert_eq!(socket.read(&mut [0]).unwrap(), 0);
        });
        let rows = crate::native_inventory::run(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            "DICT",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        rows
    }
    #[test]
    fn dict_inventory_requires_terminator_and_final_success_without_querying_definitions() {
        let rows=fixture(b"114 Server information\r\nSynthetic dictionary server\r\n..dot escaped\r\n.\r\n250 complete\r\n");
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            rows[0].details["Server advertisements"],
            ["Synthetic dictionary server", ".dot escaped"]
        );
        assert!(crate::protocol_checks::validate(&rows));
        assert!(
            !serde_json::to_string(&rows)
                .unwrap()
                .contains("PRIVATE_CHALLENGE")
        );
        for reply in [
            b"114 Server information\r\nbody\r\n.\r\n".as_slice(),
            b"114 Server information\r\nbody\r\n",
            b"114 Server information\r\nbody\r\n.\r\n550 denied\r\n",
            b"not a dictionary\r\n",
        ] {
            let rows = fixture(reply);
            assert_eq!(rows[0].status, "not_assessed");
            assert!(rows[0].details.is_empty());
        }
        let rows = fixture(b"550 Access denied\r\n");
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[0].details["SHOW SERVER status"], ["550"]);
        assert!(!rows[0].details.contains_key("Server advertisements"));
    }
}
