// SPDX-License-Identifier: AGPL-3.0-only
//! Native pre-authentication capability and STARTTLS checks on explicit endpoints.
use crate::protocol_checks::ResultRow;
use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    time::{Duration, Instant},
};

#[derive(Clone, Copy)]
enum Protocol {
    Smtp,
    Imap,
    Pop3,
    Ftp,
}
impl Protocol {
    fn name(self) -> &'static str {
        match self {
            Self::Smtp => "SMTP",
            Self::Imap => "IMAP",
            Self::Pop3 => "POP3",
            Self::Ftp => "FTP",
        }
    }
}
struct Session<'a> {
    socket: &'a mut TcpStream,
    deadline: Instant,
    remaining: usize,
    active: &'a mut dyn FnMut() -> bool,
}
impl Session<'_> {
    fn line(&mut self) -> Result<String, ()> {
        let mut bytes = Vec::new();
        loop {
            if !(self.active)()
                || Instant::now() >= self.deadline
                || self.remaining == 0
                || bytes.len() >= 1024
            {
                return Err(());
            }
            self.socket
                .set_read_timeout(Some(
                    self.deadline
                        .saturating_duration_since(Instant::now())
                        .min(Duration::from_millis(50))
                        .max(Duration::from_millis(1)),
                ))
                .map_err(|_| ())?;
            let mut byte = [0];
            match self.socket.read(&mut byte) {
                Ok(0) => return Err(()),
                Ok(_) => {
                    bytes.push(byte[0]);
                    self.remaining -= 1;
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::TimedOut
                            | std::io::ErrorKind::WouldBlock
                            | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    continue;
                }
                Err(_) => return Err(()),
            }
            if bytes.ends_with(b"\r\n") {
                bytes.truncate(bytes.len() - 2);
                return String::from_utf8(bytes).map_err(|_| ());
            }
        }
    }
    fn send(&mut self, request: &[u8]) -> Result<(), ()> {
        if !(self.active)() || Instant::now() >= self.deadline {
            return Err(());
        }
        self.socket
            .set_write_timeout(Some(
                self.deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(100))
                    .max(Duration::from_millis(1)),
            ))
            .map_err(|_| ())?;
        self.socket.write_all(request).map_err(|_| ())
    }
    fn code(&mut self, expected: &str, ftp: bool) -> Result<Vec<String>, ()> {
        let mut lines = Vec::new();
        for count in 0..64 {
            let line = self.line()?;
            if line.starts_with(&format!("{expected} ")) {
                lines.push(line);
                return Ok(lines);
            }
            if (count == 0 || !ftp) && !line.starts_with(&format!("{expected}-")) {
                return Err(());
            }
            lines.push(line);
        }
        Err(())
    }
    fn tagged(&mut self, tag: &str) -> Result<Vec<String>, ()> {
        let mut lines = Vec::new();
        for _ in 0..64 {
            let line = self.line()?;
            if let Some(status) = line.strip_prefix(&format!("{tag} ")) {
                return if status.eq_ignore_ascii_case("OK")
                    || status.to_ascii_uppercase().starts_with("OK ")
                {
                    Ok(lines)
                } else {
                    Err(())
                };
            }
            if !line.starts_with("* ") {
                return Err(());
            }
            lines.push(line);
        }
        Err(())
    }
    fn capabilities(&mut self, protocol: Protocol) -> Result<bool, ()> {
        match protocol {
            Protocol::Smtp => {
                self.code("220", false)?;
                self.send(b"EHLO cumo.invalid\r\n")?;
                let lines = self.code("250", false)?;
                Ok(lines.iter().any(|line| {
                    line[4..]
                        .split_whitespace()
                        .next()
                        .is_some_and(|v| v.eq_ignore_ascii_case("STARTTLS"))
                }))
            }
            Protocol::Ftp => {
                self.code("220", true)?;
                self.send(b"FEAT\r\n")?;
                let lines = self.code("211", true)?;
                Ok(lines
                    .iter()
                    .any(|line| line.trim().eq_ignore_ascii_case("AUTH TLS")))
            }
            Protocol::Imap => {
                let greeting = self.line()?.to_ascii_uppercase();
                if !(greeting.starts_with("* OK ") || greeting == "* OK") {
                    return Err(());
                }
                self.send(b"c001 CAPABILITY\r\n")?;
                let lines = self.tagged("c001")?;
                Ok(lines
                    .iter()
                    .filter_map(|line| {
                        line.get(..13)
                            .filter(|prefix| prefix.eq_ignore_ascii_case("* CAPABILITY "))
                            .map(|_| &line[13..])
                    })
                    .any(|line| {
                        line.split_whitespace()
                            .any(|word| word.eq_ignore_ascii_case("STARTTLS"))
                    }))
            }
            Protocol::Pop3 => {
                if !positive_pop(&self.line()?) {
                    return Err(());
                }
                self.send(b"CAPA\r\n")?;
                if !positive_pop(&self.line()?) {
                    return Err(());
                }
                let mut found = false;
                for _ in 0..64 {
                    let line = self.line()?;
                    if line == "." {
                        return Ok(found);
                    }
                    found |= line.eq_ignore_ascii_case("STLS");
                }
                Err(())
            }
        }
    }
    fn upgrade(&mut self, protocol: Protocol) -> Result<(), ()> {
        match protocol {
            Protocol::Smtp => {
                self.send(b"STARTTLS\r\n")?;
                self.code("220", false)?;
            }
            Protocol::Ftp => {
                self.send(b"AUTH TLS\r\n")?;
                self.code("234", true)?;
            }
            Protocol::Imap => {
                self.send(b"c002 STARTTLS\r\n")?;
                self.tagged("c002")?;
            }
            Protocol::Pop3 => {
                self.send(b"STLS\r\n")?;
                if !positive_pop(&self.line()?) {
                    return Err(());
                }
            }
        }
        Ok(())
    }
}
fn positive_pop(line: &str) -> bool {
    line == "+OK" || line.starts_with("+OK ")
}
pub fn run(
    address: SocketAddr,
    protocol_name: &str,
    host: &str,
    interface: &str,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    let protocol = match protocol_name.to_ascii_uppercase().as_str() {
        "SMTP" => Protocol::Smtp,
        "IMAP" => Protocol::Imap,
        "POP3" => Protocol::Pop3,
        "FTP" => Protocol::Ftp,
        _ => return vec![],
    };
    if !active() {
        return vec![];
    }
    let deadline = Instant::now()
        + timeout
            .saturating_mul(3)
            .clamp(Duration::from_millis(1), Duration::from_secs(2));
    let result = (|| {
        let mut socket = crate::net_policy::tcp_connect(
            address,
            timeout
                .min(Duration::from_millis(500))
                .max(Duration::from_millis(1)),
            interface,
        )
        .map_err(|_| ())?;
        let mut session = Session {
            socket: &mut socket,
            deadline,
            remaining: 16384,
            active: &mut active,
        };
        if !session.capabilities(protocol)? {
            return Ok(None);
        }
        session.upgrade(protocol)?;
        socket
            .set_read_timeout(Some(Duration::from_millis(100)))
            .map_err(|_| ())?;
        socket
            .set_write_timeout(Some(Duration::from_millis(100)))
            .map_err(|_| ())?;
        let tls =
            crate::tls::TlsStream::wrap_socket_cancellable(socket, host, deadline, &mut active)
                .map_err(|_| ())?;
        Ok(Some(tls.description()))
    })();
    let (status,evidence)=match result {
        Ok(Some((version,cipher)))=>("observed",format!("{} advertised transport encryption and completed an explicit upgrade: {version}, {cipher}. No credentials were sent; certificate trust and post-upgrade authentication policy were not assessed",protocol.name())),
        Ok(None)=>("observed",format!("{} capability response did not advertise STARTTLS/AUTH TLS/STLS. This alone does not establish plaintext authentication or the absence of other encrypted listeners",protocol.name())),
        Err(())=>("not_assessed","Capability exchange or TLS upgrade did not complete within scope/time/byte limits, or was cancelled. This does not establish secure configuration".into()),
    };
    vec![ResultRow {details:Default::default(),id:format!("native-{}-starttls",protocol.name().to_ascii_lowercase()),title:format!("{} explicit TLS upgrade",protocol.name()),status:status.into(),severity:"info".into(),evidence,recommendation:"Require encryption before credentials, validate certificate trust and review effective authentication policy".into()}]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    fn fixture(protocol: &str, greeting: &[u8], expected: &str, response: &[u8]) -> Vec<ResultRow> {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let greeting = greeting.to_vec();
        let response = response.to_vec();
        let expected = expected.to_owned();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            socket.write_all(&greeting).unwrap();
            let mut line = String::new();
            BufReader::new(socket.try_clone().unwrap())
                .read_line(&mut line)
                .unwrap();
            assert_eq!(line, expected);
            socket.write_all(&response).unwrap();
        });
        let rows = run(
            address,
            protocol,
            "localhost",
            "",
            Duration::from_millis(500),
            || true,
        );
        server.join().unwrap();
        rows
    }
    #[test]
    fn absent_capabilities_are_observations_and_not_clean_vulnerability_results() {
        for rows in [
            fixture(
                "SMTP",
                b"220 server ESMTP\r\n",
                "EHLO cumo.invalid\r\n",
                b"250-server\r\n250 AUTH PLAIN\r\n",
            ),
            fixture(
                "IMAP",
                b"* OK IMAP\r\n",
                "c001 CAPABILITY\r\n",
                b"* CAPABILITY IMAP4rev1\r\nc001 OK done\r\n",
            ),
            fixture(
                "POP3",
                b"+OK POP3\r\n",
                "CAPA\r\n",
                b"+OK capabilities\r\nUSER\r\n.\r\n",
            ),
            fixture(
                "FTP",
                b"220 FTP\r\n",
                "FEAT\r\n",
                b"211-Features\r\n UTF8\r\n211 End\r\n",
            ),
        ] {
            assert_eq!(rows[0].status, "observed");
            assert!(rows[0].evidence.contains("did not advertise"));
            assert!(crate::protocol_checks::validate(&rows));
        }
    }
    #[test]
    fn truncated_or_wrong_protocol_is_not_assessed() {
        let rows = fixture(
            "SMTP",
            b"220 ESMTP\r\n",
            "EHLO cumo.invalid\r\n",
            b"250-STARTTLS\r\n",
        );
        assert_eq!(rows[0].status, "not_assessed");
        let rows = fixture(
            "IMAP",
            b"* OK IMAP\r\n",
            "c001 CAPABILITY\r\n",
            b"* CAPABILITY IMAP4rev1 STARTTLS\r\nc999 OK wrong tag\r\n",
        );
        assert_eq!(rows[0].status, "not_assessed");
    }
    #[test]
    fn cancellation_and_unknown_protocol_send_nothing() {
        assert!(
            run(
                "127.0.0.1:1".parse().unwrap(),
                "SMTP",
                "localhost",
                "",
                Duration::from_millis(10),
                || false
            )
            .is_empty()
        );
        assert!(
            run(
                "127.0.0.1:1".parse().unwrap(),
                "HTTP",
                "localhost",
                "",
                Duration::from_millis(10),
                || true
            )
            .is_empty()
        );
    }
}
