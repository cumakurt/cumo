// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit channel LIST inventory, without joining channels or sending messages.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};

fn channel(value: &str) -> bool {
    (2..=64).contains(&value.len())
        && matches!(value.as_bytes()[0], b'#' | b'&')
        && value
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b',' | b':' | b'*' | b'?' | b'\\'))
}
pub fn validate(channels: &[String]) -> Result<(), String> {
    if channels.len() > 8 || channels.iter().any(|name| !channel(name)) {
        return Err("IRC channels require at most eight literal # or & names of 2 through 64 printable ASCII characters without wildcards, separators or controls".into());
    }
    if channels
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect::<BTreeSet<_>>()
        .len()
        != channels.len()
    {
        return Err("IRC channel names must be distinct ignoring ASCII case".into());
    }
    Ok(())
}
fn parse(line: &str) -> Result<(&str, &str, Vec<&str>), Error> {
    if line.len() > 510 || line.bytes().any(|b| b.is_ascii_control()) {
        return Err(Error::InvalidResponse);
    }
    let (source, rest) = line
        .strip_prefix(':')
        .ok_or(Error::InvalidResponse)?
        .split_once(' ')
        .ok_or(Error::InvalidResponse)?;
    if source.is_empty()
        || source.len() > 253
        || !source
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(Error::InvalidResponse);
    }
    let (code, mut rest) = rest.split_once(' ').ok_or(Error::InvalidResponse)?;
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    let mut values = Vec::new();
    while !rest.is_empty() {
        rest = rest.trim_start_matches(' ');
        if let Some(text) = rest.strip_prefix(':') {
            values.push(text);
            break;
        }
        let (value, next) = rest.split_once(' ').unwrap_or((rest, ""));
        values.push(value);
        rest = next;
        if values.len() > 15 {
            return Err(Error::InvalidResponse);
        }
    }
    if values.is_empty() || values.len() > 15 {
        return Err(Error::InvalidResponse);
    }
    Ok((source, code, values))
}
fn indicators(name: &str) -> Vec<String> {
    let lower = name[1..].to_ascii_lowercase();
    ["agobot", "rbot", "sdbot", "rxbot", "phatbot", "loic"].iter()
        .filter(|indicator| lower == **indicator)
        .map(|indicator| format!("Recognizable channel-name indicator: {indicator}; name alone does not establish malicious activity"))
        .collect()
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    channels: &[String],
    allow_guest: bool,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !allow_guest || channels.is_empty() || validate(channels).is_err() || !endpoint.is_unicast()
    {
        return Err(Error::InvalidResponse);
    }
    let requested: BTreeSet<_> = channels
        .iter()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    let mut random = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let nick = format!("c{:08x}", u32::from_be_bytes(random));
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(format!("NICK {nick}\r\nUSER cumo 0 * :CUMO inventory\r\n").as_bytes())?;
    let mut details = BTreeMap::new();
    let mut source = String::new();
    let mut pings = 0;
    let mut seen = BTreeSet::new();
    let exchange = (|| {
        for _ in 0..128 {
            let line = session.line()?;
            if let Some(token) = line.strip_prefix("PING :") {
                pings += 1;
                if pings > 8
                    || token.is_empty()
                    || token.len() > 128
                    || token.bytes().any(|b| b.is_ascii_control())
                {
                    return Err(Error::InvalidResponse);
                }
                session.send(format!("PONG :{token}\r\n").as_bytes())?;
                continue;
            }
            // Notices/MOTD/personal text never become result evidence.
            if line.starts_with("NOTICE ") || line.contains(" NOTICE ") {
                continue;
            }
            let (server, code, values) = parse(&line)?;
            if !values[0].eq_ignore_ascii_case(&nick) {
                return Err(Error::InvalidResponse);
            }
            if source.is_empty() {
                if code == "001" {
                    source = server.into();
                    session.send(format!("LIST {}\r\n", channels.join(",")).as_bytes())?;
                } else if matches!(code, "432" | "433" | "451" | "464" | "465") {
                    return Err(Error::InvalidResponse);
                }
                continue;
            }
            if server != source {
                return Err(Error::InvalidResponse);
            }
            match code {
                "322" => {
                    if values.len() != 4
                        || !channel(values[1])
                        || !requested.contains(&values[1].to_ascii_lowercase())
                        || !seen.insert(values[1].to_ascii_lowercase())
                    {
                        return Err(Error::InvalidResponse);
                    }
                    if values[2].is_empty() || !values[2].bytes().all(|b| b.is_ascii_digit()) {
                        return Err(Error::InvalidResponse);
                    }
                    let count: u64 = values[2].parse().map_err(|_| Error::InvalidResponse)?;
                    let mut facts = vec![format!(
                        "LIST advertisement; users={count}; topic discarded"
                    )];
                    facts.extend(indicators(values[1]));
                    details.insert(values[1].to_owned(), facts);
                }
                "323" if values.len() == 2 => return Ok(()),
                "263" | "421" | "481" => return Err(Error::InvalidResponse),
                _ => (),
            }
        }
        Err(Error::ByteLimit)
    })();
    let quit = session.send(b"QUIT :Inventory complete\r\n").is_ok();
    let coverage = match exchange {
        Ok(()) => format!(
            "Complete LIST end received for {} explicit names; {} advertised; omitted names remain undisclosed or absent",
            channels.len(),
            details.len()
        ),
        Err(error) if !details.is_empty() => format!(
            "Incomplete LIST exchange: {}; {} validated channel advertisements retained; LIST end not established and remaining names unassessed",
            error.reason(),
            details.len()
        ),
        Err(error) => return Err(error),
    };
    details.insert("Coverage".into(), vec![coverage]);
    details.insert(
        "Temporary client cleanup".into(),
        vec![
            if quit {
                "QUIT sent; connection closed"
            } else {
                "QUIT budget unavailable; connection closed"
            }
            .into(),
        ],
    );
    Ok(ResultRow { id: "native-irc-botnet-channels".into(), title: "IRC selected channel advertisements".into(), status: "observed".into(), severity: "info".into(), details, evidence: "Bounded selected-peer temporary guest registration and explicit-name LIST only; recipient and server replies correlated; coverage explicitly records whether LIST end was received. No JOIN, PRIVMSG, credentials, administrator commands or topic retention. Recognizable channel names are indicators requiring independent review, not evidence of a botnet or malware".into(), recommendation: "Review advertised channel names against authorized network use; independently investigate any indicator".into() })
}
#[cfg(test)]
#[path = "native_irc_channels_tests.rs"]
mod tests;
