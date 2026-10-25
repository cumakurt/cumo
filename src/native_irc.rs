// SPDX-License-Identifier: AGPL-3.0-only
//! Temporary IRC registration for selected server metadata; no channels, messages or authentication.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
struct Message<'a> {
    prefix: Option<&'a str>,
    command: &'a str,
    parameters: Vec<&'a str>,
}
fn message(line: &str) -> Result<Message<'_>, Error> {
    if line.is_empty() || line.len() > 510 || line.bytes().any(|byte| byte.is_ascii_control()) {
        return Err(Error::InvalidResponse);
    }
    let (prefix, rest) = if let Some(rest) = line.strip_prefix(':') {
        let (prefix, rest) = rest.split_once(' ').ok_or(Error::InvalidResponse)?;
        if prefix.is_empty() || prefix.len() > 253 {
            return Err(Error::InvalidResponse);
        }
        (Some(prefix), rest)
    } else {
        (None, line)
    };
    let (command, mut rest) = rest.split_once(' ').unwrap_or((rest, ""));
    if command.is_empty()
        || !(command.bytes().all(|byte| byte.is_ascii_uppercase())
            || (command.len() == 3 && command.bytes().all(|byte| byte.is_ascii_digit())))
    {
        return Err(Error::InvalidResponse);
    }
    let mut parameters = Vec::new();
    while !rest.is_empty() {
        rest = rest.trim_start_matches(' ');
        if rest.is_empty() {
            break;
        }
        if let Some(trailing) = rest.strip_prefix(':') {
            parameters.push(trailing);
            break;
        }
        let (parameter, next) = rest.split_once(' ').unwrap_or((rest, ""));
        parameters.push(parameter);
        rest = next;
        if parameters.len() > 15 {
            return Err(Error::InvalidResponse);
        }
    }
    if parameters.len() > 15 {
        return Err(Error::InvalidResponse);
    }
    Ok(Message {
        prefix,
        command,
        parameters,
    })
}
pub(crate) fn recognizes(line: &str) -> bool {
    message(line).is_ok_and(|message| {
        message.command == "NOTICE"
            && message.parameters.len() == 2
            && message.parameters[0] == "AUTH"
            && message.prefix.is_some_and(|prefix| {
                !prefix.is_empty()
                    && prefix.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
                    })
            })
    })
}
fn number(value: &str) -> Result<u64, Error> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::InvalidResponse);
    }
    value.parse().map_err(|_| Error::InvalidResponse)
}
fn nickname() -> Result<String, Error> {
    let mut bytes = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut bytes))
        .map_err(|_| Error::Connection)?;
    Ok(format!("c{:08x}", u32::from_be_bytes(bytes)))
}
fn uptime(value: &str) -> Result<u64, Error> {
    let words: Vec<_> = value.split_ascii_whitespace().collect();
    if words.len() != 5 || words[..2] != ["Server", "Up"] || words[3] != "days," {
        return Err(Error::InvalidResponse);
    }
    let days = number(words[2])?;
    let clock: Vec<_> = words[4].split(':').collect();
    if clock.len() != 3 {
        return Err(Error::InvalidResponse);
    }
    let hours = number(clock[0])?;
    let minutes = number(clock[1])?;
    let seconds = number(clock[2])?;
    if hours > 23 || minutes > 59 || seconds > 59 {
        return Err(Error::InvalidResponse);
    }
    days.checked_mul(86400)
        .and_then(|value| value.checked_add(hours * 3600 + minutes * 60 + seconds))
        .ok_or(Error::InvalidResponse)
}
fn summary(reply: &Message<'_>, details: &mut BTreeMap<String, Vec<String>>) -> Result<(), Error> {
    let tail = reply.parameters.last().ok_or(Error::InvalidResponse)?;
    match reply.command {
        "351" => {
            if reply.parameters.len() < 3
                || reply.parameters[1].len() > 128
                || reply.parameters[2].len() > 253
            {
                return Err(Error::InvalidResponse);
            }
            details.insert(
                "Version advertisement".into(),
                vec![reply.parameters[1].into()],
            );
        }
        "252" | "254" => {
            let count = number(reply.parameters.get(1).ok_or(Error::InvalidResponse)?)?;
            details.insert(
                if reply.command == "252" {
                    "Advertised operators"
                } else {
                    "Advertised channels"
                }
                .into(),
                vec![count.to_string()],
            );
        }
        "251" => {
            let words: Vec<_> = tail.split_ascii_whitespace().collect();
            let parsed = (|| {
                if words.len() != 10
                    || words[..2] != ["There", "are"]
                    || words[3..5] != ["users", "and"]
                    || words[7] != "on"
                    || words[9] != "servers"
                {
                    return None;
                }
                let users = number(words[2]).ok()?;
                let other = number(words[5]).ok()?;
                let users = match words[6] {
                    "invisible" => users.checked_add(other)?,
                    "services" => users,
                    _ => return None,
                };
                Some((users, number(words[8]).ok()?))
            })();
            if let Some((users, servers)) = parsed {
                details.insert(
                    "Advertised network totals".into(),
                    vec![format!("users={users}; servers={servers}")],
                );
            } else {
                details.insert(
                    "Network count assessment".into(),
                    vec!["Unsupported localized/count reply; free text discarded".into()],
                );
            }
        }
        "255" => {
            let words: Vec<_> = tail.split_ascii_whitespace().collect();
            if words.len() == 7
                && words[..2] == ["I", "have"]
                && matches!(words[3], "clients" | "users")
                && words[4] == "and"
                && matches!(words[6], "server" | "servers")
            {
                details.insert(
                    "Advertised local totals".into(),
                    vec![format!(
                        "clients={}; servers={}",
                        number(words[2])?,
                        number(words[5])?
                    )],
                );
            } else {
                details.insert(
                    "Local count assessment".into(),
                    vec!["Unsupported localized/count reply; free text discarded".into()],
                );
            }
        }
        "242" => {
            if let Ok(seconds) = uptime(tail) {
                details.insert(
                    "Advertised uptime seconds".into(),
                    vec![seconds.to_string()],
                );
            } else {
                details.insert(
                    "Uptime assessment".into(),
                    vec!["Unsupported localized/uptime reply; free text discarded".into()],
                );
            }
        }
        _ => (),
    }
    Ok(())
}
fn collect(
    session: &mut Session<'_>,
    nick: &str,
    details: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), Error> {
    let mut registered = false;
    let mut source = String::new();
    let mut done = [false; 3];
    let mut pings = 0;
    for _ in 0..128 {
        let line = session.line()?;
        let reply = message(&line)?;
        if reply.command == "PING" {
            pings += 1;
            if pings > 8 || reply.parameters.len() != 1 || reply.parameters[0].len() > 128 {
                return Err(Error::InvalidResponse);
            }
            session.send(format!("PONG :{}\r\n", reply.parameters[0]).as_bytes())?;
            continue;
        }
        if reply.command == "ERROR" {
            return Err(Error::InvalidResponse);
        }
        if reply.command == "NOTICE" {
            continue;
        } // MOTD/notices and personal text are discarded.
        if !reply.command.bytes().all(|byte| byte.is_ascii_digit()) {
            continue;
        }
        let recipient = reply.parameters.first().ok_or(Error::InvalidResponse)?;
        if !recipient.eq_ignore_ascii_case(nick) {
            return Err(Error::InvalidResponse);
        }
        let prefix = reply.prefix.ok_or(Error::InvalidResponse)?;
        if prefix.is_empty()
            || !prefix
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(Error::InvalidResponse);
        }
        if !registered {
            if reply.command != "001" {
                if matches!(reply.command, "433" | "432" | "464" | "465" | "451") {
                    return Err(Error::InvalidResponse);
                }
                continue;
            }
            registered = true;
            source = prefix.into();
            details.insert("Server name advertisement".into(), vec![source.clone()]);
            session.send(b"LUSERS\r\nVERSION\r\nSTATS u\r\n")?;
            continue;
        }
        if prefix != source {
            return Err(Error::InvalidResponse);
        }
        summary(&reply, details)?;
        match reply.command {
            "351" => done[0] = true,
            "255" => done[1] = true,
            "219" if reply.parameters.get(1) == Some(&"u") => done[2] = true,
            "481" => {
                done[2] = true;
                details.insert(
                    "Uptime assessment".into(),
                    vec![
                        "Server denied operator privileges; no credential or operator request sent"
                            .into(),
                    ],
                );
            }
            "421" => {
                let index = match reply.parameters.get(1) {
                    Some(&"VERSION") => Some(0),
                    Some(&"LUSERS") => Some(1),
                    Some(&"STATS") => Some(2),
                    _ => None,
                };
                if let Some(index) = index {
                    done[index] = true;
                    details.insert(
                        "Unsupported metadata command".into(),
                        vec![reply.parameters[1].into()],
                    );
                }
            }
            _ => (),
        }
        if done.iter().all(|done| *done) {
            return Ok(());
        }
    }
    Err(Error::ByteLimit)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let nick = nickname()?;
    session.send(format!("NICK {nick}\r\nUSER cumo 0 * :CUMO inventory\r\n").as_bytes())?;
    let mut details = BTreeMap::new();
    let result = collect(&mut session, &nick, &mut details);
    let quit = session.send(b"QUIT :Inventory complete\r\n").is_ok();
    if !details.contains_key("Server name advertisement") {
        return Err(result.err().unwrap_or(Error::InvalidResponse));
    }
    if let Err(error) = result {
        details.insert(
            "Metadata coverage".into(),
            vec![format!(
                "Incomplete metadata exchange: {}; completed advertisements retained",
                error.reason()
            )],
        );
    }
    details.insert(
        "Temporary client cleanup".into(),
        vec![
            if quit {
                "QUIT sent; connection closed without waiting for acknowledgement"
            } else {
                "QUIT could not complete within the budget; connection closed"
            }
            .into(),
        ],
    );
    Ok(ResultRow{id:"native-irc-info".into(),title:"IRC server metadata advertisements".into(),status:"observed".into(),severity:"info".into(),details,evidence:"One pinned bounded classic IRC registration with a fresh temporary nine-character nickname, recipient/server-correlated replies and at most eight PING responses. After welcome, only fixed LUSERS, VERSION and STATS u metadata queries are sent. Complete typed selected counters/uptime are retained with explicit unsupported/denied/partial coverage; other server text, identities and MOTD are discarded. QUIT is attempted and the connection closes. Registration temporarily consumes a client slot; no PASS/SASL/operator login, channel join, user enumeration, chat/CTCP message, command execution, configuration or returned-target request is sent. TLS is preserved where identified. Advertisements do not verify OS, installed product, authorization or CVE exposure".into(),recommendation:"Review intentional IRC exposure and independently verify server inventory, TLS and metadata access policy".into()})
}
#[cfg(test)]
#[path = "native_irc_tests.rs"]
mod tests;
