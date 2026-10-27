// SPDX-License-Identifier: AGPL-3.0-only
//! FTP SYST/STAT with a single anonymous-only control fallback; never create a data connection.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
type Details = BTreeMap<String, Vec<String>>;
fn reply(session: &mut Session<'_>) -> Result<(u16, Vec<String>), Error> {
    let (code, lines) = crate::native_inventory::codes(session, false)?;
    if !(200..=599).contains(&code) || lines.iter().any(|line| line.len() > 512) {
        return Err(Error::InvalidResponse);
    }
    Ok((code, lines))
}
fn command(session: &mut Session<'_>, command: &[u8]) -> Result<(u16, Vec<String>), Error> {
    session.send(command)?;
    reply(session)
}
fn system_reply(
    details: &mut Details,
    label: &str,
    code: u16,
    lines: Vec<String>,
) -> Result<(), Error> {
    details.insert(format!("{label} status"), vec![code.to_string()]);
    details
        .entry(format!("{label} request outcomes"))
        .or_default()
        .push(format!("Reply {code}"));
    if (200..=299).contains(&code) {
        if lines.len() > 64 {
            return Err(Error::ByteLimit);
        }
        details.insert(format!("{label} response"), lines);
    }
    Ok(())
}
fn row(details: Details, observed: bool, anonymous: bool) -> ResultRow {
    ResultRow {id:if anonymous {"native-ftp-anonymous-status"}else{"native-ftp-system"}.into(),title:if anonymous {"FTP anonymous control-session outcome"}else{"FTP system and status"}.into(),status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"One pinned cancellable FTP control session reads complete bounded replies and requests SYST/STAT. Only a SYST 503/530 permits one anonymous-only fallback, never supplied or guessed account credentials. Plain control first attempts AUTH TLS; an explicit unsupported reply can retain the public anonymous profile, while policy denial or a failed accepted TLS upgrade stops without plaintext login/cleanup. USER anonymous may be followed once by a fixed reserved-domain diagnostic email only after 331; ACCT, retries and other accounts are never sent. Accepted fallback retries SYST once and attempts QUIT; prior statuses/metadata survive later failure. A successful anonymous control login is not a vulnerability or proof of file/directory/read/write access. No PORT/EPRT/PASV/EPSV, data connection, LIST/MLSD, path, file transfer, upload, deletion, SITE/admin, returned endpoint or credential persistence occurs. System/status text is unverified, not installed OS, patch or authorization proof".into(),
        recommendation:"Review intended FTP control metadata and anonymous-login exposure; independently verify TLS trust, maintenance and data/file authorization".into() }
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut details = Details::new();
    let mut anonymous = None;
    let mut system_observed = false;
    let mut auth_observed = false;
    let result = (|| {
        if !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        if reply(&mut session)?.0 != 220 {
            return Err(Error::InvalidResponse);
        }
        let (code, lines) = command(&mut session, b"SYST\r\n")?;
        system_reply(&mut details, "SYST", code, lines)?;
        system_observed = true;
        let mut accepted = false;
        if matches!(code, 503 | 530) {
            let auth = anonymous.get_or_insert_with(Details::new);
            if !endpoint.tls {
                let (code, _) = command(&mut session, b"AUTH TLS\r\n")?;
                auth.insert("AUTH TLS status".into(), vec![code.to_string()]);
                match code {
                    234 => {
                        // A failed start_tls must never be followed by a plaintext login or QUIT.
                        session.start_tls(endpoint.host)?;
                        auth.insert(
                            "Control transport".into(),
                            vec![
                                "TLS upgrade completed; trust/authentication remain unverified"
                                    .into(),
                            ],
                        );
                    }
                    500 | 502 | 504 => {
                        auth.insert("Control transport".into(),vec!["Explicit AUTH TLS unsupported reply; public anonymous-only TCP profile; no supplied secret".into()]);
                    }
                    _ => {
                        auth.insert("Acceptance assessment".into(),vec!["Not assessed: TLS policy or unsupported negotiation reply; no anonymous USER/PASS or plaintext fallback sent".into()]);
                        return Ok(());
                    }
                }
            } else {
                auth.insert(
                    "Control transport".into(),
                    vec!["Existing implicit TLS retained; no plaintext fallback".into()],
                );
            }
            let (code, _) = command(&mut session, b"USER anonymous\r\n")?;
            auth.insert("Anonymous USER status".into(), vec![code.to_string()]);
            let code = if code == 331 {
                let (code, _) = command(&mut session, b"PASS cumo@cumo.invalid\r\n")?;
                auth.insert("Anonymous PASS status".into(), vec![code.to_string()]);
                code
            } else {
                code
            };
            accepted = code == 230;
            auth_observed = matches!(code, 230 | 332 | 430 | 530 | 532);
            auth.insert("Acceptance assessment".into(),vec![if accepted {"Anonymous control login accepted; no data/file authorization tested"}else{"Anonymous control login not accepted in this exchange; no account, password retry or data operation follows"}.into()]);
            if !auth_observed {
                return Err(Error::InvalidResponse);
            }
            if accepted {
                let (code, lines) = command(&mut session, b"SYST\r\n")?;
                system_reply(&mut details, "SYST", code, lines)?;
            }
        }
        let (code, lines) = command(&mut session, b"STAT\r\n")?;
        system_reply(&mut details, "STAT", code, lines)?;
        if accepted {
            let (code, _) = command(&mut session, b"QUIT\r\n")?;
            anonymous.as_mut().unwrap().insert(
                "Cleanup".into(),
                vec![if code == 221 {
                    "QUIT completed; no data session created".into()
                } else {
                    format!("QUIT reply {code}; logout not assessed; control connection closes")
                }],
            );
        }
        Ok(())
    })();
    if let Err(error) = result {
        details.insert(
            "Remaining assessment".into(),
            vec![format!(
                "Not assessed: {}; completed control metadata preserved",
                error.reason()
            )],
        );
        if let Some(auth) = anonymous.as_mut() {
            auth.insert(
                "Remaining assessment".into(),
                vec![format!(
                    "Not assessed: {}; control connection closes without further command",
                    error.reason()
                )],
            );
        }
    }
    let mut rows = vec![row(details, system_observed, false)];
    if let Some(details) = anonymous {
        rows.push(row(details, auth_observed, true));
    }
    rows
}
fn passive_port(lines: &[String]) -> Result<u16, Error> {
    if lines.len() != 1 {
        return Err(Error::InvalidResponse);
    }
    let text = lines[0]
        .split_once('(')
        .and_then(|(_, s)| s.split_once(')'))
        .map(|(s, _)| s)
        .ok_or(Error::InvalidResponse)?;
    let delimiter = *text.as_bytes().first().ok_or(Error::InvalidResponse)?;
    if !(33..=126).contains(&delimiter) {
        return Err(Error::InvalidResponse);
    }
    let fields = text.split(char::from(delimiter)).collect::<Vec<_>>();
    if fields.len() != 5
        || !fields[0].is_empty()
        || !fields[1].is_empty()
        || !fields[2].is_empty()
        || !fields[4].is_empty()
        || !fields[3].bytes().all(|b| b.is_ascii_digit())
    {
        return Err(Error::InvalidResponse);
    }
    fields[3]
        .parse::<u16>()
        .ok()
        .filter(|port| *port != 0)
        .ok_or(Error::InvalidResponse)
}
/// List only the anonymous session's current directory. Every data port must
/// be explicitly selected by the operator; returned hosts are never accepted.
pub fn anonymous_listing(
    endpoint: Endpoint<'_>,
    allowed_data_ports: &[u16],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    if !endpoint.is_unicast()
        || allowed_data_ports.is_empty()
        || allowed_data_ports.len() > 64
        || allowed_data_ports.contains(&0)
    {
        return Err(Error::InvalidResponse);
    }
    let deadline = crate::native_wire::deadline(timeout);
    let callback = std::cell::RefCell::new(active);
    let mut control_active = || (**callback.borrow_mut())();
    let mut data_active = || (**callback.borrow_mut())();
    let mut control = Session::connect(endpoint, deadline, &mut control_active)?;
    if reply(&mut control)?.0 != 220 {
        return Err(Error::InvalidResponse);
    }
    let mut secure = endpoint.tls;
    if !secure {
        match command(&mut control, b"AUTH TLS\r\n")?.0 {
            234 => {
                control.start_tls(endpoint.host)?;
                secure = true;
            }
            500 | 502 | 504 => (),
            _ => return Err(Error::InvalidResponse),
        }
    }
    let code = command(&mut control, b"USER anonymous\r\n")?.0;
    let code = if code == 331 {
        command(&mut control, b"PASS cumo@cumo.invalid\r\n")?.0
    } else {
        code
    };
    let mut details = Details::new();
    let mut observed = false;
    let exchange = (|| {
        if code != 230 {
            details.insert(
                "Anonymous login".into(),
                vec![format!("Not accepted: status {code}; no data connection")],
            );
            return Ok(());
        }
        details.insert(
            "Anonymous login".into(),
            vec!["Accepted for the explicit anonymous identity".into()],
        );
        if secure
            && (command(&mut control, b"PBSZ 0\r\n")?.0 != 200
                || command(&mut control, b"PROT P\r\n")?.0 != 200)
        {
            return Err(Error::InvalidResponse);
        }
        let (code, lines) = command(&mut control, b"EPSV\r\n")?;
        if code != 229 {
            return Err(Error::InvalidResponse);
        }
        let port = passive_port(&lines)?;
        if !allowed_data_ports.contains(&port) {
            details.insert("Data scope".into(),vec!["Returned data port was outside explicitly selected ports; no connection or LIST sent".into()]);
            return Ok(());
        }
        let mut address = endpoint.address;
        address.set_port(port);
        let mut data = Session::connect(
            Endpoint {
                address,
                tls: false,
                ..endpoint
            },
            deadline,
            &mut data_active,
        )?;
        control.send(b"LIST\r\n")?;
        let (code, _) = crate::native_inventory::codes(&mut control, false)?;
        if !matches!(code, 125 | 150) {
            return Err(Error::InvalidResponse);
        }
        if secure {
            data.start_tls(endpoint.host)?;
        }
        let bytes = data.until_eof(32768)?;
        drop(data);
        if !matches!(reply(&mut control)?.0, 226 | 250) {
            return Err(Error::InvalidResponse);
        }
        let text = std::str::from_utf8(&bytes).map_err(|_| Error::InvalidResponse)?;
        let mut entries: Vec<String> = Vec::new();
        let mut writable = Vec::new();
        for line in text
            .lines()
            .filter(|line| !line.is_empty() && !line.starts_with("total "))
        {
            if line.len() > 400 || line.chars().any(char::is_control) {
                return Err(Error::InvalidResponse);
            }
            if entries.len() < 64 {
                entries.push(line.into());
                let mode = line.as_bytes().get(..10).unwrap_or_default();
                if mode.len() == 10
                    && matches!(mode[0], b'-' | b'd' | b'l')
                    && [2, 5, 8].iter().any(|at| mode[*at] == b'w')
                {
                    writable.push(format!(
                        "{} (advertised write mode; effective anonymous write not tested)",
                        line
                    ));
                }
            }
        }
        details.insert("Directory listing".into(), entries);
        details.insert("Advertised writable modes".into(), writable);
        details.insert("Listing scope".into(),vec!["Current directory only; first 64 entries displayed, 32 KiB transfer bound; permission strings are advertisements".into()]);
        observed = true;
        Ok::<(), Error>(())
    })();
    if let Err(error) = exchange {
        details.insert(
            "Remaining assessment".into(),
            vec![format!(
                "Not assessed: {}; transport closes",
                error.reason()
            )],
        );
    }
    let _ = command(&mut control, b"QUIT\r\n");
    Ok(ResultRow {id:"native-ftp-anonymous-listing".into(), title:"FTP anonymous directory listing and permissions".into(),status:if observed {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,
        evidence:"Explicit scoped anonymous-only LIST: same pinned IP/interface, EPSV port must be explicitly selected. TLS upgrades retain PROT P data protection without plaintext downgrade after an accepted upgrade. Complete preliminary/data/final replies are required. Only current-directory entries and advertised Unix write modes are projected; no file read, CWD, upload, delete, permission test or returned-host connection".into(),
        recommendation:"Review intended anonymous directory visibility and effective file/write authorization independently".into()})
}

#[cfg(test)]
#[path = "native_ftp_tests.rs"]
mod tests;
