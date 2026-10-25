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
#[cfg(test)]
#[path = "native_ftp_tests.rs"]
mod tests;
