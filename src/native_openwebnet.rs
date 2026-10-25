// SPDX-License-Identifier: AGPL-3.0-only
//! Fixed gateway identity dimensions; no monitor, object, scenario or control requests.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
const ACK: &str = "*#*1##";
const NACK: &str = "*#*0##";
fn frame(session: &mut Session<'_>) -> Result<String, Error> {
    let mut bytes = Vec::new();
    for _ in 0..256 {
        let byte = session.exact(1)?[0];
        if !(32..=126).contains(&byte) {
            return Err(Error::InvalidResponse);
        }
        bytes.push(byte);
        if bytes.ends_with(b"##") {
            return String::from_utf8(bytes).map_err(|_| Error::InvalidResponse);
        }
    }
    Err(Error::ByteLimit)
}
fn dimension(session: &mut Session<'_>, id: u8) -> Result<Option<String>, Error> {
    let prefix = format!("*#13**{id}*");
    session.send(format!("*#13**{id}##").as_bytes())?;
    let mut value = None;
    for _ in 0..3 {
        let reply = frame(session)?;
        if reply == NACK {
            if value.is_some() {
                return Err(Error::InvalidResponse);
            }
            return Ok(None);
        }
        if reply == ACK {
            return value.map(Some).ok_or(Error::InvalidResponse);
        }
        let part = reply
            .strip_prefix(&prefix)
            .and_then(|s| s.strip_suffix("##"))
            .ok_or(Error::InvalidResponse)?;
        let numbers = part.split('*').collect::<Vec<_>>();
        let maximum = if id == 15 { 1 } else { 4 };
        if numbers.is_empty()
            || numbers.len() > maximum
            || numbers.iter().any(|n| {
                n.is_empty()
                    || n.len() > 5
                    || !n.bytes().all(|b| b.is_ascii_digit())
                    || n.parse::<u16>().is_err()
            })
            || value.is_some()
        {
            return Err(Error::InvalidResponse);
        }
        value = Some(numbers.join("."));
    }
    Err(Error::InvalidResponse)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let mut row = crate::native_wire::failed(
        "native-openwebnet-info",
        "Selected OpenWebNet gateway advertisements",
        Error::InvalidResponse,
    );
    let result = (|| {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        if frame(&mut session)? != ACK {
            return Err(Error::InvalidResponse);
        }
        session.send(b"*99*0##")?;
        if frame(&mut session)? != ACK {
            return Err(Error::InvalidResponse);
        }
        row.status = "observed".into();
        row.details=BTreeMap::from([("Session assessment".into(),vec!["Selected command-session admission acknowledged without credentials; other access unassessed".into()])]);
        for (id, label) in [
            (15, "Gateway device-code advertisement"),
            (16, "Gateway firmware advertisement"),
            (23, "Gateway kernel advertisement"),
        ] {
            match dimension(&mut session, id) {
                Ok(Some(value)) => {
                    row.details.insert(label.into(), vec![value]);
                }
                Ok(None) => {
                    row.details.insert(format!("{label} coverage"),vec!["Not assessed: dimension request rejected; remaining fixed dimensions may still be examined".into()]);
                }
                Err(error) => {
                    row.details.insert("Remaining dimension assessment".into(),vec![format!("Not assessed: {}; completed advertisements retained; further requests suppressed",error.reason())]);
                    break;
                }
            }
        }
        Ok(())
    })();
    if let Err(error) = result {
        row.evidence = format!(
            "Selected gateway identity profile not assessed: {}. Rejected, challenged or unmatched session admission never triggers password handling or identity/control requests",
            error.reason()
        );
    } else {
        row.evidence="One pinned short command session uses only fixed gateway WHO13 dimension reads 15,16,23, each requiring one exact typed numeric advertisement followed by ACK. NACK is explicit and malformed/incomplete framing stops further requests while preserving completed metadata. Device codes remain numeric advertisements; no speculative model/OS/vendor or installed-version mapping. No monitor/event session, PIN/password response, light/automation/scenario/alarm/temperature/object state, write, control, address follow or broadcast occurs. The TCP/TLS connection closes after bounded metadata; session admission is not proof of general authorization, trust, secure configuration or a vulnerability".into();
    }
    row
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_transport_fixture::{bytes, finish, run as fixture};
    use std::io::Write;
    #[test]
    fn only_command_session_and_three_fixed_gateway_identity_dimensions_are_sent() {
        let rows = fixture("OPENWEBNET", |mut socket| {
            socket.write_all(ACK.as_bytes()).unwrap();
            assert_eq!(bytes(&mut socket, 7), b"*99*0##");
            socket.write_all(ACK.as_bytes()).unwrap();
            for (id, value) in [(15, "51"), (16, "3*0*14"), (23, "2*3*8")] {
                let request = format!("*#13**{id}##");
                assert_eq!(bytes(&mut socket, request.len()), request.as_bytes());
                socket
                    .write_all(format!("*#13**{id}*{value}##{ACK}").as_bytes())
                    .unwrap();
            }
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(rows[0].details["Gateway device-code advertisement"], ["51"]);
        assert_eq!(
            rows[0].details["Gateway firmware advertisement"],
            ["3.0.14"]
        );
        assert_eq!(
            crate::native_inventory::confirmed_protocol(&rows),
            Some("OpenWebNet")
        );
    }
    #[test]
    fn password_challenge_never_receives_password_or_identity_request() {
        let rows = fixture("OPENWEBNET", |mut socket| {
            socket.write_all(ACK.as_bytes()).unwrap();
            assert_eq!(bytes(&mut socket, 7), b"*99*0##");
            socket.write_all(b"*#123456789##").unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "not_assessed");
    }
    #[test]
    fn unsupported_dimension_remains_explicit_and_corrupt_later_frame_stops_further_queries() {
        let rows = fixture("OPENWEBNET", |mut socket| {
            socket.write_all(ACK.as_bytes()).unwrap();
            assert_eq!(bytes(&mut socket, 7), b"*99*0##");
            socket.write_all(ACK.as_bytes()).unwrap();
            assert_eq!(bytes(&mut socket, 10), b"*#13**15##");
            socket.write_all(NACK.as_bytes()).unwrap();
            assert_eq!(bytes(&mut socket, 10), b"*#13**16##");
            socket.write_all(b"*#13**16*3*0*14##*#*1##").unwrap();
            assert_eq!(bytes(&mut socket, 10), b"*#13**23##");
            socket.write_all(b"*#13**23*PRIVATE##*#*1##").unwrap();
            finish(socket);
        });
        assert_eq!(rows[0].status, "observed");
        assert_eq!(
            rows[0].details["Gateway firmware advertisement"],
            ["3.0.14"]
        );
        assert!(
            rows[0]
                .details
                .contains_key("Remaining dimension assessment")
        );
        assert!(!serde_json::to_string(&rows).unwrap().contains("PRIVATE"));
    }
}
