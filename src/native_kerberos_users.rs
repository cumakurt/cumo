// SPDX-License-Identifier: AGPL-3.0-only
//! Explicit bounded Kerberos AS metadata comparisons; no preauthentication or decryption.
use crate::{
    native_der::{Der, tlv, unsigned},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    io::Read,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const FRAME_LIMIT: usize = 8192;
const TOTAL_LIMIT: usize = 48 * 1024;
const REQUEST_LIMIT: usize = 10;
const EVIDENCE: &str = "At most ten no-preauthentication AS-REQs on separate selected-peer TCP connections: two fresh absent-user controls bracket up to eight explicit candidates. Shared deadline <=2s, frame <=8192 bytes, aggregate <=48 KiB. Both controls must advertise client-unknown before candidate differences indicate recognition. Strict DER, realm/service and any echoed client name are validated. KRB-ERROR has no nonce; AS-REP nonce is encrypted and unverified. TCP request association is unauthenticated; account existence, usability and vulnerability remain unconfirmed. Server text/hints, tickets, encrypted data, returned names and random controls/nonces are discarded. No passwords, preauthentication guesses, ticket/hash extraction or persistence, decryption, authentication continuation, name resolution, referrals, returned-target follow-up or account changes.";

fn invalid<T>() -> Result<T, Error> {
    Err(Error::InvalidResponse)
}
fn inner(bytes: &[u8], tag: u8) -> Result<&[u8], Error> {
    let mut der = Der { bytes, at: 0 };
    let value = der.expected(tag)?;
    der.done()?;
    Ok(value)
}
fn decode_fields<const N: usize>(bytes: &[u8]) -> Result<[Option<&[u8]>; N], Error> {
    let mut der = Der {
        bytes: inner(bytes, 0x30)?,
        at: 0,
    };
    let mut fields = [None; N];
    let mut previous = None;
    while der.at < der.bytes.len() {
        let (tag, value) = der.take()?;
        let index = usize::from(tag.checked_sub(0xa0).ok_or(Error::InvalidResponse)?);
        if index >= N || previous.is_some_and(|previous| index <= previous) {
            return invalid();
        }
        fields[index] = Some(value);
        previous = Some(index);
    }
    Ok(fields)
}
fn required<'a>(fields: &[Option<&'a [u8]>], index: usize) -> Result<&'a [u8], Error> {
    fields[index].ok_or(Error::InvalidResponse)
}
fn number(bytes: &[u8]) -> Result<u32, Error> {
    unsigned(inner(bytes, 2)?)
}
fn equal_number(bytes: &[u8], expected: u32) -> Result<(), Error> {
    if number(bytes)? == expected {
        Ok(())
    } else {
        invalid()
    }
}
fn string(bytes: &[u8], maximum: usize) -> Result<&str, Error> {
    let bytes = inner(bytes, 0x1b)?;
    if bytes.is_empty() || bytes.len() > maximum || !bytes.iter().all(|b| (0x20..=0x7e).contains(b))
    {
        return invalid();
    }
    std::str::from_utf8(bytes).map_err(|_| Error::InvalidResponse)
}
fn realm(bytes: &[u8], expected: &str) -> Result<(), Error> {
    if string(bytes, 253)? == expected {
        Ok(())
    } else {
        invalid()
    }
}
fn principal(bytes: &[u8], kind: u32, expected: &[&str]) -> Result<(), Error> {
    let fields = decode_fields::<2>(bytes)?;
    equal_number(required(&fields, 0)?, kind)?;
    let mut names = Der {
        bytes: inner(required(&fields, 1)?, 0x30)?,
        at: 0,
    };
    for expected in expected {
        let start = names.at;
        names.expected(0x1b)?;
        if string(&names.bytes[start..names.at], 253)? != *expected {
            return invalid();
        }
    }
    names.done()
}
fn kerberos_time(bytes: &[u8]) -> Result<(), Error> {
    let value = inner(bytes, 0x18)?;
    if value.len() != 15 || value[14] != b'Z' || !value[..14].iter().all(u8::is_ascii_digit) {
        return invalid();
    }
    let parse = |a, b| {
        std::str::from_utf8(&value[a..b])
            .ok()
            .and_then(|s| s.parse::<u32>().ok())
            .ok_or(Error::InvalidResponse)
    };
    let (year, month, day) = (parse(0, 4)?, parse(4, 6)?, parse(6, 8)?);
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    let days = match month {
        2 => {
            if leap {
                29
            } else {
                28
            }
        }
        4 | 6 | 9 | 11 => 30,
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        _ => return invalid(),
    };
    if year == 0
        || day == 0
        || day > days
        || parse(8, 10)? > 23
        || parse(10, 12)? > 59
        || parse(12, 14)? > 59
    {
        return invalid();
    }
    Ok(())
}
fn encrypted(bytes: &[u8]) -> Result<u32, Error> {
    let fields = decode_fields::<3>(bytes)?;
    let etype = number(required(&fields, 0)?)?;
    if etype == 0 || etype > i32::MAX as u32 {
        return invalid();
    }
    if let Some(kvno) = fields[1] {
        number(kvno)?;
    }
    let cipher = inner(required(&fields, 2)?, 4)?;
    if cipher.is_empty() || cipher.len() > 6144 {
        return invalid();
    }
    Ok(etype)
}
fn padata(bytes: &[u8]) -> Result<(), Error> {
    let mut der = Der {
        bytes: inner(bytes, 0x30)?,
        at: 0,
    };
    let mut count = 0;
    while der.at < der.bytes.len() {
        let start = der.at;
        der.expected(0x30)?;
        let fields = decode_fields::<3>(&der.bytes[start..der.at])?;
        if fields[0].is_some() {
            return invalid();
        }
        if number(required(&fields, 1)?)? > i32::MAX as u32
            || inner(required(&fields, 2)?, 4)?.len() > 4096
        {
            return invalid();
        }
        count += 1;
        if count > 16 {
            return invalid();
        }
    }
    if count == 0 {
        return invalid();
    }
    Ok(())
}
#[derive(Debug, PartialEq, Eq)]
enum Reply {
    Error(u32),
    AsRep,
}
fn parse(bytes: &[u8], expected_realm: &str, user: &str) -> Result<Reply, Error> {
    match bytes.first() {
        Some(0x7e) => {
            let fields = decode_fields::<13>(inner(bytes, 0x7e)?)?;
            equal_number(required(&fields, 0)?, 5)?;
            equal_number(required(&fields, 1)?, 30)?;
            if let Some(ctime) = fields[2] {
                kerberos_time(ctime)?;
            }
            if let Some(cusec) = fields[3]
                && number(cusec)? > 999999
            {
                return invalid();
            }
            kerberos_time(required(&fields, 4)?)?;
            if number(required(&fields, 5)?)? > 999999 {
                return invalid();
            }
            let code = number(required(&fields, 6)?)?;
            if code > i32::MAX as u32 {
                return invalid();
            }
            if let Some(crealm) = fields[7] {
                realm(crealm, expected_realm)?;
            }
            if let Some(cname) = fields[8] {
                principal(cname, 1, &[user])?;
            }
            realm(required(&fields, 9)?, expected_realm)?;
            principal(required(&fields, 10)?, 2, &["krbtgt", expected_realm])?;
            if let Some(text) = fields[11] {
                string(text, 2048)?;
            }
            if let Some(data) = fields[12]
                && inner(data, 4)?.len() > 4096
            {
                return invalid();
            }
            Ok(Reply::Error(code))
        }
        Some(0x6b) => {
            let fields = decode_fields::<7>(inner(bytes, 0x6b)?)?;
            equal_number(required(&fields, 0)?, 5)?;
            equal_number(required(&fields, 1)?, 11)?;
            if let Some(data) = fields[2] {
                padata(data)?;
            }
            realm(required(&fields, 3)?, expected_realm)?;
            principal(required(&fields, 4)?, 1, &[user])?;
            let ticket = decode_fields::<4>(inner(required(&fields, 5)?, 0x61)?)?;
            equal_number(required(&ticket, 0)?, 5)?;
            realm(required(&ticket, 1)?, expected_realm)?;
            principal(required(&ticket, 2)?, 2, &["krbtgt", expected_realm])?;
            encrypted(required(&ticket, 3)?)?;
            if !matches!(encrypted(required(&fields, 6)?)?, 17 | 18) {
                return invalid();
            }
            Ok(Reply::AsRep)
        }
        _ => invalid(),
    }
}
fn integer(value: u32) -> Vec<u8> {
    let raw = value.to_be_bytes();
    let start = raw.iter().position(|b| *b != 0).unwrap_or(3);
    let mut bytes = raw[start..].to_vec();
    if bytes[0] & 128 != 0 {
        bytes.insert(0, 0);
    }
    tlv(2, &bytes)
}
fn context(index: u8, value: Vec<u8>) -> Vec<u8> {
    tlv(0xa0 + index, &value)
}
fn name(kind: u32, names: &[&str]) -> Vec<u8> {
    let names: Vec<u8> = names
        .iter()
        .flat_map(|name| tlv(0x1b, name.as_bytes()))
        .collect();
    tlv(
        0x30,
        &[context(0, integer(kind)), context(1, tlv(0x30, &names))].concat(),
    )
}
fn request(realm: &str, user: &str, nonce: u32, till: &str) -> Vec<u8> {
    let body = tlv(
        0x30,
        &[
            context(0, tlv(3, &[0, 0, 0, 0, 0])),
            context(1, name(1, &[user])),
            context(2, tlv(0x1b, realm.as_bytes())),
            context(3, name(2, &["krbtgt", realm])),
            context(5, tlv(0x18, till.as_bytes())),
            context(7, integer(nonce)),
            context(8, tlv(0x30, &[integer(18), integer(17)].concat())),
        ]
        .concat(),
    );
    tlv(
        0x6a,
        &tlv(
            0x30,
            &[
                context(1, integer(5)),
                context(2, integer(10)),
                context(4, body),
            ]
            .concat(),
        ),
    )
}
fn random_control() -> Result<String, Error> {
    let mut bytes = [0; 16];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|_| Error::Connection)?;
    Ok(format!(
        "cumo_absent_{}",
        bytes.iter().map(|b| format!("{b:02x}")).collect::<String>()
    ))
}
fn validate(realm: &str, users: &[String]) -> bool {
    let mut seen = BTreeSet::new();
    !realm.is_empty()
        && realm.len() <= 253
        && realm.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && part.as_bytes()[0].is_ascii_alphanumeric()
                && part.as_bytes()[part.len() - 1].is_ascii_alphanumeric()
                && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && !users.is_empty()
        && users.len() <= 8
        && users.iter().all(|user| {
            !user.is_empty()
                && user.len() <= 64
                && user
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
                && seen.insert(user)
        })
}
struct Probes<'a, 'b> {
    endpoint: Endpoint<'a>,
    deadline: Instant,
    realm: &'a str,
    till: String,
    requests: usize,
    remaining: usize,
    nonces: BTreeSet<u32>,
    active: &'b mut dyn FnMut() -> bool,
}
impl Probes<'_, '_> {
    fn exchange(&mut self, user: &str) -> Result<Reply, Error> {
        if !(self.active)() {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        if self.requests >= REQUEST_LIMIT {
            return Err(Error::ByteLimit);
        }
        self.requests += 1;
        let mut fresh_nonce = None;
        for _ in 0..4 {
            let nonce = crate::native_rpc::nonce()?;
            if self.nonces.insert(nonce) {
                fresh_nonce = Some(nonce);
                break;
            }
        }
        let bytes = request(
            self.realm,
            user,
            fresh_nonce.ok_or(Error::InvalidResponse)?,
            &self.till,
        );
        let cost = bytes.len() + 8;
        self.remaining = self.remaining.checked_sub(cost).ok_or(Error::ByteLimit)?;
        let mut session = Session::connect(self.endpoint, self.deadline, self.active)?;
        session.send(&(bytes.len() as u32).to_be_bytes())?;
        session.send(&bytes)?;
        let length = session.exact(4)?;
        let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
        if length == 0 || length > FRAME_LIMIT || length > self.remaining {
            return Err(Error::ByteLimit);
        }
        self.remaining -= length;
        parse(&session.exact(length)?, self.realm, user)
    }
}
fn label(reply: &Reply) -> String {
    match reply {
        Reply::Error(6) => "client principal unknown (KDC error 6)".into(),
        Reply::Error(25) => "preauthentication required (KDC error 25)".into(),
        Reply::Error(18) => "client credentials revoked (KDC error 18)".into(),
        Reply::Error(code) => format!("other KDC error {code}; recognition unassessed"),
        Reply::AsRep => "AS-REP envelope; encrypted contents discarded without decryption".into(),
    }
}
pub fn run(
    endpoint: Endpoint<'_>,
    realm: &str,
    users: &[String],
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    let mut row = ResultRow { id: "native-krb5-enum-users".into(), title: "Explicit Kerberos client principal response comparison".into(), status: "not_assessed".into(), severity: "info".into(), evidence: EVIDENCE.into(), recommendation: "Review intended KDC reachability and principal disclosure policy; independently verify account state and require preauthentication where appropriate".into(), ..Default::default() };
    row.details.insert("Fixed request scope".into(), vec!["Configured realm and client principal only; krbtgt service, zero KDC options, five-minute requested expiry, fresh unique nonce, AES256/AES128 preferences and no preauthentication data".into()]);
    if endpoint.tls || !endpoint.is_unicast() || !validate(realm, users) {
        row.details.insert(
            "Assessment".into(),
            vec!["Invalid explicit realm, candidate list or endpoint".into()],
        );
        return vec![row];
    }
    let result = (|| -> Result<(), Error> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| Error::InvalidResponse)?
            .as_secs();
        let till = format!(
            "{}Z",
            crate::time_format::unix_utc(now.saturating_add(300))
                .bytes()
                .filter(u8::is_ascii_digit)
                .map(char::from)
                .collect::<String>()
        );
        kerberos_time(&tlv(0x18, till.as_bytes()))?;
        let mut probes = Probes {
            endpoint,
            deadline: Instant::now() + timeout.saturating_mul(4).min(Duration::from_secs(2)),
            realm,
            till,
            requests: 0,
            remaining: TOTAL_LIMIT,
            nonces: BTreeSet::new(),
            active,
        };
        let before_user = random_control()?;
        if users.contains(&before_user) {
            return Err(Error::InvalidResponse);
        }
        let before = probes.exchange(&before_user)?;
        row.status = "observed".into();
        row.details.insert(
            "Absent-user control before candidates".into(),
            vec![label(&before)],
        );
        if before != Reply::Error(6) {
            return Ok(());
        }
        let mut recognized = 0;
        for user in users {
            let reply = probes.exchange(user)?;
            if matches!(reply, Reply::Error(25 | 18) | Reply::AsRep) {
                recognized += 1;
            }
            row.details
                .entry("Candidate KDC advertisements".into())
                .or_default()
                .push(format!("{user}: {}", label(&reply)));
        }
        let after_user = random_control()?;
        if after_user == before_user || users.contains(&after_user) {
            return Err(Error::InvalidResponse);
        }
        let after = probes.exchange(&after_user)?;
        row.details.insert(
            "Absent-user control after candidates".into(),
            vec![label(&after)],
        );
        if after == Reply::Error(6) && recognized > 0 {
            row.status = "risk_indicator".into();
            row.severity = "low".into();
            row.details.insert("Qualified comparison".into(), vec![format!("{recognized} candidates received preauthentication-required, revoked or AS-REP advertisements distinct from both client-unknown controls; account existence and usability remain unverified")]);
        }
        Ok(())
    })();
    if let Err(error) = result {
        row.details
            .insert("Incomplete assessment".into(), vec![error.reason().into()]);
    }
    vec![row]
}
#[cfg(test)]
#[path = "native_kerberos_users_tests.rs"]
mod tests;
