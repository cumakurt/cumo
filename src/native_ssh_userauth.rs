// SPDX-License-Identifier: AGPL-3.0-only
//! One explicit username's none-method list and optional unsigned Ed25519 precheck.
use crate::{
    native_ssh, native_ssh_hostkey,
    native_ssh_protected::Protected,
    native_wire::{Endpoint, Error},
    protocol_checks::ResultRow,
};
use std::{
    collections::{BTreeMap, BTreeSet},
    time::Duration,
};
fn key(value: &str) -> Result<Vec<u8>, Error> {
    if value.len() > 1024 || value.chars().any(char::is_control) {
        return Err(Error::InvalidResponse);
    }
    let mut words = value.split_ascii_whitespace();
    if words.next() != Some("ssh-ed25519") {
        return Err(Error::InvalidResponse);
    }
    let encoded = words.next().ok_or(Error::InvalidResponse)?;
    let bytes = crate::digest::base64_decode(encoded).ok_or(Error::InvalidResponse)?;
    if bytes.len() != 51 || crate::digest::base64_encode(&bytes) != encoded {
        return Err(Error::InvalidResponse);
    }
    let mut input = bytes.as_slice();
    if native_ssh::string(&mut input)? != b"ssh-ed25519"
        || native_ssh::string(&mut input)?.len() != 32
        || !input.is_empty()
    {
        return Err(Error::InvalidResponse);
    }
    Ok(bytes)
}
pub fn validate(username: &str, public_key: &str, hostkey: &str) -> Result<(), String> {
    if username.len() > 64
        || username
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err("SSH method scope requires one explicit username within 64 UTF-8 bytes without whitespace/control characters".into());
    }
    if username.is_empty() && (!public_key.is_empty() || !hostkey.is_empty()) {
        return Err("SSH public-key and host-key checks require an explicit username".into());
    }
    if !public_key.is_empty() {
        key(public_key).map_err(
            |_| "Provide one canonical OpenSSH ssh-ed25519 public key, never a private key",
        )?;
    }
    if !hostkey.is_empty() {
        let fingerprint = hostkey
            .strip_prefix("SHA256:")
            .ok_or("SSH host-key pin must be a SHA256: fingerprint")?;
        if fingerprint.len() != 43
            || !fingerprint
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/".contains(&b))
        {
            return Err("Invalid SHA-256 host-key fingerprint".into());
        }
        let decoded = crate::digest::base64_decode(fingerprint)
            .ok_or("Invalid SHA-256 host-key fingerprint")?;
        if decoded.len() != 32
            || crate::digest::base64_encode(&decoded).trim_end_matches('=') != fingerprint
        {
            return Err("Noncanonical SHA-256 host-key fingerprint".into());
        }
    }
    Ok(())
}
fn request(username: &str, public: Option<&[u8]>) -> Vec<u8> {
    let mut bytes = vec![50];
    native_ssh::encode_string(username.as_bytes(), &mut bytes);
    native_ssh::encode_string(b"ssh-connection", &mut bytes);
    native_ssh::encode_string(
        if public.is_some() {
            b"publickey"
        } else {
            b"none"
        },
        &mut bytes,
    );
    if let Some(public) = public {
        bytes.push(0);
        native_ssh::encode_string(b"ssh-ed25519", &mut bytes);
        native_ssh::encode_string(public, &mut bytes);
    }
    bytes
}
#[derive(Debug, PartialEq)]
enum Step {
    Methods { methods: Vec<String>, partial: bool },
    Success,
    PublicKeyOk,
}
fn answer(bytes: &[u8], public: Option<&[u8]>) -> Result<Step, Error> {
    let mut rest = bytes.get(1..).ok_or(Error::InvalidResponse)?;
    match bytes[0] {
        51 => {
            let list = native_ssh::string(&mut rest)?;
            if rest.len() != 1 || rest[0] > 1 {
                return Err(Error::InvalidResponse);
            }
            let text = std::str::from_utf8(&list).map_err(|_| Error::InvalidResponse)?;
            let methods: Vec<String> = if text.is_empty() {
                vec![]
            } else {
                text.split(',').map(str::to_owned).collect()
            };
            let mut seen = BTreeSet::new();
            if methods.len() > 32
                || methods.iter().any(|method| {
                    method.len() > 64
                        || method.is_empty()
                        || !method.bytes().all(|b| b.is_ascii_graphic() && b != b',')
                        || !seen.insert(method)
                })
            {
                return Err(Error::InvalidResponse);
            }
            Ok(Step::Methods {
                methods,
                partial: rest[0] != 0,
            })
        }
        52 if rest.is_empty() => Ok(Step::Success),
        60 if public.is_some() => {
            if native_ssh::string(&mut rest)? != b"ssh-ed25519"
                || native_ssh::string(&mut rest)?.as_slice() != public.unwrap()
                || !rest.is_empty()
            {
                return Err(Error::InvalidResponse);
            }
            Ok(Step::PublicKeyOk)
        }
        _ => Err(Error::InvalidResponse),
    }
}
/// Minimal bidirectional payload transport used by the authentication state machine.
///
/// The production implementation is the encrypted SSH transport; a deterministic
/// in-memory transport lets fixtures exercise every reply branch without a daemon.
trait Transport {
    fn send(&mut self, payload: &[u8]) -> Result<(), Error>;
    fn receive(&mut self) -> Result<Vec<u8>, Error>;
}
impl Transport for Protected<'_> {
    fn send(&mut self, payload: &[u8]) -> Result<(), Error> {
        Protected::send(self, payload)
    }
    fn receive(&mut self) -> Result<Vec<u8>, Error> {
        Protected::receive(self)
    }
}
fn next<T: Transport + ?Sized>(transport: &mut T, public: Option<&[u8]>) -> Result<Step, Error> {
    for _ in 0..12 {
        let bytes = transport.receive()?;
        match bytes.first() {
            Some(2 | 4 | 53) => {
                let mut rest = &bytes[1..];
                if bytes[0] == 4 {
                    if rest.first().is_none_or(|b| *b > 1) {
                        return Err(Error::InvalidResponse);
                    }
                    rest = &rest[1..];
                }
                native_ssh::string(&mut rest)?;
                if bytes[0] != 2 {
                    let language = native_ssh::string(&mut rest)?;
                    if language.len() > 64 || !language.is_ascii() {
                        return Err(Error::InvalidResponse);
                    }
                }
                if !rest.is_empty() {
                    return Err(Error::InvalidResponse);
                }
            }
            _ => return answer(&bytes, public),
        }
    }
    Err(Error::ByteLimit)
}
fn identity(public: bool) -> (&'static str, &'static str) {
    if public {
        (
            "native-ssh-publickey-precheck",
            "SSH unsigned public-key acceptance advertisement",
        )
    } else {
        (
            "native-ssh-auth-methods",
            "SSH explicit-user authentication method advertisements",
        )
    }
}
fn row(public: bool) -> ResultRow {
    let (id, title) = identity(public);
    ResultRow{id:id.into(),title:title.into(),status:"not_assessed".into(),severity:"info".into(),details:BTreeMap::new(),evidence:"One operator-supplied username on a fresh pinned SSH2 session with verified X25519/Ed25519 exchange, AES128-CTR, HMAC-SHA256 and exact sequence/MAC framing. Optional SHA256 host-key pin is enforced before NEWKEYS or username/public-key transmission; without a pin only key possession, not trusted identity, is established. One none request obtains that context's method list. At most one explicitly supplied Ed25519 public key may receive an unsigned publickey precheck if advertised and authentication has not completed. Methods, partial-success flags, PK_OK and SUCCESS are server advertisements, not account existence, valid private-key possession, effective authorization or vulnerability proof. Raw banners/debug/error text are discarded. No password, private key, signature, interactive response, username/key guess list, session/channel, shell, command, forwarding, file or returned-target operation is sent; closing the connection ends any authentication state".into(),recommendation:"Compare the observed policy with intended account restrictions; verify endpoint fingerprints out of band and require signed authentication separately before inferring usable key access".into()}
}
pub fn run(
    endpoint: Endpoint<'_>,
    username: &str,
    public_key: &str,
    hostkey: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if username.is_empty() && public_key.is_empty() && hostkey.is_empty() {
        return vec![];
    }
    let mut rows = vec![row(false)];
    if !public_key.is_empty() {
        rows.push(row(true));
    }
    let outcome = (|| {
        validate(username, public_key, hostkey).map_err(|_| Error::InvalidResponse)?;
        let public = if public_key.is_empty() {
            None
        } else {
            Some(key(public_key)?)
        };
        let exchange = native_ssh_hostkey::exchange(endpoint, timeout, active)?;
        let fingerprint = exchange
            .row
            .details
            .get("SHA-256 fingerprint")
            .and_then(|values| values.first())
            .ok_or(Error::InvalidResponse)?
            .clone();
        if !hostkey.is_empty() && fingerprint != hostkey {
            let note = "Host-key pin mismatch: the presented fingerprint did not match the operator-supplied SHA256 pin; no user-authentication request was sent";
            for row in &mut rows {
                row.details.insert("Assessment".into(), vec![note.into()]);
            }
            return Err(Error::InvalidResponse);
        }
        for row in &mut rows {
            row.details.insert(
                "Fresh host-key fingerprint".into(),
                vec![fingerprint.clone()],
            );
            row.details.insert(
                "Host-key trust".into(),
                vec![
                    if hostkey.is_empty() {
                        "Possession proof only; no trusted pin supplied"
                    } else {
                        "Matched explicit SHA256 pin before user authentication"
                    }
                    .into(),
                ],
            );
        }
        let mut transport = Protected::activate(exchange)?;
        authenticate(&mut transport, username, public.as_deref(), &mut rows)
    })();
    if let Err(error) = outcome {
        for row in rows.iter_mut().filter(|r| r.status == "not_assessed") {
            row.details
                .entry("Assessment".into())
                .or_insert_with(|| vec![error.reason().into()]);
        }
    }
    rows
}
fn authenticate<T: Transport + ?Sized>(
    transport: &mut T,
    username: &str,
    public: Option<&[u8]>,
    rows: &mut [ResultRow],
) -> Result<(), Error> {
    let mut service = vec![5];
    native_ssh::encode_string(b"ssh-userauth", &mut service);
    transport.send(&service)?;
    let response = transport.receive()?;
    let mut rest = response.get(1..).ok_or(Error::InvalidResponse)?;
    if response[0] != 6 || native_ssh::string(&mut rest)? != b"ssh-userauth" || !rest.is_empty() {
        return Err(Error::InvalidResponse);
    }
    transport.send(&request(username, None))?;
    if !none_outcome(next(transport, None)?, public.is_some(), rows)? {
        return Ok(());
    }
    let public = public.ok_or(Error::InvalidResponse)?;
    transport.send(&request(username, Some(public)))?;
    rows[1].details.insert(
        "Public-key fingerprint".into(),
        vec![format!(
            "SHA256:{}",
            crate::digest::base64_encode(&crate::digest::sha256(public)).trim_end_matches('=')
        )],
    );
    public_outcome(next(transport, Some(public))?, rows);
    Ok(())
}
/// Applies the none-method reply; `true` means an advertised unsigned publickey
/// precheck may be sent next.
fn none_outcome(step: Step, public_supplied: bool, rows: &mut [ResultRow]) -> Result<bool, Error> {
    match step {
        Step::Methods { methods, partial } => {
            rows[0].status = "observed".into();
            rows[0]
                .details
                .insert("Remaining method advertisements".into(), methods.clone());
            rows[0].details.insert(
                "Partial-success advertisement".into(),
                vec![partial.to_string()],
            );
            if !public_supplied || partial || !methods.iter().any(|m| m == "publickey") {
                if public_supplied {
                    rows[1].details.insert("Precheck scheduling".into(),vec!["Not sent: publickey was not advertised or the none-method result reported partial success".into()]);
                }
                return Ok(false);
            }
            Ok(true)
        }
        Step::Success => {
            rows[0].status = "risk_indicator".into();
            rows[0].severity = "low".into();
            rows[0].details.insert("None-method outcome".into(),vec!["Server emitted USERAUTH_SUCCESS without credentials; no channel requested; effective access untested".into()]);
            Ok(false)
        }
        Step::PublicKeyOk => Err(Error::InvalidResponse),
    }
}
/// Applies the unsigned publickey reply to the precheck row.
fn public_outcome(step: Step, rows: &mut [ResultRow]) {
    match step {
        Step::PublicKeyOk => {
            rows[1].status = "observed".into();
            rows[1].details.insert("Unsigned precheck outcome".into(),vec!["Exact algorithm/key echoed in PK_OK; signed authentication and account existence remain unproved".into()]);
        }
        Step::Methods { partial, .. } => {
            rows[1].status = "observed".into();
            rows[1].details.insert("Unsigned precheck outcome".into(),vec![format!("Failure response; partial-success advertisement {partial}; no key/signature retry or account-existence inference")]);
        }
        Step::Success => {
            rows[1].status = "risk_indicator".into();
            rows[1].severity = "low".into();
            rows[1].details.insert("Unsigned precheck outcome".into(),vec!["Unexpected USERAUTH_SUCCESS for an unsigned precheck; no channel requested; effective access untested".into()]);
        }
    }
}
#[cfg(test)]
#[path = "native_ssh_userauth_tests.rs"]
mod tests;
