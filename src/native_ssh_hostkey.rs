// SPDX-License-Identifier: AGPL-3.0-only
//! Selected X25519/Ed25519 host-key possession proof, stopping before NEWKEYS and authentication.
use crate::{
    native_ssh,
    native_ssh_crypto::{self, Ephemeral},
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, io::Read, time::Duration};
const IDENTIFICATION: &[u8] = b"SSH-2.0-Cumo_0.1";
fn random(bytes: &mut [u8]) -> Result<(), Error> {
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(bytes))
        .map_err(|_| Error::Connection)
}
fn proposal() -> Result<Vec<u8>, Error> {
    let mut payload = vec![20];
    let mut cookie = [0; 16];
    random(&mut cookie)?;
    payload.extend(cookie);
    for list in [
        "curve25519-sha256,curve25519-sha256@libssh.org",
        "ssh-ed25519",
        "aes128-ctr",
        "aes128-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
        "none",
        "none",
        "",
        "",
    ] {
        native_ssh::encode_string(list.as_bytes(), &mut payload);
    }
    payload.extend([0; 5]);
    Ok(payload)
}
pub(crate) fn send(session: &mut Session<'_>, payload: &[u8]) -> Result<(), Error> {
    let mut packet = native_ssh::packet(payload);
    let padding = packet[4] as usize;
    let start = packet.len() - padding;
    random(&mut packet[start..])?;
    session.send(&packet)
}
pub(crate) fn receive(
    session: &mut Session<'_>,
    kind: u8,
    sequence: &mut u32,
) -> Result<Vec<u8>, Error> {
    for _ in 0..8 {
        let payload = native_ssh::receive(session)?;
        *sequence = sequence.checked_add(1).ok_or(Error::ByteLimit)?;
        if payload.first() == Some(&kind) {
            return Ok(payload);
        }
        if !matches!(payload.first(), Some(2 | 4)) {
            return Err(Error::InvalidResponse);
        }
    }
    Err(Error::ByteLimit)
}
fn selected(server: &[u8]) -> Result<(&'static str, bool), Error> {
    let algorithms = native_ssh::algorithms(server)?;
    let method = ["curve25519-sha256", "curve25519-sha256@libssh.org"]
        .into_iter()
        .find(|method| {
            algorithms["Key exchange"]
                .iter()
                .any(|value| value == method)
        })
        .ok_or(Error::InvalidResponse)?;
    for (name, value) in [
        ("Host key algorithms", "ssh-ed25519"),
        ("Client to server encryption", "aes128-ctr"),
        ("Server to client encryption", "aes128-ctr"),
        ("Client to server MAC", "hmac-sha2-256"),
        ("Server to client MAC", "hmac-sha2-256"),
        ("Client to server compression", "none"),
        ("Server to client compression", "none"),
    ] {
        if !algorithms[name].iter().any(|algorithm| algorithm == value) {
            return Err(Error::InvalidResponse);
        }
    }
    let guessed = server[server.len() - 5] != 0;
    let wrong_guess = guessed
        && (algorithms["Key exchange"].first().map(String::as_str) != Some(method)
            || algorithms["Host key algorithms"]
                .first()
                .map(String::as_str)
                != Some("ssh-ed25519"));
    Ok((method, wrong_guess))
}
struct PublicReply {
    blob: Vec<u8>,
    key: [u8; 32],
    ephemeral: [u8; 32],
    signature: [u8; 64],
}
fn public_reply(payload: &[u8]) -> Result<PublicReply, Error> {
    if payload.first() != Some(&31) {
        return Err(Error::InvalidResponse);
    }
    let mut input = &payload[1..];
    let blob = native_ssh::string(&mut input)?;
    let ephemeral = native_ssh::string(&mut input)?;
    let signature = native_ssh::string(&mut input)?;
    if !input.is_empty() {
        return Err(Error::InvalidResponse);
    }
    let mut key_fields = blob.as_slice();
    if native_ssh::string(&mut key_fields)? != b"ssh-ed25519" {
        return Err(Error::InvalidResponse);
    }
    let key = native_ssh::string(&mut key_fields)?
        .try_into()
        .map_err(|_| Error::InvalidResponse)?;
    if !key_fields.is_empty() {
        return Err(Error::InvalidResponse);
    }
    let mut signature_fields = signature.as_slice();
    if native_ssh::string(&mut signature_fields)? != b"ssh-ed25519" {
        return Err(Error::InvalidResponse);
    }
    let signature = native_ssh::string(&mut signature_fields)?
        .try_into()
        .map_err(|_| Error::InvalidResponse)?;
    if !signature_fields.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(PublicReply {
        blob,
        key,
        ephemeral: ephemeral.try_into().map_err(|_| Error::InvalidResponse)?,
        signature,
    })
}
pub(crate) struct Exchange<'a> {
    pub session: Session<'a>,
    pub shared: native_ssh_crypto::Secret,
    pub hash: [u8; 32],
    pub incoming_sequence: u32,
    pub row: ResultRow,
}
pub(crate) fn exchange<'a>(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &'a mut dyn FnMut() -> bool,
) -> Result<Exchange<'a>, Error> {
    if !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut identification = IDENTIFICATION.to_vec();
    identification.extend(b"\r\n");
    session.send(&identification)?;
    let mut server_identification = None;
    for _ in 0..16 {
        let line = session.line()?;
        if line.starts_with("SSH-") {
            if !(line.starts_with("SSH-2.0-") || line.starts_with("SSH-1.99-"))
                || line.len() > 253
                || line.chars().any(char::is_control)
            {
                return Err(Error::InvalidResponse);
            }
            server_identification = Some(line);
            break;
        }
    }
    let server_identification = server_identification.ok_or(Error::InvalidResponse)?;
    let client_proposal = proposal()?;
    send(&mut session, &client_proposal)?;
    let mut incoming_sequence = 0;
    let server_proposal = receive(&mut session, 20, &mut incoming_sequence)?;
    let (method, discard_guess) = selected(&server_proposal)?;
    let ephemeral = Ephemeral::generate()?;
    let mut init = vec![30];
    native_ssh::encode_string(ephemeral.public(), &mut init);
    send(&mut session, &init)?;
    if discard_guess {
        native_ssh::receive(&mut session)?;
        incoming_sequence += 1;
    }
    let reply = public_reply(&receive(&mut session, 31, &mut incoming_sequence)?)?;
    let shared = ephemeral.derive(&reply.ephemeral)?;
    let hash = native_ssh_crypto::transcript_hash(
        &[
            IDENTIFICATION,
            server_identification.as_bytes(),
            &client_proposal,
            &server_proposal,
            &reply.blob,
            ephemeral.public(),
            &reply.ephemeral,
        ],
        &shared,
    )?;
    native_ssh_crypto::verify(&reply.key, &reply.signature, &hash)?;
    let fingerprint = crate::digest::base64_encode(&crate::digest::sha256(&reply.blob));
    let row=ResultRow{id:"native-ssh-hostkey".into(),title:"SSH server host-key fingerprint and possession proof".into(),status:"observed".into(),severity:"info".into(),details:BTreeMap::from([("Host key algorithm".into(),vec!["ssh-ed25519".into()]),("Encoded public key size".into(),vec!["32 bytes (256 encoded bits)".into()]),("SHA-256 fingerprint".into(),vec![format!("SHA256:{}",fingerprint.trim_end_matches('='))]),("OpenSSH public key".into(),vec![format!("ssh-ed25519 {}",crate::digest::base64_encode(&reply.blob))]),("Selected key exchange".into(),vec![method.into()]),("Verification".into(),vec!["Ed25519 signature of the complete observed key-exchange transcript verified; known-hosts and endpoint identity trust were not evaluated".into()])]),evidence:"One pinned bounded SSH2 exchange using selected X25519/SHA-256 and Ed25519, with complete packet/KEX/host-key/signature framing. The signature binds both identifications, proposals, host key and public ephemeral values to the derived shared secret. OpenSSL performs X25519/Ed25519 operations; all-zero shared secrets are rejected and ephemeral secret/transcript buffers are cleansed. Only verified public key/fingerprint/profile data is retained. Other key/KEX/certificate profiles remain unassessed; this does not trust the key, authenticate the endpoint, prove an installed product/OS or establish CVE exposure. No client NEWKEYS, user-authentication service, username, credential, agent, shell, command, forwarding, file/configuration operation or returned-target request is sent. Known TLS is preserved".into(),recommendation:"Compare the observed fingerprint with a trusted out-of-band record and review intended host-key and key-exchange policy".into()};
    Ok(Exchange {
        session,
        shared,
        hash,
        incoming_sequence,
        row,
    })
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    Ok(exchange(endpoint, timeout, active)?.row)
}
#[cfg(test)]
#[path = "native_ssh_hostkey_tests.rs"]
mod tests;
