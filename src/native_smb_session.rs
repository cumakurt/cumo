// SPDX-License-Identifier: AGPL-3.0-only
//! Bounded SMB 2.0.2/2.1 metadata transport. Every consumed result is signed.
use crate::{
    auth::AuditConfig,
    native_wire::{Endpoint, Error, Session},
};
use std::time::Instant;

pub struct Smb<'a> {
    wire: Session<'a>,
    next: u64,
    session: u64,
    tree: u32,
    /// Negotiated dialect; selects the packet-signing algorithm.
    dialect: u16,
    /// Signing algorithm agreed in the 3.1.1 SIGNING_CAPABILITIES context.
    signing_algorithm: Option<SigningAlgorithm>,
    /// SHA-512 pre-authorization transcript, only for SMB 3.1.1.
    preauth: Option<Preauth>,
    signing: Option<SigningKey>,
    healthy: bool,
    /// SESSION_SETUP flags of the established session (guest or null).
    session_flags: u16,
    /// Negotiated MaxReadSize, bounded by `MAX_READ`.
    max_read: u32,
    established: bool,
    /// The last TREE_CONNECT named a share that only accepts encrypted traffic.
    share_encryption_required: bool,
}
/// MS-SMB2 2.2.6 SESSION_SETUP response flags.
const SESSION_IS_GUEST: u16 = 1;
const SESSION_IS_NULL: u16 = 2;
const SESSION_ENCRYPT_DATA: u16 = 4;
const SHARE_ENCRYPT_DATA: u32 = 0x8000;
/// Largest READ issued: above 64 KiB SMB 2.1+ requires multi-credit requests.
const MAX_READ: u32 = 65536;
/// Largest accepted frame: one full READ plus its header and padding.
const MAX_FRAME: usize = MAX_READ as usize + 1024;
/// Unsolicited oplock/lease breaks skipped while waiting for one reply.
const MAX_UNSOLICITED: usize = 8;
/// Why a session could not be established. Mandatory SMB3 encryption is kept
/// apart from wire failures: such a server is unassessed, not unreachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConnectError {
    Wire(Error),
    EncryptionRequired,
}
impl From<Error> for ConnectError {
    fn from(error: Error) -> Self {
        Self::Wire(error)
    }
}
impl From<ConnectError> for Error {
    fn from(error: ConnectError) -> Self {
        match error {
            ConnectError::Wire(error) => error,
            ConnectError::EncryptionRequired => Error::InvalidResponse,
        }
    }
}
/// SMB 2.x signs with HMAC-SHA256 over the session key; SMB 3.x signs with
/// AES-128-CMAC over a key derived from it. Both produce a 16-byte signature.
#[derive(Clone)]
pub enum SigningKey {
    /// SMB 2.x HMAC-SHA256 session key. Kerberos sessions can negotiate a
    /// 32-byte aes256 GSS key; MS-SMB2 pads or truncates every HMAC-SHA256 and
    /// AES-128-CMAC signing key to 16 bytes, so the signer does the same.
    HmacSha256(Vec<u8>),
    AesCmac([u8; 16]),
}
impl SigningKey {
    fn zeroize(&mut self) {
        match self {
            Self::HmacSha256(key) => key.fill(0),
            Self::AesCmac(key) => key.fill(0),
        }
    }
    fn compute(self, packet: &[u8]) -> [u8; 16] {
        match self {
            Self::HmacSha256(key) => {
                let mut signing = [0u8; 16];
                let take = key.len().min(signing.len());
                signing[..take].copy_from_slice(&key[..take]);
                let signature = crate::digest::hmac_sha256(&signing, packet);
                signing.fill(0);
                signature[..16].try_into().unwrap()
            }
            Self::AesCmac(key) => crate::digest::aes_128_cmac(&key, packet),
        }
    }
}
/// Secret supplied to an SMB session. Hashes support pass-the-hash auditing
/// without ever materialising the account password.
pub enum SmbSecret<'a> {
    Password(&'a str),
    NtHash([u8; 16]),
}
pub struct SmbCredentials<'a> {
    pub username: &'a str,
    pub domain: &'a str,
    pub secret: SmbSecret<'a>,
}
/// Access the server advertised for one authenticated tree connect.
pub struct TreeInfo {
    pub share_type: u8,
    pub share_flags: u32,
    pub capabilities: u32,
    pub maximal_access: u32,
}
impl TreeInfo {
    pub fn type_label(&self) -> &'static str {
        match self.share_type {
            0x01 => "disk",
            0x02 => "pipe",
            0x03 => "print",
            _ => "unknown",
        }
    }
}
fn u16at(p: &[u8], n: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        p.get(n..n + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn u32at(p: &[u8], n: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        p.get(n..n + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn u64at(p: &[u8], n: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        p.get(n..n + 8)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
pub fn utf16(value: &str) -> Vec<u8> {
    value.encode_utf16().flat_map(u16::to_le_bytes).collect()
}
/// Build a NEGOTIATE request.
///
/// The fixed part is 36 bytes for every dialect: MS-SMB2 2.2.3 reinterprets the
/// 8-byte `ClientStartTime` field as the 3.1.1 negotiate-context fields, so the
/// dialect array always starts at offset 36. Keeping this in one place is what
/// prevents a later 3.1.1 addition from silently shifting the dialect list.
///
/// When `salt` is present the request also carries the two 3.1.1 negotiate
/// contexts: SHA-512 pre-authorization integrity with that salt, and
/// AES-128-CMAC as the only offered signing algorithm.
fn negotiate_request(dialects: &[u16], salt: Option<&[u8; 32]>) -> Result<Vec<u8>, Error> {
    let mut body = vec![0u8; 36];
    body[..2].copy_from_slice(&36u16.to_le_bytes());
    body[2..4].copy_from_slice(&(dialects.len() as u16).to_le_bytes());
    body[4..6].copy_from_slice(&3u16.to_le_bytes());
    body[12..28].copy_from_slice(&crate::auth_attempt::smb_client_guid()?);
    // MS-SMB2 2.2.3: NegotiateContextOffset/Count/Reserved2 live in the fixed
    // part, at the position pre-3.1.1 dialects call ClientStartTime.
    let context_offset = if salt.is_some() {
        // NegotiateContextOffset is absolute from the SMB2 header start and
        // 8-byte aligned after the dialect list (64 + 36 + 2 * dialects).
        let mut offset = 64 + 36 + 2 * dialects.len();
        while !offset.is_multiple_of(8) {
            offset += 1;
        }
        body[28..32].copy_from_slice(&(offset as u32).to_le_bytes());
        body[32..34].copy_from_slice(&2u16.to_le_bytes());
        offset
    } else {
        64
    };
    for dialect in dialects {
        body.extend(dialect.to_le_bytes());
    }
    if let Some(salt) = salt {
        body.resize(context_offset - 64, 0);
        // PREAUTH_INTEGRITY_CAPABILITIES: one hash algorithm, SHA-512, 32-byte salt.
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&38u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&32u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(salt);
        while !body.len().is_multiple_of(8) {
            body.push(0);
        }
        // SIGNING_CAPABILITIES (0x0008): one algorithm, AES-128-CMAC (0x0001).
        body.extend_from_slice(&8u16.to_le_bytes());
        body.extend_from_slice(&4u16.to_le_bytes());
        body.extend_from_slice(&0u32.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
        body.extend_from_slice(&1u16.to_le_bytes());
    }
    Ok(body)
}

/// Pre-authorization integrity transcript (MS-SMB2 3.2.5.3.1, as implemented by
/// Samba's `smb2cli_session_update_preauth`): a SHA-512 chain that starts at 64
/// zero bytes and absorbs `SHA512(previous_hash || message)`.
///
/// The message is the SMB2 header plus body exactly as it appears on the wire,
/// without the NetBIOS session-service length prefix. The final SESSION_SETUP
/// response is *not* absorbed: Samba only updates the chain for a response while
/// it is still `STATUS_MORE_PROCESSING_REQUIRED`.
struct Preauth {
    hash: [u8; 64],
    /// Cleared once the final SESSION_SETUP response arrives, so later traffic
    /// cannot accidentally extend a finished transcript.
    open: bool,
}
impl Preauth {
    fn new() -> Self {
        Self {
            hash: [0; 64],
            open: true,
        }
    }
    fn update(&mut self, message: &[u8]) {
        if !self.open {
            return;
        }
        let mut chain = Vec::with_capacity(64 + message.len());
        chain.extend_from_slice(&self.hash);
        chain.extend_from_slice(message);
        self.hash = crate::digest::sha512(&chain);
    }
}

fn sign(packet: &mut [u8], key: SigningKey) {
    packet[16] |= 8;
    packet[48..64].fill(0);
    let signature = key.compute(packet);
    packet[48..64].copy_from_slice(&signature);
}
fn validate(
    packet: &[u8],
    command: u16,
    id: u64,
    session: Option<u64>,
    tree: Option<u32>,
    key: Option<SigningKey>,
) -> Result<u32, Error> {
    if packet.len() < 64
        || &packet[..4] != b"\xfeSMB"
        || u16at(packet, 4)? != 64
        || u16at(packet, 12)? != command
        || u64at(packet, 24)? != id
        || u32at(packet, 16)? & !0x0000_000b != 0
        || packet[16] & 1 == 0
        || u32at(packet, 20)? != 0
        || session.is_some_and(|s| u64at(packet, 40).ok() != Some(s))
        || packet[16] & 2 == 0 && tree.is_some_and(|t| u32at(packet, 36).ok() != Some(t))
    {
        return Err(Error::InvalidResponse);
    }
    if let Some(key) = key {
        if packet[16] & 8 == 0 {
            return Err(Error::Crypto);
        }
        let mut copy = packet.to_vec();
        sign(&mut copy, key);
        let difference = copy[48..64]
            .iter()
            .zip(&packet[48..64])
            .fold(0u8, |n, (a, b)| n | (a ^ b));
        if difference != 0 {
            return Err(Error::Crypto);
        }
    }
    u32at(packet, 8)
}
// MS-SMB2 3.3.4.2 permits an unsigned interim STATUS_PENDING. It never
// contributes evidence: only the correlated signed final reply is consumed.
fn pending(
    packet: &[u8],
    command: u16,
    id: u64,
    session: u64,
    key: Option<SigningKey>,
) -> Result<u64, Error> {
    let signed = packet.get(16).is_some_and(|f| f & 8 != 0);
    if validate(
        packet,
        command,
        id,
        Some(session),
        None,
        if signed { key } else { None },
    )? != 0x103
        || packet[16] & 2 == 0
        || packet.len() != 73
        || u16at(packet, 64)? != 9
        || packet[66..68] != [0, 0]
        || u32at(packet, 68)? != 0
    {
        return Err(Error::InvalidResponse);
    }
    let asynchronous = u64at(packet, 32)?;
    if asynchronous == 0 {
        return Err(Error::InvalidResponse);
    }
    Ok(asynchronous)
}
/// Oplock and lease break notifications carry MessageId 0xFFFFFFFFFFFFFFFF
/// and never answer a request (MS-SMB2 3.2.5.19).
fn unsolicited_break(packet: &[u8]) -> bool {
    packet.len() >= 64 && packet[24..32] == [0xff; 8] && packet[12..14] == [18, 0]
}
fn completion_id(packet: &[u8], asynchronous: Option<u64>) -> Result<(), Error> {
    let flags = u32at(packet, 16)?;
    if flags & 2 != 0 {
        if asynchronous != Some(u64at(packet, 32)?) {
            return Err(Error::InvalidResponse);
        }
    } else if asynchronous.is_some() {
        return Err(Error::InvalidResponse);
    }
    if u32at(packet, 8)? == 0x103 {
        return Err(Error::InvalidResponse);
    }
    Ok(())
}
/// Anonymous NTLM AUTHENTICATE (MS-NLMP 3.1.5.1.2): LmChallengeResponse is
/// Z(1) and every other field is empty, so no session key exists.
fn anonymous_authenticate(type1: &[u8], challenge: &[u8]) -> Result<Vec<u8>, Error> {
    let start = challenge
        .windows(8)
        .position(|window| window == b"NTLMSSP\x00")
        .ok_or(Error::InvalidResponse)?;
    if u32at(challenge, start + 8)? != 2 {
        return Err(Error::InvalidResponse);
    }
    let mut message = vec![0u8; 73];
    message[..8].copy_from_slice(b"NTLMSSP\x00");
    message[8..12].copy_from_slice(&3u32.to_le_bytes());
    for slot in (12..60).step_by(8) {
        message[slot + 4..slot + 8].copy_from_slice(&73u32.to_le_bytes());
    }
    message[12..16].copy_from_slice(&[1, 0, 1, 0]);
    message[16..20].copy_from_slice(&72u32.to_le_bytes());
    // UNICODE | REQUEST_TARGET | NTLM | ANONYMOUS | ALWAYS_SIGN |
    // EXTENDED_SESSIONSECURITY | VERSION | 128 | 56; never KEY_EXCH.
    message[60..64].copy_from_slice(&0xA208_8A05u32.to_le_bytes());
    message[64..72].copy_from_slice(type1.get(32..40).ok_or(Error::InvalidResponse)?);
    Ok(message)
}
fn setup(token: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 24];
    b[..2].copy_from_slice(&25u16.to_le_bytes());
    b[3] = 2;
    b[12..14].copy_from_slice(&88u16.to_le_bytes());
    b[14..16].copy_from_slice(&(token.len() as u16).to_le_bytes());
    b.extend(token);
    b
}
/// Packet-signing algorithm chosen by the server in a 3.1.1 negotiation.
#[derive(Clone, Copy, PartialEq, Eq)]
enum SigningAlgorithm {
    AesCmac,
    HmacSha256,
}
impl SigningAlgorithm {
    /// Validate the negotiate contexts and return the agreed signing algorithm.
    ///
    /// SHA-512 pre-authorization integrity is mandatory: without it the session
    /// key derivation has no agreed input. A missing SIGNING_CAPABILITIES
    /// context means HMAC-SHA256, the protocol default (MS-SMB2 3.2.5.3.1).
    fn from_negotiate(packet: &[u8]) -> Result<Self, Error> {
        if u16at(packet, 64)? != 65 || u16at(packet, 68)? != 0x0311 {
            return Err(Error::InvalidResponse);
        }
        let security_end = {
            let offset = usize::from(u16at(packet, 120)?);
            let size = usize::from(u16at(packet, 122)?);
            if size == 0 { 128 } else { offset + size }
        };
        let count = usize::from(u16at(packet, 70)?);
        let mut at = u32at(packet, 124)? as usize;
        let first = security_end.max(128);
        if !(1..=8).contains(&count) || at < first || !at.is_multiple_of(8) {
            return Err(Error::InvalidResponse);
        }
        if packet
            .get(first..at)
            .ok_or(Error::InvalidResponse)?
            .iter()
            .any(|b| *b != 0)
        {
            return Err(Error::InvalidResponse);
        }
        let mut preauth = false;
        let mut signing = None;
        for index in 0..count {
            let kind = u16at(packet, at)?;
            let size = usize::from(u16at(packet, at + 2)?);
            if u32at(packet, at + 4)? != 0 {
                return Err(Error::InvalidResponse);
            }
            at += 8;
            let data = packet.get(at..at + size).ok_or(Error::InvalidResponse)?;
            match kind {
                1 => {
                    if preauth {
                        return Err(Error::InvalidResponse);
                    }
                    let hashes = usize::from(u16at(data, 0)?);
                    let salt = usize::from(u16at(data, 2)?);
                    if hashes != 1 || data.len() != 6 + salt || u16at(data, 4)? != 1 {
                        return Err(Error::InvalidResponse);
                    }
                    preauth = true;
                }
                8 => {
                    if signing.is_some() || u16at(data, 0)? != 1 || data.len() != 4 {
                        return Err(Error::InvalidResponse);
                    }
                    signing = Some(match u16at(data, 2)? {
                        1 => SigningAlgorithm::AesCmac,
                        0 => SigningAlgorithm::HmacSha256,
                        _ => return Err(Error::InvalidResponse),
                    });
                }
                _ => return Err(Error::InvalidResponse),
            }
            at += size;
            if index + 1 < count {
                let aligned = (at + 7) & !7;
                if packet
                    .get(at..aligned)
                    .ok_or(Error::InvalidResponse)?
                    .iter()
                    .any(|b| *b != 0)
                {
                    return Err(Error::InvalidResponse);
                }
                at = aligned;
            }
        }
        if !preauth || at > packet.len() || packet.len() - at >= 8 {
            return Err(Error::InvalidResponse);
        }
        // The last context may be padded, but only with zero bytes.
        if packet[at..].iter().any(|b| *b != 0) {
            return Err(Error::InvalidResponse);
        }
        Ok(signing.unwrap_or(SigningAlgorithm::HmacSha256))
    }
}

impl Smb<'_> {
    /// Negotiated SMB dialect, recorded with the scan result.
    pub fn dialect(&self) -> u16 {
        self.dialect
    }
    /// True when the server mapped the session to its guest account.
    pub fn is_guest(&self) -> bool {
        self.session_flags & SESSION_IS_GUEST != 0
    }
    /// True for a null (anonymous) session.
    pub fn is_anonymous(&self) -> bool {
        self.session_flags & SESSION_IS_NULL != 0
    }
    /// Largest READ length this session issues.
    pub fn max_read(&self) -> u32 {
        self.max_read
    }
    /// True when the last TREE_CONNECT was refused because the share requires
    /// SMB3 encryption, which this transport does not implement.
    pub fn share_requires_encryption(&self) -> bool {
        self.share_encryption_required
    }

    /// Derive the signing key once authentication has produced a session key.
    ///
    /// SMB 3.1.1 derives it from the session key and the pre-authorization
    /// transcript: `KDF(SessionKey, "SMBSigningKey\0", PreAuthHash, 128)` with
    /// SP800-108 counter mode over HMAC-SHA256, as Samba does in
    /// `smb2cli_session_set_session_key` /
    /// `samba_gnutls_sp800_108_derive_key(..., GNUTLS_MAC_SHA256, ...)`.
    /// Older dialects sign with the session key directly.
    fn signing_key(&self, session_key: &[u8]) -> Result<SigningKey, Error> {
        if self.dialect != 0x0311 {
            return Ok(SigningKey::HmacSha256(session_key.to_vec()));
        }
        let preauth = self.preauth.as_ref().ok_or(Error::InvalidResponse)?;
        let derived = crate::digest::sp800_108_hmac_sha256(
            session_key,
            b"SMBSigningKey\0",
            &preauth.hash,
            16,
        );
        let key: [u8; 16] = derived.as_slice().try_into().map_err(|_| Error::Crypto)?;
        Ok(match self.signing_algorithm {
            Some(SigningAlgorithm::HmacSha256) => SigningKey::HmacSha256(key.to_vec()),
            _ => SigningKey::AesCmac(key),
        })
    }
}
impl<'a> Smb<'a> {
    pub fn connect(
        endpoint: Endpoint<'_>,
        audit: &AuditConfig,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        if audit.usernames.len() != 1 || audit.passwords.len() != 1 {
            return Err(Error::InvalidResponse);
        }
        let credentials = SmbCredentials {
            username: &audit.usernames[0],
            domain: &audit.domain,
            secret: SmbSecret::Password(&audit.passwords[0]),
        };
        Self::connect_with(endpoint, &credentials, deadline, active)
    }
    pub fn connect_with(
        endpoint: Endpoint<'_>,
        credentials: &SmbCredentials<'_>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        Self::handshake(endpoint, credentials, deadline, active).map_err(Error::from)
    }
    /// `connect_with` that reports mandatory SMB3 encryption distinctly.
    /// An empty username with an empty password requests a null session.
    pub fn try_connect_with(
        endpoint: Endpoint<'_>,
        credentials: &SmbCredentials<'_>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, ConnectError> {
        Self::handshake(endpoint, credentials, deadline, active)
    }

    fn handshake(
        endpoint: Endpoint<'_>,
        credentials: &SmbCredentials<'_>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, ConnectError> {
        let anonymous = credentials.username.is_empty()
            && matches!(credentials.secret, SmbSecret::Password(""));
        if (credentials.username.is_empty() && !anonymous)
            || credentials.username.len() > 256
            || credentials.domain.len() > 256
            || matches!(credentials.secret, SmbSecret::Password(password) if password.len() > 4096)
        {
            return Err(Error::InvalidResponse.into());
        }
        let mut smb = Self::session_start(endpoint, deadline, active)?;
        let type1 = crate::auth_attempt::ntlm_type1();
        let challenge = smb.exchange(1, &setup(&type1))?;
        if u32at(&challenge, 8)? != 0xc0000016 || u16at(&challenge, 64)? != 9 {
            return Err(Error::InvalidResponse.into());
        }
        smb.session = u64at(&challenge, 40)?;
        if smb.session == 0 {
            return Err(Error::InvalidResponse.into());
        }
        let offset = u16at(&challenge, 68)? as usize;
        let count = u16at(&challenge, 70)? as usize;
        if offset < 72 || count > 8192 {
            return Err(Error::InvalidResponse.into());
        }
        let token = challenge
            .get(offset..offset + count)
            .ok_or(Error::InvalidResponse)?;
        let (type3, key) = match &credentials.secret {
            _ if anonymous => (anonymous_authenticate(&type1, token)?, [0; 16]),
            SmbSecret::Password(password) => crate::auth_attempt::smb_ntlm_authenticate(
                credentials.username,
                password,
                credentials.domain,
                &type1,
                token,
            )?,
            SmbSecret::NtHash(hash) => crate::auth_attempt::smb_ntlm_authenticate_with_hash(
                credentials.username,
                hash,
                credentials.domain,
                &type1,
                token,
            )?,
        };
        // The successful setup response is the first message protected by the
        // signing key; SESSION_SETUP requests themselves are never signed.
        // Derive the key only after the final request has entered the
        // pre-authorization transcript.
        let response = smb.exchange(1, &setup(&type3))?;
        validate(&response, 1, 2, Some(smb.session), None, None)?;
        if u32at(&response, 8)? != 0 || u16at(&response, 64)? != 9 {
            return Err(Error::InvalidResponse.into());
        }
        let flags = u16at(&response, 66)?;
        if flags & SESSION_ENCRYPT_DATA != 0 {
            return Err(ConnectError::EncryptionRequired);
        }
        smb.session_flags = flags & (SESSION_IS_GUEST | SESSION_IS_NULL);
        if anonymous {
            smb.session_flags |= SESSION_IS_NULL;
        }
        // Guest and null sessions have no usable session key (MS-SMB2
        // 3.3.5.5.3): the server neither signs nor verifies, so their results
        // are unsigned and tagged as such by the caller.
        if smb.session_flags == 0 {
            let signing = smb.signing_key(&key)?;
            validate(
                &response,
                1,
                2,
                Some(smb.session),
                None,
                Some(signing.clone()),
            )?;
            smb.signing = Some(signing);
        }
        smb.established = true;
        Ok(smb)
    }

    /// Authenticate an SMB2 session with Kerberos through SPNEGO.
    ///
    /// The context owns the AP-REQ, so it is consumed per connection: a scan
    /// that opens an enumeration and a traversal session builds one context
    /// for each. No NTLM token is ever offered, so a server that refuses
    /// Kerberos fails the session instead of falling back.
    pub fn connect_kerberos(
        endpoint: Endpoint<'_>,
        context: &mut crate::kerberos::Context,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, ConnectError> {
        let mut smb = Self::session_start(endpoint, deadline, active)?;
        let initial = context.initial_token();
        let setup_id = smb.next;
        let response = smb.exchange(1, &setup(&initial))?;
        let status = u32at(&response, 8)?;
        if !matches!(status, 0 | 0xc0000016) {
            return Err(Error::InvalidResponse.into());
        }
        smb.session = u64at(&response, 40)?;
        if smb.session == 0 {
            return Err(Error::InvalidResponse.into());
        }
        let offset = u16at(&response, 68)? as usize;
        let count = u16at(&response, 70)? as usize;
        if offset < 72 || count > 8192 {
            return Err(Error::InvalidResponse.into());
        }
        let token = response
            .get(offset..offset + count)
            .ok_or(Error::InvalidResponse)?
            .to_vec();
        // Kerberos always answers with an AP-REP: it is the only proof that the
        // peer holds the service key. Without it the session is not usable.
        if token.is_empty() {
            return Err(Error::InvalidResponse.into());
        }
        context.accept(&token).map_err(|_| Error::InvalidResponse)?;
        let (response_id, response) = if status == 0xc0000016 {
            let response_id = smb.next;
            let response = smb.exchange(1, &setup(&context.completion_token()))?;
            if u32at(&response, 8)? != 0 {
                return Err(Error::InvalidResponse.into());
            }
            (response_id, response)
        } else {
            (setup_id, response)
        };
        let signing = smb.signing_key(context.signing_key())?;
        // A response that completes authentication is authenticated by the
        // AP-REP this client just verified. SMB 3.1.1 additionally requires the
        // reply to be signed with the derived key, so a TLS-less session cannot
        // be authenticated by an unauthenticated packet; older dialects may
        // answer unsigned because the session key is not yet in use.
        if response[16] & 8 != 0 || smb.dialect == 0x0311 {
            validate(
                &response,
                1,
                response_id,
                Some(smb.session),
                None,
                Some(signing.clone()),
            )?;
        }
        let flags = u16at(&response, 66)?;
        if flags & SESSION_ENCRYPT_DATA != 0 {
            return Err(ConnectError::EncryptionRequired);
        }
        if u16at(&response, 64)? != 9 || flags & (SESSION_IS_GUEST | SESSION_IS_NULL) != 0 {
            return Err(Error::InvalidResponse.into());
        }
        smb.signing = Some(signing);
        smb.established = true;
        Ok(smb)
    }

    /// Connection setup shared by both authentication mechanisms: endpoint
    /// validation, transport handshake and dialect negotiation.
    fn session_start(
        endpoint: Endpoint<'_>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        if endpoint.host.is_empty()
            || endpoint.host.len() > 253
            || endpoint
                .host
                .chars()
                .any(|c| c.is_control() || matches!(c, '\\' | '/'))
            || endpoint.tls
            || !endpoint.is_unicast()
        {
            return Err(Error::InvalidResponse);
        }
        // SMB 3.0/3.0.2 are deliberately not offered: those dialects carry no
        // on-wire signing-algorithm agreement and real servers disagree
        // (Windows verifies AES-128-CMAC, Samba 4.25 signs the session-setup
        // reply with CMAC and then verifies later messages with HMAC-SHA256).
        //
        // SMB 3.1.1 is offered because the signing algorithm and the
        // pre-authorization integrity algorithm are negotiated explicitly. The
        // dialect list is ordered highest-first, as Windows does.
        let wire = Session::connect(endpoint, deadline, active)?;
        let mut smb = Self {
            wire,
            next: 0,
            session: 0,
            tree: 0,
            dialect: 0,
            signing_algorithm: None,
            preauth: None,
            signing: None,
            healthy: true,
            session_flags: 0,
            max_read: 0,
            established: false,
            share_encryption_required: false,
        };
        if endpoint.address.port() == 139 {
            // NetBIOS session service: request the *SMBSERVER name first.
            let mut request = vec![0x81, 0, 0, 68];
            for (name, suffix) in [("*SMBSERVER", 0x20), ("CUMO", 0)] {
                let mut name = name.as_bytes().to_vec();
                name.resize(15, b' ');
                name.push(suffix);
                request.push(32);
                for b in name {
                    request.extend([0x41 + (b >> 4), 0x41 + (b & 15)]);
                }
                request.push(0);
            }
            smb.wire.send(&request)?;
            if smb.wire.exact(4)? != [0x82, 0, 0, 0] {
                return Err(Error::InvalidResponse);
            }
        }
        const DIALECTS: [u16; 3] = [0x0311, 0x0210, 0x0202];
        // A 3.1.1 client must attach the negotiate contexts; a server that picks
        // an older dialect simply ignores them.
        let mut salt = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| std::io::Read::read_exact(&mut file, &mut salt))
            .map_err(|_| Error::Crypto)?;
        let body = negotiate_request(&DIALECTS, Some(&salt))?;
        // The transcript must absorb the NEGOTIATE request and response before
        // the server's chosen dialect is known, so start the chain optimistically
        // and drop it if the server answers with a pre-3.1.1 dialect.
        smb.preauth = Some(Preauth::new());
        let response = smb.exchange(0, &body)?;
        // A 3.1.1 server answers with the 8-byte NegotiateContext fields where
        // 2.x has Reserved, so only the fields shared by both are read here.
        let dialect = u16at(&response, 68)?;
        if response.len() < 128
            || u32at(&response, 8)? != 0
            || u16at(&response, 64)? != 65
            || !DIALECTS.contains(&dialect)
            || u16at(&response, 66)? & 1 == 0
            || u32at(&response, 92)? < 8192
        {
            return Err(Error::InvalidResponse);
        }
        if dialect == 0x0311 {
            smb.signing_algorithm = Some(SigningAlgorithm::from_negotiate(&response)?);
        } else {
            smb.preauth = None;
        }
        smb.dialect = dialect;
        smb.max_read = u32at(&response, 96)?.min(MAX_READ);
        Ok(smb)
    }

    pub fn exchange(&mut self, command: u16, body: &[u8]) -> Result<Vec<u8>, Error> {
        if !self.healthy {
            return Err(Error::InvalidResponse);
        }
        let id = self.next;
        self.next += 1;
        let mut packet = vec![0; 64];
        packet[..4].copy_from_slice(b"\xfeSMB");
        packet[4..6].copy_from_slice(&64u16.to_le_bytes());
        packet[12..14].copy_from_slice(&command.to_le_bytes());
        packet[14..16].copy_from_slice(&1u16.to_le_bytes());
        packet[24..32].copy_from_slice(&id.to_le_bytes());
        packet[36..40].copy_from_slice(&self.tree.to_le_bytes());
        packet[40..48].copy_from_slice(&self.session.to_le_bytes());
        packet.extend(body);
        if let Some(key) = self.signing.clone() {
            sign(&mut packet, key)
        }
        // The pre-authorization transcript absorbs the request exactly as sent.
        if let Some(preauth) = &mut self.preauth {
            preauth.update(&packet);
        }
        let result = (|| {
            let mut frame = (packet.len() as u32).to_be_bytes().to_vec();
            frame.extend(packet);
            self.wire.send(&frame)?;
            let mut response = self.receive()?;
            if let Some(preauth) = &mut self.preauth {
                // Samba only extends the chain with a SESSION_SETUP response that
                // is still MORE_PROCESSING_REQUIRED; the final reply is excluded.
                if command == 0 || (command == 1 && u32at(&response, 8)? == 0xc0000016) {
                    preauth.update(&response);
                } else if command == 1 {
                    preauth.open = false;
                }
            }
            let asynchronous = if u32at(&response, 8)? == 0x103 {
                let value = pending(&response, command, id, self.session, self.signing.clone())?;
                response = self.receive()?;
                Some(value)
            } else {
                None
            };
            completion_id(&response, asynchronous)?;
            validate(
                &response,
                command,
                id,
                (self.session != 0).then_some(self.session),
                (self.tree != 0).then_some(self.tree),
                self.signing.clone(),
            )?;
            Ok(response)
        })();
        if result.is_err() {
            self.healthy = false
        }
        result
    }
    fn receive(&mut self) -> Result<Vec<u8>, Error> {
        for _ in 0..=MAX_UNSOLICITED {
            let frame = self.wire.exact(4)?;
            let length = u32::from_be_bytes(frame.try_into().unwrap()) as usize;
            if !(64..=MAX_FRAME).contains(&length) {
                return Err(Error::ByteLimit);
            }
            let packet = self.wire.exact(length)?;
            if !unsolicited_break(&packet) {
                return Ok(packet);
            }
        }
        Err(Error::InvalidResponse)
    }
    pub fn tree_connect(&mut self, host: &str, share: &str) -> Result<(), Error> {
        self.tree_connect_info(host, share).map(|_| ())
    }

    /// Tree connect that also returns the server's advertised share type,
    /// flags and maximal access mask for the authenticated account.
    pub fn tree_connect_info(&mut self, host: &str, share: &str) -> Result<TreeInfo, Error> {
        let path = utf16(&format!("\\\\{host}\\{share}"));
        let mut body = vec![9, 0, 0, 0, 72, 0];
        body.extend_from_slice(&(path.len() as u16).to_le_bytes());
        body.extend(path);
        self.share_encryption_required = false;
        let response = self.exchange(3, &body)?;
        if u32at(&response, 8)? != 0 || u16at(&response, 64)? != 16 {
            return Err(Error::InvalidResponse);
        }
        if u32at(&response, 68)? & SHARE_ENCRYPT_DATA != 0 {
            self.share_encryption_required = true;
            return Err(Error::InvalidResponse);
        }
        self.tree = u32at(&response, 36)?;
        if self.tree == 0 {
            return Err(Error::InvalidResponse);
        }
        let info = TreeInfo {
            share_type: *response.get(66).ok_or(Error::InvalidResponse)?,
            share_flags: u32at(&response, 68)?,
            capabilities: u32at(&response, 72)?,
            maximal_access: u32at(&response, 76)?,
        };
        Ok(info)
    }
    pub fn open(&mut self, path: &str, directory: bool) -> Result<[u8; 16], Error> {
        let desired = if directory { 0x81u32 } else { 0x0012_0083u32 };
        self.create(path, directory, desired)
    }
    fn create(
        &mut self,
        path: &str,
        directory: bool,
        desired_access: u32,
    ) -> Result<[u8; 16], Error> {
        let name = utf16(path);
        let mut body = vec![0; 56];
        body[..2].copy_from_slice(&57u16.to_le_bytes());
        body[4..8].copy_from_slice(&2u32.to_le_bytes());
        body[24..28].copy_from_slice(&desired_access.to_le_bytes());
        body[32..36].copy_from_slice(&7u32.to_le_bytes());
        body[36..40].copy_from_slice(&1u32.to_le_bytes());
        body[40..44]
            .copy_from_slice(&(if directory { 0x0020_0001u32 } else { 0x0040u32 }).to_le_bytes());
        body[44..46].copy_from_slice(&120u16.to_le_bytes());
        body[46..48].copy_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend(name);
        if body.len() == 56 {
            body.push(0)
        }
        let response = self.exchange(5, &body)?;
        if u32at(&response, 8)? != 0 || u16at(&response, 64)? != 89 {
            return Err(Error::InvalidResponse);
        }
        Ok(response
            .get(128..144)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap())
    }
    /// Open a directory with the access needed to read its security descriptor.
    pub fn open_for_security(&mut self, path: &str) -> Result<[u8; 16], Error> {
        // FILE_READ_ATTRIBUTES | READ_CONTROL: no data access is requested.
        self.create(path, true, 0x0002_0080)
    }
    /// Read the security descriptor of an open object.
    ///
    /// `additional` is an OWNER|GROUP|DACL mask (0x7). A server that denies
    /// `READ_CONTROL` returns a non-zero status; the caller must treat that as
    /// unassessed rather than as an absence of access.
    pub fn query_security(&mut self, file: [u8; 16]) -> Result<Vec<u8>, Error> {
        let mut body = vec![0u8; 40];
        body[..2].copy_from_slice(&41u16.to_le_bytes());
        body[2] = 3; // SMB2_O_INFO_SECURITY
        body[3] = 0; // FileSecurityInformation
        body[4..8].copy_from_slice(&8192u32.to_le_bytes());
        body[8..10].copy_from_slice(&104u16.to_le_bytes());
        body[12..16].copy_from_slice(&0u32.to_le_bytes());
        // OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION
        body[16..20].copy_from_slice(&0x7u32.to_le_bytes());
        body[24..40].copy_from_slice(&file);
        let response = self.exchange(16, &body)?;
        if u32at(&response, 8)? != 0 || u16at(&response, 64)? != 9 {
            return Err(Error::InvalidResponse);
        }
        let offset = u16::from_le_bytes(
            response
                .get(66..68)
                .ok_or(Error::InvalidResponse)?
                .try_into()
                .unwrap(),
        ) as usize;
        let size = u32at(&response, 68)? as usize;
        if offset < 72 || size == 0 || size > 8192 {
            return Err(Error::InvalidResponse);
        }
        Ok(response
            .get(offset..offset + size)
            .ok_or(Error::InvalidResponse)?
            .to_vec())
    }
    /// Open a file for read-only data access and return its identifier and size.
    pub fn open_read(&mut self, path: &str) -> Result<([u8; 16], u64), Error> {
        let name = utf16(path);
        let mut body = vec![0; 56];
        body[..2].copy_from_slice(&57u16.to_le_bytes());
        body[4..8].copy_from_slice(&2u32.to_le_bytes());
        // FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL | SYNCHRONIZE
        body[24..28].copy_from_slice(&0x0012_0081u32.to_le_bytes());
        body[32..36].copy_from_slice(&7u32.to_le_bytes());
        body[36..40].copy_from_slice(&1u32.to_le_bytes());
        body[40..44].copy_from_slice(&0x40u32.to_le_bytes());
        body[44..46].copy_from_slice(&120u16.to_le_bytes());
        body[46..48].copy_from_slice(&(name.len() as u16).to_le_bytes());
        body.extend(name);
        let response = self.exchange(5, &body)?;
        if u32at(&response, 8)? != 0 || u16at(&response, 64)? != 89 {
            return Err(Error::InvalidResponse);
        }
        let file = response
            .get(128..144)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap();
        Ok((file, u64at(&response, 112)?))
    }
    /// Bounded read-only data transfer. Each call is capped at the negotiated
    /// `max_read` and callers must stay within their own byte budget.
    pub fn read_file(
        &mut self,
        file: [u8; 16],
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, Error> {
        if length == 0 || length > self.max_read {
            return Err(Error::ByteLimit);
        }
        let mut body = vec![0u8; 49];
        body[..2].copy_from_slice(&49u16.to_le_bytes());
        body[4..8].copy_from_slice(&length.to_le_bytes());
        body[8..16].copy_from_slice(&offset.to_le_bytes());
        body[16..32].copy_from_slice(&file);
        let response = self.exchange(8, &body)?;
        let status = u32at(&response, 8)?;
        if status == 0x8000_0006 {
            return Ok(Vec::new());
        }
        if status != 0 || u16at(&response, 64)? != 17 {
            return Err(Error::InvalidResponse);
        }
        let data_offset = *response.get(66).ok_or(Error::InvalidResponse)? as usize;
        let data_length = u32at(&response, 68)? as usize;
        if data_offset < 80 || data_length > length as usize {
            return Err(Error::InvalidResponse);
        }
        Ok(response
            .get(data_offset..data_offset + data_length)
            .ok_or(Error::InvalidResponse)?
            .to_vec())
    }
    pub fn close(&mut self, file: [u8; 16]) {
        let mut body = vec![24, 0, 0, 0, 0, 0, 0, 0];
        body.extend(file);
        let _ = self.exchange(6, &body);
    }
    pub fn disconnect(&mut self) {
        if self.tree != 0 {
            let _ = self.exchange(4, &[4, 0, 0, 0]);
            self.tree = 0;
        }
    }
    /// Top up the transport budget for a caller-bounded content read.
    pub fn reserve(&mut self, bytes: usize, ceiling: usize) -> Result<(), Error> {
        self.wire.reserve(bytes, ceiling)
    }
    /// True while no exchange has desynchronized the session.
    pub fn is_healthy(&self) -> bool {
        self.healthy
    }
    pub fn logout(&mut self) {
        self.disconnect();
        if self.established {
            self.established = false;
            let _ = self.exchange(2, &[4, 0, 0, 0]);
            if let Some(key) = &mut self.signing {
                key.zeroize();
            }
            self.signing = None;
        }
    }
    pub fn list(&mut self, file: [u8; 16]) -> Result<Vec<String>, Error> {
        let mut body = vec![33, 0, 1, 1, 0, 0, 0, 0];
        body.extend(file);
        body.extend([96, 0, 2, 0]);
        body.extend(8192u32.to_le_bytes());
        body.extend([b'*', 0]);
        let response = self.exchange(14, &body)?;
        let status = u32at(&response, 8)?;
        if status == 0x80000006 {
            return Ok(vec![]);
        }
        if status != 0 || u16at(&response, 64)? != 9 {
            return Err(Error::InvalidResponse);
        }
        let offset = u16at(&response, 66)? as usize;
        let size = u32at(&response, 68)? as usize;
        if offset < 72 || size > 8192 {
            return Err(Error::InvalidResponse);
        }
        directory_entries(
            response
                .get(offset..offset + size)
                .ok_or(Error::InvalidResponse)?,
        )
    }
    /// One bounded QUERY_DIRECTORY page with name, size, attributes and mtime.
    /// `restart` must be set on the first call for a handle and cleared for every
    /// continuation page; re-requesting with the restart flag repeats page one.
    pub fn query_directory(
        &mut self,
        file: [u8; 16],
        restart: bool,
    ) -> Result<Vec<DirEntry>, Error> {
        let mut body = vec![33, 0, 1, u8::from(restart), 0, 0, 0, 0];
        body.extend(file);
        body.extend([96, 0, 2, 0]);
        body.extend(8192u32.to_le_bytes());
        body.extend([b'*', 0]);
        let response = self.exchange(14, &body)?;
        let status = u32at(&response, 8)?;
        if status == 0x80000006 {
            return Ok(vec![]);
        }
        if status != 0 || u16at(&response, 64)? != 9 {
            return Err(Error::InvalidResponse);
        }
        let offset = u16at(&response, 66)? as usize;
        let size = u32at(&response, 68)? as usize;
        if offset < 72 || size > 8192 {
            return Err(Error::InvalidResponse);
        }
        directory_records(
            response
                .get(offset..offset + size)
                .ok_or(Error::InvalidResponse)?,
        )
    }
    pub fn pipe_transceive(&mut self, file: [u8; 16], request: &[u8]) -> Result<Vec<u8>, Error> {
        let mut b = vec![0; 56];
        b[..2].copy_from_slice(&57u16.to_le_bytes());
        b[4..8].copy_from_slice(&0x0011_c017u32.to_le_bytes());
        b[8..24].copy_from_slice(&file);
        b[24..28].copy_from_slice(&120u32.to_le_bytes());
        b[28..32].copy_from_slice(&(request.len() as u32).to_le_bytes());
        b[44..48].copy_from_slice(&8192u32.to_le_bytes());
        b[48..52].copy_from_slice(&1u32.to_le_bytes());
        b.extend(request);
        let response = self.exchange(11, &b)?;
        if ![0, 0x8000_0005].contains(&u32at(&response, 8)?)
            || u16at(&response, 64)? != 49
            || u32at(&response, 68)? != 0x0011c017
            || response.get(72..88) != Some(file.as_slice())
        {
            return Err(Error::InvalidResponse);
        }
        let offset = u32at(&response, 96)? as usize;
        let size = u32at(&response, 100)? as usize;
        if offset < 112 || size > 8192 {
            return Err(Error::InvalidResponse);
        }
        Ok(response
            .get(offset..offset + size)
            .ok_or(Error::InvalidResponse)?
            .to_vec())
    }
    /// Continue a canonical named-pipe response within the existing session budget.
    pub fn pipe_read(&mut self, file: [u8; 16], maximum: usize) -> Result<Vec<u8>, Error> {
        if maximum == 0 || maximum > 8192 {
            return Err(Error::ByteLimit);
        }
        let mut body = vec![0; 49];
        body[..2].copy_from_slice(&49u16.to_le_bytes());
        body[4..8].copy_from_slice(&(maximum as u32).to_le_bytes());
        body[16..32].copy_from_slice(&file);
        let response = self.exchange(8, &body)?;
        if ![0, 0x8000_0005].contains(&u32at(&response, 8)?)
            || u16at(&response, 64)? != 17
            || response.get(67) != Some(&0)
        {
            return Err(Error::InvalidResponse);
        }
        let offset = *response.get(66).ok_or(Error::InvalidResponse)? as usize;
        let size = u32at(&response, 68)? as usize;
        if offset < 80 || size == 0 || size > maximum {
            return Err(Error::InvalidResponse);
        }
        Ok(response
            .get(offset..offset + size)
            .ok_or(Error::InvalidResponse)?
            .to_vec())
    }
}
impl Drop for Smb<'_> {
    fn drop(&mut self) {
        self.logout();
        if let Some(key) = &mut self.signing {
            key.zeroize()
        }
    }
}
pub struct DirEntry {
    pub name: String,
    pub size: u64,
    pub attributes: u32,
    pub last_write: u64,
}
/// FILE_DIRECTORY_INFORMATION records from a QUERY_DIRECTORY reply.
pub fn directory_records(mut bytes: &[u8]) -> Result<Vec<DirEntry>, Error> {
    // A server may return more records than requested in one bounded response.
    // The response size already caps the work, so drain what arrived instead of
    // discarding a valid page; the guard only bounds a pathological layout.
    let mut result = vec![];
    let guard = bytes.len() / 64 + 2;
    for _ in 0..guard {
        if bytes.len() < 64 {
            return Err(Error::InvalidResponse);
        }
        let next = u32at(bytes, 0)? as usize;
        let length = u32at(bytes, 60)? as usize;
        if length > 1024
            || !length.is_multiple_of(2)
            || next != 0 && (next < 64 + length || !next.is_multiple_of(8))
        {
            return Err(Error::InvalidResponse);
        }
        let name = decode_utf16(bytes.get(64..64 + length).ok_or(Error::InvalidResponse)?)?;
        if name != "." && name != ".." {
            result.push(DirEntry {
                name,
                size: u64at(bytes, 40)?,
                attributes: u32at(bytes, 56)?,
                last_write: u64at(bytes, 24)?,
            });
        }
        if next == 0 {
            return Ok(result);
        }
        bytes = bytes.get(next..).ok_or(Error::InvalidResponse)?;
    }
    Err(Error::InvalidResponse)
}
pub fn directory_entries(mut bytes: &[u8]) -> Result<Vec<String>, Error> {
    let mut result = vec![];
    let guard = bytes.len() / 64 + 2;
    for _ in 0..guard {
        if bytes.len() < 64 {
            return Err(Error::InvalidResponse);
        }
        let next = u32at(bytes, 0)? as usize;
        let length = u32at(bytes, 60)? as usize;
        if length > 1024
            || !length.is_multiple_of(2)
            || next != 0 && (next < 64 + length || !next.is_multiple_of(8))
        {
            return Err(Error::InvalidResponse);
        }
        let name = decode_utf16(bytes.get(64..64 + length).ok_or(Error::InvalidResponse)?)?;
        if name != "." && name != ".." {
            result.push(format!(
                "{} | bytes={} | attributes=0x{:08x}",
                name,
                u64at(bytes, 40)?,
                u32at(bytes, 56)?
            ));
        }
        if next == 0 {
            return Ok(result);
        }
        bytes = bytes.get(next..).ok_or(Error::InvalidResponse)?;
    }
    Err(Error::InvalidResponse)
}
pub fn decode_utf16(bytes: &[u8]) -> Result<String, Error> {
    if !bytes.len().is_multiple_of(2) {
        return Err(Error::InvalidResponse);
    }
    let value = String::from_utf16(
        &bytes
            .chunks_exact(2)
            .map(|p| u16::from_le_bytes([p[0], p[1]]))
            .collect::<Vec<_>>(),
    )
    .map_err(|_| Error::InvalidResponse)?;
    if value.chars().any(char::is_control) || value.len() > 400 {
        return Err(Error::InvalidResponse);
    }
    Ok(value)
}
#[cfg(test)]
#[path = "kerberos_smb_tests.rs"]
mod kerberos_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn smb311_signing_key_binds_the_preauth_hash() {
        // MS-SMB2 3.2.5.3.1 / Samba `smb2cli_session_set_session_key`:
        // SigningKey = KDF(SessionKey, "SMBSigningKey\0", PreAuthHash, 128) with
        // SP800-108 counter mode over HMAC-SHA256, not CMAC.
        let session_key = [0x5au8; 16];
        let first = [0u8; 64];
        let mut second = [0u8; 64];
        second[0] = 1;
        let kdf = |context: &[u8]| {
            crate::digest::sp800_108_hmac_sha256(&session_key, b"SMBSigningKey\0", context, 16)
        };
        let key_a: [u8; 16] = kdf(&first).as_slice().try_into().unwrap();
        let key_b: [u8; 16] = kdf(&second).as_slice().try_into().unwrap();
        // Independently computed with Python hmac/hashlib from the Samba
        // derivation: HMAC-SHA256(SessionKey, 1 || "SMBSigningKey\0" || 0x00 ||
        // PreAuthHash || 128) for SessionKey = 0x5a*16 and PreAuthHash = 0..63.
        assert_eq!(
            crate::digest::sp800_108_hmac_sha256(
                &session_key,
                b"SMBSigningKey\0",
                &(0..64).collect::<Vec<u8>>(),
                16
            ),
            hex_bytes("c892734faa099bad7746a1fc86184d30")
        );
        assert_ne!(
            key_a, key_b,
            "a different pre-authorization hash must yield a different signing key"
        );
        assert_ne!(
            key_a, session_key,
            "the raw session key is never the signing key"
        );
        // Same inputs stay deterministic.
        assert_eq!(kdf(&first), kdf(&first));
        // The 3.1.1 signature is CMAC with that key, not HMAC over the raw
        // session key, and a different transcript must not validate.
        let mut packet = vec![0u8; 64];
        packet[..4].copy_from_slice(b"\xfeSMB");
        packet[4..6].copy_from_slice(&64u16.to_le_bytes());
        packet[12..14].copy_from_slice(&3u16.to_le_bytes());
        packet[16] = 1;
        let mut signed = packet.clone();
        sign(&mut signed, SigningKey::AesCmac(key_a));
        assert_eq!(
            validate(&signed, 3, 0, None, None, Some(SigningKey::AesCmac(key_a))),
            Ok(0)
        );
        assert!(validate(&signed, 3, 0, None, None, Some(SigningKey::AesCmac(key_b))).is_err());
        assert!(
            validate(
                &signed,
                3,
                0,
                None,
                None,
                Some(SigningKey::HmacSha256(session_key.to_vec()))
            )
            .is_err(),
            "the raw session key must not verify a 3.1.1 signature"
        );
    }

    #[test]
    fn preauth_transcript_absorbs_messages_until_it_is_closed() {
        use super::Preauth;
        let mut transcript = Preauth::new();
        assert_eq!(transcript.hash, [0u8; 64]);
        transcript.update(&[1, 2, 3]);
        let after_request = transcript.hash;
        let mut expected = Vec::from([0u8; 64]);
        expected.extend_from_slice(&[1, 2, 3]);
        assert_eq!(after_request, crate::digest::sha512(&expected));

        transcript.update(&[4, 5]);
        let mut expected = Vec::from(after_request);
        expected.extend_from_slice(&[4, 5]);
        assert_eq!(transcript.hash, crate::digest::sha512(&expected));

        // The final SESSION_SETUP reply closes the chain: later traffic, signed
        // or not, must never extend the transcript the signing key came from.
        transcript.open = false;
        let sealed = transcript.hash;
        transcript.update(&[9, 9, 9]);
        assert_eq!(transcript.hash, sealed);
    }

    /// Decode a lowercase hex string without a hex dependency.
    fn hex_bytes(value: &str) -> Vec<u8> {
        value
            .as_bytes()
            .chunks_exact(2)
            .map(|pair| {
                let text = std::str::from_utf8(pair).unwrap();
                u8::from_str_radix(text, 16).unwrap()
            })
            .collect()
    }

    #[test]
    fn signing_keys_are_truncated_or_padded_to_sixteen_bytes() {
        let mut packet = vec![0u8; 64];
        packet[..4].copy_from_slice(b"\xfeSMB");
        packet[4..6].copy_from_slice(&64u16.to_le_bytes());
        packet[12..14].copy_from_slice(&3u16.to_le_bytes());
        packet[16] = 1;
        // MS-SMB2 pads or truncates every HMAC-SHA256 signing key to 16 bytes,
        // so an aes256 Kerberos subkey must behave like its first half.
        let long: Vec<u8> = (0..32).map(|value| value as u8).collect();
        let short = long[..16].to_vec();
        let mut from_long = packet.clone();
        sign(&mut from_long, SigningKey::HmacSha256(long.clone()));
        let mut from_short = packet.clone();
        sign(&mut from_short, SigningKey::HmacSha256(short));
        assert_eq!(from_long[48..64], from_short[48..64]);
        // Signing with the full 32 bytes would produce a different signature,
        // which a Windows or Samba peer would reject.
        let mut zeroed = packet.clone();
        zeroed[16] |= 8;
        zeroed[48..64].fill(0);
        assert_ne!(
            from_long[48..64],
            crate::digest::hmac_sha256(&long, &zeroed)[..16]
        );
        // A key shorter than 16 bytes is zero-padded, never rejected.
        let mut padded = packet.clone();
        sign(&mut padded, SigningKey::HmacSha256(vec![0x11; 8]));
        let mut expected_key = [0u8; 16];
        expected_key[..8].fill(0x11);
        assert_eq!(
            padded[48..64],
            crate::digest::hmac_sha256(&expected_key, &zeroed)[..16]
        );
    }

    #[test]
    fn smb3_signing_uses_cmac_over_a_derived_key() {
        let session_key = [0x42u8; 16];
        // SMB 3.x derives the signing key with the same SP800-108/HMAC-SHA256
        // KDF as 3.1.1; only the label and context differ. SMB 3.0/3.0.2 are
        // still not offered on the wire (see docs/smb-scan.md), so this locks
        // the signature primitive rather than a negotiated path.
        let derived: [u8; 16] =
            crate::digest::sp800_108_hmac_sha256(&session_key, b"SMB2AESCMAC\0", b"SmbSign\0", 16)
                .as_slice()
                .try_into()
                .unwrap();
        assert_ne!(
            derived, session_key,
            "SMB3 must not sign with the raw session key"
        );

        let mut packet = vec![0u8; 64];
        packet[..4].copy_from_slice(b"\xfeSMB");
        packet[4..6].copy_from_slice(&64u16.to_le_bytes());
        packet[12..14].copy_from_slice(&14u16.to_le_bytes());
        packet[16] = 1;
        let smb2 = {
            let mut copy = packet.clone();
            sign(&mut copy, SigningKey::HmacSha256(session_key.to_vec()));
            copy
        };
        let smb3 = {
            let mut copy = packet.clone();
            sign(&mut copy, SigningKey::AesCmac(derived));
            copy
        };
        assert_ne!(
            smb2[48..64],
            smb3[48..64],
            "the 2.x and 3.x signatures must differ"
        );
        // A CMAC-signed packet validates only under the CMAC key.
        assert_eq!(
            validate(&smb3, 14, 0, None, None, Some(SigningKey::AesCmac(derived))),
            Ok(0)
        );
        assert!(
            validate(
                &smb3,
                14,
                0,
                None,
                None,
                Some(SigningKey::HmacSha256(session_key.to_vec()))
            )
            .is_err(),
            "a 2.x verifier must reject a 3.x signature"
        );
        // Deterministic: CMAC is not randomized.
        let mut again = packet.clone();
        sign(&mut again, SigningKey::AesCmac(derived));
        assert_eq!(again, smb3);
    }

    #[test]
    fn signed_reply_requires_valid_signature_and_correlation() {
        let mut p = vec![0; 64];
        p[..4].copy_from_slice(b"\xfeSMB");
        p[4..6].copy_from_slice(&64u16.to_le_bytes());
        p[12..14].copy_from_slice(&14u16.to_le_bytes());
        p[16] = 1;
        p[24..32].copy_from_slice(&5u64.to_le_bytes());
        p[40..48].copy_from_slice(&7u64.to_le_bytes());
        let key = [0x23; 16];
        // Independently computed with Python hmac/hashlib, not this signer.
        p[16] = 9;
        p[48..64].copy_from_slice(&[
            0x84, 0x1b, 0xec, 0x3e, 0xd2, 0x57, 0x38, 0x5d, 0x89, 0xb8, 0x22, 0x3e, 0x6e, 0xac,
            0x7d, 0x04,
        ]);
        assert_eq!(
            validate(
                &p,
                14,
                5,
                Some(7),
                None,
                Some(SigningKey::HmacSha256(key.to_vec()))
            ),
            Ok(0)
        );
        assert!(
            validate(
                &p,
                14,
                6,
                Some(7),
                None,
                Some(SigningKey::HmacSha256(key.to_vec()))
            )
            .is_err()
        );
        assert!(
            validate(
                &p,
                14,
                5,
                Some(8),
                None,
                Some(SigningKey::HmacSha256(key.to_vec()))
            )
            .is_err()
        );
        assert!(
            validate(
                &p,
                14,
                5,
                Some(7),
                Some(2),
                Some(SigningKey::HmacSha256(key.to_vec()))
            )
            .is_err()
        );
        let mut denied = p.clone();
        denied[8..12].copy_from_slice(&0xc0000022u32.to_le_bytes());
        sign(&mut denied, SigningKey::HmacSha256(key.to_vec()));
        assert_eq!(
            validate(
                &denied,
                14,
                5,
                Some(7),
                None,
                Some(SigningKey::HmacSha256(key.to_vec()))
            ),
            Ok(0xc0000022)
        );
        p[8] = 1;
        assert_eq!(
            validate(
                &p,
                14,
                5,
                Some(7),
                None,
                Some(SigningKey::HmacSha256(key.to_vec()))
            ),
            Err(Error::Crypto)
        );
    }
    #[test]
    fn asynchronous_interim_is_not_evidence_and_final_requires_correlation_and_signing() {
        let mut packet = vec![0; 73];
        packet[..4].copy_from_slice(b"\xfeSMB");
        packet[4..6].copy_from_slice(&64u16.to_le_bytes());
        packet[8..12].copy_from_slice(&0x103u32.to_le_bytes());
        packet[12..14].copy_from_slice(&11u16.to_le_bytes());
        packet[16] = 3;
        packet[24..32].copy_from_slice(&5u64.to_le_bytes());
        packet[32..40].copy_from_slice(&99u64.to_le_bytes());
        packet[40..48].copy_from_slice(&7u64.to_le_bytes());
        packet[48..64].fill(0xa5);
        packet[64] = 9;
        // Samba retains request signature bytes with the interim SIGNED flag clear.
        assert_eq!(
            pending(
                &packet,
                11,
                5,
                7,
                Some(SigningKey::HmacSha256(vec![0x23; 16]))
            ),
            Ok(99)
        );
        assert!(completion_id(&packet, Some(99)).is_err());
        assert!(
            pending(
                &packet,
                11,
                6,
                7,
                Some(SigningKey::HmacSha256(vec![0x23; 16]))
            )
            .is_err()
        );
        assert!(
            pending(
                &packet,
                11,
                5,
                8,
                Some(SigningKey::HmacSha256(vec![0x23; 16]))
            )
            .is_err()
        );
        packet[8..12].fill(0);
        assert!(completion_id(&packet, None).is_err());
        assert!(completion_id(&packet, Some(98)).is_err());
        assert_eq!(completion_id(&packet, Some(99)), Ok(()));
        assert_eq!(
            validate(
                &packet,
                11,
                5,
                Some(7),
                Some(1),
                Some(SigningKey::HmacSha256(vec![0x23; 16]))
            ),
            Err(Error::Crypto)
        );
        sign(&mut packet, SigningKey::HmacSha256(vec![0x23; 16]));
        assert_eq!(
            validate(
                &packet,
                11,
                5,
                Some(7),
                Some(1),
                Some(SigningKey::HmacSha256(vec![0x23; 16]))
            ),
            Ok(0)
        );
    }
    /// Minimal SMB 2.1 peer: answers each request with the packets `respond` returns.
    fn smb_peer(
        respond: impl Fn(&[u8]) -> Vec<Vec<u8>> + Send + 'static,
    ) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            socket
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            loop {
                let mut header = [0u8; 4];
                if socket.read_exact(&mut header).is_err() {
                    return;
                }
                let mut request = vec![0; u32::from_be_bytes(header) as usize];
                if socket.read_exact(&mut request).is_err() {
                    return;
                }
                for packet in respond(&request) {
                    let mut frame = (packet.len() as u32).to_be_bytes().to_vec();
                    frame.extend(packet);
                    if socket.write_all(&frame).is_err() {
                        return;
                    }
                }
            }
        });
        (address, handle)
    }
    fn reply(request: &[u8], status: u32, body: &[u8]) -> Vec<u8> {
        let mut packet = request[..64].to_vec();
        packet[8..12].copy_from_slice(&status.to_le_bytes());
        packet[14..16].copy_from_slice(&1u16.to_le_bytes());
        packet[16..20].copy_from_slice(&1u32.to_le_bytes());
        packet[48..64].fill(0);
        packet.extend_from_slice(body);
        packet
    }
    /// Negotiates 2.1, grants an unsigned session with `session_flags`, then
    /// answers CREATE asynchronously behind an unsolicited oplock break.
    fn unsigned_session_peer(session_flags: u16) -> impl Fn(&[u8]) -> Vec<Vec<u8>> {
        move |request| {
            let command = u16::from_le_bytes([request[12], request[13]]);
            match command {
                0 => {
                    let mut body = vec![0u8; 64];
                    body[0] = 65;
                    body[2] = 1;
                    body[4..6].copy_from_slice(&0x0210u16.to_le_bytes());
                    for (at, value) in [(28, 65536u32), (32, 1 << 20), (36, 65536)] {
                        body[at..at + 4].copy_from_slice(&value.to_le_bytes());
                    }
                    vec![reply(request, 0, &body)]
                }
                1 if request[40..48] == [0; 8] => {
                    let mut token = b"NTLMSSP\x00\x02\x00\x00\x00".to_vec();
                    token.resize(48, 0);
                    let mut body = vec![9, 0, 0, 0, 72, 0, token.len() as u8, 0];
                    body.extend(token);
                    let mut packet = reply(request, 0xc000_0016, &body);
                    packet[40..48].copy_from_slice(&0x77u64.to_le_bytes());
                    vec![packet]
                }
                1 => {
                    // Anonymous AUTHENTICATE: LmChallengeResponse Z(1), empty NT response.
                    let start = request
                        .windows(9)
                        .position(|window| window == b"NTLMSSP\x00\x03")
                        .expect("NTLM AUTHENTICATE");
                    assert_eq!(&request[start + 12..start + 14], &[1, 0]);
                    assert_eq!(&request[start + 20..start + 22], &[0, 0]);
                    let flags = session_flags.to_le_bytes();
                    vec![reply(request, 0, &[9, 0, flags[0], flags[1], 72, 0, 0, 0])]
                }
                3 => {
                    let mut body = vec![16, 0, 1, 0];
                    body.extend([0u32, 0, 0x001f_01ff].into_iter().flat_map(u32::to_le_bytes));
                    let mut packet = reply(request, 0, &body);
                    packet[36..40].copy_from_slice(&5u32.to_le_bytes());
                    vec![packet]
                }
                5 => {
                    let mut notice = reply(request, 0, &[24, 0, 0, 0, 0, 0, 0, 0]);
                    notice[12..14].copy_from_slice(&18u16.to_le_bytes());
                    notice[24..32].fill(0xff);
                    let mut interim = reply(request, 0x103, &[9, 0, 0, 0, 0, 0, 0, 0, 0]);
                    interim[16] = 3;
                    interim[32..40].copy_from_slice(&42u64.to_le_bytes());
                    let mut body = vec![0u8; 88];
                    body[0] = 89;
                    body[64..80].fill(0x11);
                    let mut done = reply(request, 0, &body);
                    done[16] = 3;
                    done[32..40].copy_from_slice(&42u64.to_le_bytes());
                    vec![notice, interim, done]
                }
                _ => vec![reply(request, 0, &[4, 0, 0, 0])],
            }
        }
    }
    fn loopback(address: std::net::SocketAddr) -> Endpoint<'static> {
        Endpoint {
            address,
            host: "127.0.0.1",
            interface: "",
            tls: false,
        }
    }
    const ANONYMOUS: SmbCredentials<'static> = SmbCredentials {
        username: "",
        domain: "",
        secret: SmbSecret::Password(""),
    };
    #[test]
    fn null_session_is_unsigned_tagged_and_accepts_async_create_after_oplock_break() {
        let (address, peer) = smb_peer(unsigned_session_peer(SESSION_IS_NULL));
        let mut active = || true;
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let mut smb = Smb::try_connect_with(loopback(address), &ANONYMOUS, deadline, &mut active)
            .expect("anonymous session");
        assert!(smb.is_anonymous());
        assert!(smb.signing.is_none());
        assert_eq!(smb.max_read(), MAX_READ);
        smb.tree_connect("127.0.0.1", "Public").expect("tree connect");
        assert_eq!(smb.open("", true).expect("async CREATE"), [0x11; 16]);
        drop(smb);
        peer.join().expect("peer assertions");
    }
    #[test]
    fn mandatory_encryption_is_reported_distinctly() {
        let (address, peer) = smb_peer(unsigned_session_peer(SESSION_ENCRYPT_DATA));
        let mut active = || true;
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        let result = Smb::try_connect_with(loopback(address), &ANONYMOUS, deadline, &mut active);
        assert_eq!(result.err(), Some(ConnectError::EncryptionRequired));
        peer.join().expect("peer assertions");
        // A named account without a password is not an anonymous request.
        let named = SmbCredentials {
            username: "",
            domain: "",
            secret: SmbSecret::NtHash([0; 16]),
        };
        let mut active = || true;
        let endpoint = loopback("127.0.0.1:9".parse().unwrap());
        assert_eq!(
            Smb::try_connect_with(endpoint, &named, deadline, &mut active).err(),
            Some(ConnectError::Wire(Error::InvalidResponse))
        );
    }
    #[test]
    fn oplock_break_notifications_are_recognised() {
        let mut packet = vec![0u8; 88];
        packet[12] = 18;
        packet[24..32].fill(0xff);
        assert!(unsolicited_break(&packet));
        packet[24] = 0;
        assert!(!unsolicited_break(&packet));
        assert!(!unsolicited_break(&packet[..40]));
    }
    #[test]
    fn malformed_directory_offsets_and_unicode_fail() {
        assert!(directory_entries(&[0; 63]).is_err());
        let mut p = vec![0; 66];
        p[60] = 2;
        p[64] = 0;
        p[65] = 0xd8;
        assert!(directory_entries(&p).is_err());
    }

    /// SMB 3.1.1 end to end against a real Samba server: the negotiate context
    /// agreement, the SHA-512 pre-authorization transcript and the derived
    /// AES-CMAC signing key must all match the server, because every reply after
    /// authentication is rejected unless its signature validates.
    #[test]
    #[ignore = "requires Linux Samba and root or unshare subordinate uid/gid mappings"]
    fn private_signed_samba_smb311_session_signs_and_reads_shares() {
        let (_fixture, config) =
            crate::native_smb_fixture::Fixture::start_with_options(false, true);
        let port = config["port"].as_u64().expect("fixture port") as u16;
        let endpoint = Endpoint {
            address: std::net::SocketAddr::from(([127, 0, 0, 1], port)),
            host: "127.0.0.1",
            interface: "",
            tls: false,
        };
        let credentials = SmbCredentials {
            username: config["username"].as_str().expect("fixture username"),
            domain: config["domain"].as_str().expect("fixture domain"),
            secret: SmbSecret::Password(config["password"].as_str().expect("fixture password")),
        };
        let deadline = Instant::now() + std::time::Duration::from_secs(10);
        let mut active = || true;
        let mut smb = Smb::connect_with(endpoint, &credentials, deadline, &mut active)
            .expect("SMB 3.1.1 session with a verified CMAC signature");
        assert_eq!(smb.dialect(), 0x0311);
        assert!(matches!(smb.signing, Some(SigningKey::AesCmac(_))));
        assert!(smb.preauth.as_ref().is_some_and(|p| !p.open));

        let info = smb
            .tree_connect_info("127.0.0.1", "Selected")
            .expect("tree connect over signed SMB 3.1.1");
        assert_eq!(info.type_label(), "disk");
        let directory = smb.open("", true).expect("open share root");
        let entries = smb.list(directory).expect("list share root");
        assert!(
            entries
                .iter()
                .any(|entry| entry.contains("metadata-only.txt")),
            "fixture content must be visible: {entries:?}"
        );
        smb.close(directory);

        // The share security descriptor is requested on a second signed handle.
        let file = smb.open_for_security("").expect("open share root for DACL");
        let descriptor = smb.query_security(file).expect("read share DACL");
        assert!(descriptor.len() > 20, "a security descriptor was returned");
        smb.close(file);
        smb.logout();
    }
    #[test]
    fn a_directory_page_with_more_than_sixty_four_records_is_drained() {
        // A real server may return a whole listing in one bounded response. The
        // parser must keep every record instead of discarding a valid page.
        fn record(name: &str, next: u32) -> Vec<u8> {
            let mut bytes = vec![0u8; 64];
            bytes[..4].copy_from_slice(&next.to_le_bytes());
            let encoded = name
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<_>>();
            bytes[60..64].copy_from_slice(&(encoded.len() as u32).to_le_bytes());
            bytes.extend(encoded);
            bytes.resize(bytes.len().div_ceil(8) * 8, 0);
            bytes
        }
        let mut page = Vec::new();
        let total = 100usize;
        for index in 0..total {
            let mut entry = record(&format!("file-{index:03}.txt"), 0);
            // NextEntryOffset is relative to the start of the current record.
            let next = if index + 1 == total {
                0
            } else {
                entry.len() as u32
            };
            entry[..4].copy_from_slice(&next.to_le_bytes());
            page.extend(entry);
        }
        let records = directory_records(&page).unwrap();
        assert_eq!(records.len(), total);
        assert_eq!(records[99].name, "file-099.txt");
        let names = directory_entries(&page).unwrap();
        assert_eq!(names.len(), total);
    }
}
