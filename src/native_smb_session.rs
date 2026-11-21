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
    signing: Option<SigningKey>,
    healthy: bool,
}
/// SMB 2.x signs with HMAC-SHA256 over the session key; SMB 3.x signs with
/// AES-128-CMAC over a key derived from it. Both produce a 16-byte signature.
#[derive(Clone)]
#[allow(dead_code)] // AesCmac is the SMB 3.1.1 signing algorithm; see connect.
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
/// Build a NEGOTIATE request with the classic fixed layout.
///
/// The fixed part is 36 bytes for every dialect: MS-SMB2 2.2.3 reinterprets the
/// 8-byte `ClientStartTime` field as the 3.1.1 negotiate-context fields, so the
/// dialect array always starts at offset 36. Keeping this in one place is what
/// prevents a later 3.1.1 addition from silently shifting the dialect list.
fn negotiate_request(dialects: &[u16]) -> Result<Vec<u8>, Error> {
    let mut body = vec![0u8; 36];
    body[..2].copy_from_slice(&36u16.to_le_bytes());
    body[2..4].copy_from_slice(&(dialects.len() as u16).to_le_bytes());
    body[4..6].copy_from_slice(&3u16.to_le_bytes());
    body[12..28].copy_from_slice(&crate::auth_attempt::smb_client_guid()?);
    for dialect in dialects {
        body.extend(dialect.to_le_bytes());
    }
    Ok(body)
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
fn setup(token: &[u8]) -> Vec<u8> {
    let mut b = vec![0; 24];
    b[..2].copy_from_slice(&25u16.to_le_bytes());
    b[3] = 2;
    b[12..14].copy_from_slice(&88u16.to_le_bytes());
    b[14..16].copy_from_slice(&(token.len() as u16).to_le_bytes());
    b.extend(token);
    b
}
impl Smb<'_> {
    /// Negotiated SMB dialect, recorded with the scan result.
    pub fn dialect(&self) -> u16 {
        self.dialect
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
        Self::handshake(endpoint, credentials, deadline, active)
    }

    fn handshake(
        endpoint: Endpoint<'_>,
        credentials: &SmbCredentials<'_>,
        deadline: Instant,
        active: &'a mut dyn FnMut() -> bool,
    ) -> Result<Self, Error> {
        if credentials.username.is_empty()
            || credentials.username.len() > 256
            || credentials.domain.len() > 256
            || matches!(credentials.secret, SmbSecret::Password(password) if password.len() > 4096)
        {
            return Err(Error::InvalidResponse);
        }
        let mut smb = Self::session_start(endpoint, deadline, active)?;
        let type1 = crate::auth_attempt::ntlm_type1();
        let challenge = smb.exchange(1, &setup(&type1))?;
        if u32at(&challenge, 8)? != 0xc0000016 || u16at(&challenge, 64)? != 9 {
            return Err(Error::InvalidResponse);
        }
        smb.session = u64at(&challenge, 40)?;
        if smb.session == 0 {
            return Err(Error::InvalidResponse);
        }
        let offset = u16at(&challenge, 68)? as usize;
        let count = u16at(&challenge, 70)? as usize;
        if offset < 72 || count > 8192 {
            return Err(Error::InvalidResponse);
        }
        let token = challenge
            .get(offset..offset + count)
            .ok_or(Error::InvalidResponse)?;
        let (type3, key) = match &credentials.secret {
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
        let signing = SigningKey::HmacSha256(key.to_vec());
        // The successful setup response is the first message protected by the
        // signing key; SESSION_SETUP requests themselves are never signed.
        let response = smb.exchange(1, &setup(&type3))?;
        validate(
            &response,
            1,
            2,
            Some(smb.session),
            None,
            Some(signing.clone()),
        )?;
        if u32at(&response, 8)? != 0 || u16at(&response, 64)? != 9 || u16at(&response, 66)? & 7 != 0
        {
            return Err(Error::InvalidResponse);
        }
        smb.signing = Some(signing);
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
    ) -> Result<Self, Error> {
        let mut smb = Self::session_start(endpoint, deadline, active)?;
        let initial = context.initial_token();
        let setup_id = smb.next;
        let response = smb.exchange(1, &setup(&initial))?;
        let status = u32at(&response, 8)?;
        if !matches!(status, 0 | 0xc0000016) {
            return Err(Error::InvalidResponse);
        }
        smb.session = u64at(&response, 40)?;
        if smb.session == 0 {
            return Err(Error::InvalidResponse);
        }
        let offset = u16at(&response, 68)? as usize;
        let count = u16at(&response, 70)? as usize;
        if offset < 72 || count > 8192 {
            return Err(Error::InvalidResponse);
        }
        let token = response
            .get(offset..offset + count)
            .ok_or(Error::InvalidResponse)?
            .to_vec();
        // Kerberos always answers with an AP-REP: it is the only proof that the
        // peer holds the service key. Without it the session is not usable.
        if token.is_empty() {
            return Err(Error::InvalidResponse);
        }
        context.accept(&token).map_err(|_| Error::InvalidResponse)?;
        let signing = SigningKey::HmacSha256(context.signing_key().to_vec());
        let (response_id, response) = if status == 0xc0000016 {
            let response_id = smb.next;
            let response = smb.exchange(1, &setup(&context.completion_token()))?;
            if u32at(&response, 8)? != 0 {
                return Err(Error::InvalidResponse);
            }
            (response_id, response)
        } else {
            (setup_id, response)
        };
        // A response that completes authentication is authenticated by the
        // AP-REP this client just verified, so it need not carry a packet
        // signature: MS-SMB2 only signs replies once the session key exists on
        // both sides. A signed response is still verified, and every later
        // reply is required to be signed.
        if response[16] & 8 != 0 {
            validate(
                &response,
                1,
                response_id,
                Some(smb.session),
                None,
                Some(signing.clone()),
            )?;
        }
        if u16at(&response, 64)? != 9 || u16at(&response, 66)? & 7 != 0 {
            return Err(Error::InvalidResponse);
        }
        smb.signing = Some(signing);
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
        // SMB 3.1.1 has an explicit agreement but is not enabled yet: its
        // pre-authorization transcript must match the server byte for byte, and
        // the derivation currently disagrees with Samba 4.25 even though the
        // server accepts the negotiate (contexts validated: SHA-512 + CMAC) and
        // the session. See docs/smb-scan.md; the primitives are ready and
        // tested, the remaining work is transcript parity.
        let wire = Session::connect(endpoint, deadline, active)?;
        let mut smb = Self {
            wire,
            next: 0,
            session: 0,
            tree: 0,
            dialect: 0,
            signing: None,
            healthy: true,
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
        const DIALECTS: [u16; 2] = [0x0202, 0x0210];
        let body = negotiate_request(&DIALECTS)?;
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
        smb.dialect = dialect;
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
        let result = (|| {
            let mut frame = (packet.len() as u32).to_be_bytes().to_vec();
            frame.extend(packet);
            self.wire.send(&frame)?;
            let mut response = self.receive()?;
            let asynchronous = if u32at(&response, 8)? == 0x103 {
                if ![8, 11].contains(&command) || self.signing.is_none() {
                    return Err(Error::InvalidResponse);
                }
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
        let frame = self.wire.exact(4)?;
        let length = u32::from_be_bytes(frame.try_into().unwrap()) as usize;
        if !(64..=16384).contains(&length) {
            return Err(Error::ByteLimit);
        }
        self.wire.exact(length)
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
        let response = self.exchange(3, &body)?;
        if u32at(&response, 8)? != 0
            || u16at(&response, 64)? != 16
            || u32at(&response, 68)? & 0x8000 != 0
        {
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
    /// Bounded read-only data transfer. The transport frame limit caps each call
    /// at 8 KiB and callers must stay within their own byte budget.
    pub fn read_file(
        &mut self,
        file: [u8; 16],
        offset: u64,
        length: u32,
    ) -> Result<Vec<u8>, Error> {
        if length == 0 || length > 8192 {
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
    pub fn logout(&mut self) {
        self.disconnect();
        if self.signing.is_some() {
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
    let mut result = vec![];
    for _ in 0..64 {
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
    Err(Error::ByteLimit)
}
pub fn directory_entries(mut bytes: &[u8]) -> Result<Vec<String>, Error> {
    let mut result = vec![];
    for _ in 0..64 {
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
    Err(Error::ByteLimit)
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
        // MS-SMB2 3.2.5.3.1: SigningKey = KDF(SessionKey, "SMBSigningKey", PreAuthHash)
        let session_key = [0x5au8; 16];
        let first = [0u8; 64];
        let mut second = [0u8; 64];
        second[0] = 1;
        let key_a = crate::digest::sp800_108_cmac_bytes(&session_key, "SMBSigningKey", &first);
        let key_b = crate::digest::sp800_108_cmac_bytes(&session_key, "SMBSigningKey", &second);
        assert_ne!(
            key_a, key_b,
            "a different pre-authorization hash must yield a different signing key"
        );
        assert_ne!(
            key_a, session_key,
            "the raw session key is never the signing key"
        );
        // Same inputs stay deterministic.
        assert_eq!(
            key_a,
            crate::digest::sp800_108_cmac_bytes(&session_key, "SMBSigningKey", &first)
        );
        // The 3.1.1 signature is CMAC with that key, not HMAC over the session key.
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
        let derived = crate::digest::sp800_108_cmac(&session_key, "SMB2AESCMAC", "SmbSign");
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
    #[test]
    fn malformed_directory_offsets_and_unicode_fail() {
        assert!(directory_entries(&[0; 63]).is_err());
        let mut p = vec![0; 66];
        p[60] = 2;
        p[64] = 0;
        p[65] = 0xd8;
        assert!(directory_entries(&p).is_err());
    }
}
