// SPDX-License-Identifier: AGPL-3.0-only
//! Same-socket SMB pre-authentication NTLM metadata; never Type-3 or share access.
use crate::{
    native_wire::{Error, Session},
    protocol_checks::ResultRow,
};
use std::collections::BTreeMap;
fn word(bytes: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_le_bytes(
        bytes
            .get(at..at + 2)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn dword(bytes: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn qword(bytes: &[u8], at: usize) -> Result<u64, Error> {
    Ok(u64::from_le_bytes(
        bytes
            .get(at..at + 8)
            .ok_or(Error::InvalidResponse)?
            .try_into()
            .unwrap(),
    ))
}
fn request(dialect: u16) -> Vec<u8> {
    let token = crate::native_spnego::initial_ntlm();
    let mut bytes = vec![0; 88];
    bytes[..4].copy_from_slice(b"\xfeSMB");
    bytes[4..6].copy_from_slice(&64u16.to_le_bytes());
    if dialect >= 0x0210 {
        bytes[6..8].copy_from_slice(&1u16.to_le_bytes());
    }
    bytes[12..14].copy_from_slice(&1u16.to_le_bytes());
    bytes[14..16].copy_from_slice(&1u16.to_le_bytes());
    bytes[24..32].copy_from_slice(&1u64.to_le_bytes());
    bytes[64..66].copy_from_slice(&25u16.to_le_bytes());
    bytes[67] = 1;
    bytes[76..78].copy_from_slice(&88u16.to_le_bytes());
    bytes[78..80].copy_from_slice(&(token.len() as u16).to_le_bytes());
    bytes.extend(token);
    let mut frame = (bytes.len() as u32).to_be_bytes().to_vec();
    frame.extend(bytes);
    frame
}
enum Reply {
    Challenge(BTreeMap<String, Vec<String>>),
    Status(u32),
}
fn parse(bytes: &[u8]) -> Result<Reply, Error> {
    if bytes.len() < 72
        || bytes.len() > 16384
        || bytes.get(..4) != Some(b"\xfeSMB")
        || word(bytes, 4)? != 64
        || word(bytes, 12)? != 1
        || dword(bytes, 16)? != 1
        || dword(bytes, 20)? != 0
        || qword(bytes, 24)? != 1
        || dword(bytes, 36)? != 0
        || bytes[48..64] != [0; 16]
    {
        return Err(Error::InvalidResponse);
    }
    let status = dword(bytes, 8)?;
    if status != 0xc0000016 {
        if status == 0 {
            if word(bytes, 64)? != 9 {
                return Err(Error::InvalidResponse);
            }
            let offset = usize::from(word(bytes, 68)?);
            let size = usize::from(word(bytes, 70)?);
            if (size == 0 && bytes.len() != 72)
                || (size > 0 && (offset != 72 || offset + size != bytes.len()))
            {
                return Err(Error::InvalidResponse);
            }
        } else {
            let count = dword(bytes, 68)? as usize;
            let padding = count == 0 && bytes.len() == 73 && bytes[72] == 0;
            if word(bytes, 64)? != 9
                || bytes[66] != 0
                || bytes[67] != 0
                || count > 8192
                || (!padding && bytes.len() != 72 + count)
            {
                return Err(Error::InvalidResponse);
            }
        }
        return Ok(Reply::Status(status));
    }
    if qword(bytes, 40)? == 0 || word(bytes, 64)? != 9 || word(bytes, 66)? != 0 {
        return Err(Error::InvalidResponse);
    }
    let offset = usize::from(word(bytes, 68)?);
    let size = usize::from(word(bytes, 70)?);
    if offset != 72 || !(16..=8192).contains(&size) || offset + size != bytes.len() {
        return Err(Error::InvalidResponse);
    }
    let token = &bytes[offset..];
    if token.starts_with(b"NTLMSSP\0") {
        return Err(Error::InvalidResponse);
    }
    let token = crate::native_spnego::response(token)?;
    Ok(Reply::Challenge(crate::native_ntlm::parse(token)?))
}
fn row(details: BTreeMap<String, Vec<String>>, observed: bool) -> ResultRow {
    ResultRow{id:"native-smb-ntlm-info".into(),title:"SMB pre-authentication target advertisements".into(),status:if observed{"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"At most one credential-free NTLM Type-1/Type-2 attempt across the existing pinned SMB dialect negotiations, only after complete accepted negotiation and an explicit supported SPNEGO NTLM mechanism advertisement. The same negotiated socket and shared cancellable deadline are retained. Session-setup command/message ID, status, flags, lengths and SPNEGO response framing are correlated; only MORE_PROCESSING_REQUIRED with a validated Type-2 yields metadata. Challenge, session ID, GUID, tokens and hint contents are discarded. Names, product version and timestamp are unverified advertisements; no installed OS, patch state, credential validity, effective authorization or CVE exposure is established. No Type-3, username/password, completed authentication, session binding, share/tree/file, directory, RPC, input, DGC, fallback or returned-target operation is sent. Unsupported/failed later authentication metadata does not erase completed negotiation observations".into(),recommendation:"Review intended NTLM target-name/version disclosure and independently verify domain identity, OS inventory, patches and access policy".into()}
}
pub fn unavailable() -> ResultRow {
    row(BTreeMap::from([("Assessment".into(),vec!["No complete supported SPNEGO NTLM advertisement on an accepted dialect; no authentication negotiation sent and no secure-policy conclusion inferred".into()])]),false)
}
pub fn assess(session: &mut Session<'_>, dialect: u16) -> ResultRow {
    let mut details = BTreeMap::from([(
        "Negotiated dialect".into(),
        vec![format!("0x{dialect:04x}")],
    )]);
    let exchange = (|| {
        session.send(&request(dialect))?;
        let length = session.exact(4)?;
        if length[0] != 0 {
            return Err(Error::InvalidResponse);
        }
        let length = u32::from_be_bytes(length.try_into().unwrap()) as usize;
        if !(72..=16384).contains(&length) {
            return Err(Error::ByteLimit);
        }
        parse(&session.exact(length)?)
    })();
    let observed = match exchange {
        Ok(Reply::Challenge(metadata)) => {
            details.extend(metadata);
            true
        }
        Ok(Reply::Status(status)) => {
            details.insert(
                "Session-setup status".into(),
                vec![format!(
                    "0x{status:08x}; exchange stopped without Type-3 or an access-policy conclusion"
                )],
            );
            false
        }
        Err(error) => {
            details.insert(
                "Assessment".into(),
                vec![format!(
                    "Not assessed: {}; completed negotiation evidence retained",
                    error.reason()
                )],
            );
            false
        }
    };
    row(details, observed)
}
#[cfg(test)]
#[path = "native_smb_ntlm_tests.rs"]
mod tests;
