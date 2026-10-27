// SPDX-License-Identifier: AGPL-3.0-only
//! RFC2408/2409 and RFC7296 pre-authentication version/transform/vendor discovery.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    time::Duration,
};
unsafe extern "C" {
    fn OBJ_txt2nid(name: *const i8) -> i32;
    fn DH_new_by_nid(nid: i32) -> *mut ();
    fn DH_generate_key(dh: *mut ()) -> i32;
    fn DH_get0_key(dh: *const (), public: *mut *const (), private: *mut *const ());
    fn DH_free(dh: *mut ());
    fn BN_bn2binpad(number: *const (), bytes: *mut u8, length: i32) -> i32;
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "IKE discovery advertisement".into(),
        name: name.into(),
        value,
    }
}
fn generic(next: u8, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![next, 0];
    bytes.extend(((body.len() + 4) as u16).to_be_bytes());
    bytes.extend(body);
    bytes
}
fn header(cookie: [u8; 8], version: u8, next: u8, body: &[u8], nat_t: bool) -> Vec<u8> {
    let mut bytes = if nat_t { vec![0; 4] } else { Vec::new() };
    bytes.extend(cookie);
    bytes.extend([0; 8]);
    bytes.extend([
        next,
        version,
        if version == 0x10 { 2 } else { 34 },
        if version == 0x10 { 0 } else { 8 },
    ]);
    bytes.extend([0; 4]);
    bytes.extend(((body.len() + 28) as u32).to_be_bytes());
    bytes.extend(body);
    bytes
}
fn attribute(kind: u16, value: u16) -> [u8; 4] {
    let key = (kind | 0x8000).to_be_bytes();
    let value = value.to_be_bytes();
    [key[0], key[1], value[0], value[1]]
}
fn v1_request(cookie: [u8; 8], nat_t: bool) -> Vec<u8> {
    let mut profiles = Vec::new();
    for (encryption, bits) in [(5, 0), (7, 128), (7, 256)] {
        for hash in [2, 4, 5] {
            for auth in [1, 3] {
                for group in [2, 5, 14, 19] {
                    profiles.push((encryption, bits, hash, auth, group));
                }
            }
        }
    }
    let mut transforms = Vec::new();
    for (index, (encryption, bits, hash, auth, group)) in profiles.iter().enumerate() {
        let mut body = vec![(index + 1) as u8, 1, 0, 0];
        for (kind, value) in [
            (1, *encryption),
            (2, *hash),
            (3, *auth),
            (4, *group),
            (11, 1),
            (12, 28800),
        ] {
            body.extend(attribute(kind, value));
        }
        if *bits != 0 {
            body.extend(attribute(14, *bits));
        }
        transforms.extend(generic(
            if index + 1 == profiles.len() { 0 } else { 3 },
            &body,
        ));
    }
    let mut proposal = vec![1, 1, 0, profiles.len() as u8];
    proposal.extend(transforms);
    let mut sa = vec![0, 0, 0, 1, 0, 0, 0, 1];
    sa.extend(generic(0, &proposal));
    header(cookie, 0x10, 1, &generic(0, &sa), nat_t)
}
fn public_group14() -> Result<Vec<u8>, Error> {
    unsafe {
        let nid = OBJ_txt2nid(c"modp_2048".as_ptr());
        if nid == 0 {
            return Err(Error::Crypto);
        }
        let dh = DH_new_by_nid(nid);
        if dh.is_null() {
            return Err(Error::Crypto);
        }
        let mut public = std::ptr::null();
        let mut bytes = vec![0; 256];
        let generated = DH_generate_key(dh) == 1;
        if generated {
            DH_get0_key(dh, &mut public, std::ptr::null_mut());
        }
        let valid =
            generated && !public.is_null() && BN_bn2binpad(public, bytes.as_mut_ptr(), 256) == 256;
        DH_free(dh);
        if valid { Ok(bytes) } else { Err(Error::Crypto) }
    }
}
fn v2_request(cookie: [u8; 8], nonce: &[u8; 32], public: &[u8], nat_t: bool) -> Vec<u8> {
    let profiles = [
        (1, 12, Some(128)),
        (1, 12, Some(256)),
        (2, 5, None),
        (3, 12, None),
        (4, 14, None),
    ];
    let mut transforms = Vec::new();
    for (index, (kind, id, key)) in profiles.iter().enumerate() {
        let mut body = vec![*kind, 0];
        body.extend((*id as u16).to_be_bytes());
        if let Some(bits) = key {
            body.extend(attribute(14, *bits));
        }
        transforms.extend(generic(
            if index + 1 == profiles.len() { 0 } else { 3 },
            &body,
        ));
    }
    let mut proposal = vec![1, 1, 0, profiles.len() as u8];
    proposal.extend(transforms);
    let sa = generic(34, &generic(0, &proposal));
    let mut key = vec![0, 14, 0, 0];
    key.extend(public);
    let mut body = sa;
    body.extend(generic(40, &key));
    body.extend(generic(0, nonce));
    header(cookie, 0x20, 33, &body, nat_t)
}
fn vendor(value: &[u8]) -> Result<Record, Error> {
    if value.is_empty() || value.len() > 512 {
        return Err(Error::InvalidResponse);
    }
    let known = match value {
        [
            0x88,
            0x2f,
            0xe5,
            0x6d,
            0x6f,
            0xd2,
            0x0d,
            0xbc,
            0x22,
            0x51,
            0x61,
            0x3b,
            0x2e,
            0xbe,
            0x5b,
            0xeb,
        ] => Some("strongSwan implementation identifier"),
        [
            0xaf,
            0xca,
            0xd7,
            0x13,
            0x68,
            0xa1,
            0xf1,
            0xc9,
            0x6b,
            0x86,
            0x96,
            0xfc,
            0x77,
            0x57,
            1,
            0,
        ] => Some("RFC3706 Dead Peer Detection extension"),
        [
            0x40,
            0x48,
            0xb7,
            0xd5,
            0x6e,
            0xbc,
            0xe8,
            0x85,
            0x25,
            0xe7,
            0xde,
            0x7f,
            0,
            0xd6,
            0xc2,
            0xd3,
        ] => Some("IKE fragmentation extension identifier"),
        _ => None,
    };
    let label = if let Some(known) = known {
        known.to_owned()
    } else if let Ok(text) = std::str::from_utf8(value) {
        ["strongSwan ", "Libreswan ", "Openswan "]
            .iter()
            .find_map(|prefix| {
                text.strip_prefix(prefix)
                    .filter(|version| {
                        !version.is_empty()
                            && version.len() <= 40
                            && version.as_bytes()[0].is_ascii_digit()
                            && version
                                .bytes()
                                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                    })
                    .map(|version| format!("{} version {}", prefix.trim(), version))
            })
            .unwrap_or_else(|| opaque_vendor(value))
    } else {
        opaque_vendor(value)
    };
    Ok(record(
        "vendor_id_advertisement",
        format!("{label}; unauthenticated advertisement, not installed vendor/version proof"),
    ))
}
fn opaque_vendor(value: &[u8]) -> String {
    format!(
        "Unknown vendor ID; {} bytes; SHA256={}",
        value.len(),
        crate::digest::sha256(value)
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}
fn attrs(bytes: &[u8]) -> Result<BTreeMap<u16, u32>, Error> {
    let mut values = BTreeMap::new();
    let mut at = 0;
    while at < bytes.len() {
        let header = bytes.get(at..at + 4).ok_or(Error::InvalidResponse)?;
        at += 4;
        let encoded = u16::from_be_bytes([header[0], header[1]]);
        let kind = encoded & 0x7fff;
        let field = u16::from_be_bytes([header[2], header[3]]);
        let value = if encoded & 0x8000 != 0 {
            field as u32
        } else {
            let length = field as usize;
            if !(1..=4).contains(&length) {
                return Err(Error::InvalidResponse);
            }
            let body = bytes.get(at..at + length).ok_or(Error::InvalidResponse)?;
            at += length;
            body.iter()
                .fold(0, |value, byte| (value << 8) | u32::from(*byte))
        };
        if values.len() == 32 || values.insert(kind, value).is_some() {
            return Err(Error::InvalidResponse);
        }
    }
    Ok(values)
}
fn proposal(bytes: &[u8]) -> Result<(&[u8], u8), Error> {
    if bytes.len() < 8
        || bytes[0..2] != [0, 0]
        || u16::from_be_bytes([bytes[2], bytes[3]]) as usize != bytes.len()
        || bytes[4] != 1
        || bytes[5..7] != [1, 0]
        || bytes[7] == 0
        || bytes[7] > 16
    {
        return Err(Error::InvalidResponse);
    }
    Ok((&bytes[8..], bytes[7]))
}
fn v1_sa(body: &[u8]) -> Result<Record, Error> {
    if body.len() < 8 || body[..8] != [0, 0, 0, 1, 0, 0, 0, 1] {
        return Err(Error::InvalidResponse);
    }
    let (transforms, count) = proposal(&body[8..])?;
    if count != 1
        || transforms.len() < 8
        || transforms[..2] != [0, 0]
        || u16::from_be_bytes([transforms[2], transforms[3]]) as usize != transforms.len()
        || transforms[4] == 0
        || transforms[5..8] != [1, 0, 0]
    {
        return Err(Error::InvalidResponse);
    }
    let values = attrs(&transforms[8..])?;
    let encryption = *values.get(&1).ok_or(Error::InvalidResponse)?;
    let hash = *values.get(&2).ok_or(Error::InvalidResponse)?;
    let auth = *values.get(&3).ok_or(Error::InvalidResponse)?;
    let group = *values.get(&4).ok_or(Error::InvalidResponse)?;
    let bits = values.get(&14).copied().unwrap_or(0);
    if !matches!((encryption, bits), (5, 0) | (7, 128) | (7, 256))
        || ![2, 4, 5].contains(&hash)
        || ![1, 3].contains(&auth)
        || ![2, 5, 14, 19].contains(&group)
    {
        return Err(Error::InvalidResponse);
    }
    Ok(record(
        "IKEv1_selected_transform",
        format!(
            "encryption={encryption}; key_bits={bits}; hash={hash}; authentication={auth}; DH_group={group}; unauthenticated selection"
        ),
    ))
}
fn v2_sa(body: &[u8]) -> Result<Record, Error> {
    let (mut transforms, count) = proposal(body)?;
    if count != 4 {
        return Err(Error::InvalidResponse);
    }
    let mut values = BTreeMap::new();
    for index in 0..count {
        let header = transforms.get(..8).ok_or(Error::InvalidResponse)?;
        let size = u16::from_be_bytes([header[2], header[3]]) as usize;
        if header[0] != if index + 1 == count { 0 } else { 3 }
            || header[1] != 0
            || header[5] != 0
            || size < 8
        {
            return Err(Error::InvalidResponse);
        }
        let transform = transforms.get(..size).ok_or(Error::InvalidResponse)?;
        transforms = &transforms[size..];
        let kind = header[4];
        let id = u16::from_be_bytes([header[6], header[7]]);
        let attributes = attrs(&transform[8..])?;
        if values.insert(kind, id).is_some() {
            return Err(Error::InvalidResponse);
        }
        match (kind, id) {
            (1, 12) => {
                if attributes.len() != 1
                    || !attributes
                        .get(&14)
                        .is_some_and(|bits| [128, 256].contains(bits))
                {
                    return Err(Error::InvalidResponse);
                }
            }
            (2, 5) | (3, 12) | (4, 14) => {
                if !attributes.is_empty() {
                    return Err(Error::InvalidResponse);
                }
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    if !transforms.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(record(
        "IKEv2_selected_transforms",
        format!(
            "{values:?}; AES-CBC 128/256, PRF-HMAC-SHA256, HMAC-SHA256-128, MODP2048; unauthenticated selection"
        ),
    ))
}
fn parse(reply: &[u8], cookie: [u8; 8], version: u8, nat_t: bool) -> Result<Vec<Record>, Error> {
    let bytes = if nat_t {
        if !reply.starts_with(&[0; 4]) {
            return Err(Error::InvalidResponse);
        }
        &reply[4..]
    } else {
        reply
    };
    if bytes.len() < 28
        || bytes.len() > 8192
        || bytes[..8] != cookie
        || bytes[17] != version
        || bytes[18] != if version == 0x10 { 2 } else { 34 }
        || bytes[19] != if version == 0x10 { 0 } else { 0x20 }
        || bytes[20..24] != [0; 4]
        || u32::from_be_bytes(bytes[24..28].try_into().unwrap()) as usize != bytes.len()
    {
        return Err(Error::InvalidResponse);
    }
    let mut kind = bytes[16];
    let mut at = 28;
    let mut count = 0;
    let mut records = Vec::new();
    let mut sa = false;
    let mut key = false;
    let mut nonce = false;
    let mut notification = false;
    while kind != 0 {
        count += 1;
        if count > 32 {
            return Err(Error::ByteLimit);
        }
        let prefix = bytes.get(at..at + 4).ok_or(Error::InvalidResponse)?;
        let size = u16::from_be_bytes([prefix[2], prefix[3]]) as usize;
        if size < 4 || version == 0x10 && prefix[1] != 0 || version == 0x20 && prefix[1] & 0x7f != 0
        {
            return Err(Error::InvalidResponse);
        }
        let body = bytes.get(at + 4..at + size).ok_or(Error::InvalidResponse)?;
        at += size;
        match (version, kind) {
            (0x10, 1) | (0x20, 33) => {
                if sa {
                    return Err(Error::InvalidResponse);
                }
                records.push(if version == 0x10 {
                    v1_sa(body)?
                } else {
                    v2_sa(body)?
                });
                sa = true;
            }
            (0x10, 13) | (0x20, 43) => {
                if records
                    .iter()
                    .filter(|record| record.name == "vendor_id_advertisement")
                    .count()
                    == 16
                {
                    return Err(Error::ByteLimit);
                }
                records.push(vendor(body)?);
            }
            (0x20, 34) => {
                if key || body.len() != 260 || body[..4] != [0, 14, 0, 0] {
                    return Err(Error::InvalidResponse);
                }
                key = true;
            }
            (0x20, 40) => {
                if nonce || !(16..=256).contains(&body.len()) {
                    return Err(Error::InvalidResponse);
                }
                nonce = true;
            }
            (0x20, 41) => {
                if body.len() < 4 || body[0] != 0 || body[1] != 0 {
                    return Err(Error::InvalidResponse);
                }
                let code = u16::from_be_bytes([body[2], body[3]]);
                records.push(record(
                    "IKEv2_notify",
                    format!("{code}; unauthenticated response; no policy-strength claim"),
                ));
                notification = true;
            }
            (0x10, 11) => {
                if body.len() < 8 || body[5] as usize > body.len() - 8 {
                    return Err(Error::InvalidResponse);
                }
                let code = u16::from_be_bytes([body[6], body[7]]);
                records.push(record(
                    "IKEv1_notify",
                    format!("{code}; unauthenticated response"),
                ));
                notification = true;
            }
            (0x20, _) if prefix[1] & 0x80 != 0 => return Err(Error::InvalidResponse),
            _ => (),
        }
        kind = prefix[0];
    }
    if at != bytes.len()
        || !sa && !notification
        || sa && bytes[8..16] == [0; 8]
        || version == 0x20 && sa && (!key || !nonce)
    {
        return Err(Error::InvalidResponse);
    }
    records.insert(
        0,
        record(
            "protocol_version",
            if version == 0x10 { "IKEv1" } else { "IKEv2" }.into(),
        ),
    );
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    probe_profile_on(endpoint, endpoint.address.port() == 4500, timeout, active)
}
pub fn probe_profile_on(
    endpoint: Endpoint<'_>,
    nat_t: bool,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let result = (|| {
        if endpoint.tls || !endpoint.is_unicast() {
            return Err(Error::InvalidResponse);
        }
        if !active() {
            return Err(Error::Cancelled);
        }
        let deadline = crate::native_wire::deadline(timeout);
        let mut random = [0u8; 48];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut file| file.read_exact(&mut random))
            .map_err(|_| Error::Crypto)?;
        let first: [u8; 8] = random[..8].try_into().unwrap();
        let second: [u8; 8] = random[8..16].try_into().unwrap();
        if first == [0; 8] || second == [0; 8] || first == second {
            return Err(Error::Crypto);
        }
        let public = public_group14()?;
        let nonce: &[u8; 32] = random[16..].try_into().unwrap();
        let mut session = Datagram::connect(endpoint, deadline, active)?;
        session.send(&v2_request(second, nonce, &public, nat_t))?;
        session.send(&v1_request(first, nat_t))?;
        let mut records = Vec::new();
        let mut versions = BTreeSet::new();
        for _ in 0..8 {
            let reply = match session.receive() {
                Ok(reply) => reply,
                Err(error) => {
                    if records.is_empty() {
                        return Err(error);
                    }
                    break;
                }
            };
            for (cookie, version) in [(second, 0x20), (first, 0x10)] {
                if !versions.contains(&version)
                    && let Ok(values) = parse(&reply, cookie, version, nat_t)
                {
                    versions.insert(version);
                    records.extend(values);
                }
            }
            if versions.len() == 2 {
                break;
            }
        }
        if records.is_empty() {
            Err(Error::InvalidResponse)
        } else {
            Ok((records, versions.contains(&0x20)))
        }
    })();
    match result {
        Ok((records,v2))=>UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:if v2{"IKEv2"}else{"IKEv1"}.into(),records,evidence:"Two pinned cancellable UDP proposals: expanded IKEv1 Main Mode SA profiles and IKEv2 SA_INIT with a fresh MODP2048 public key and random nonce. Exact cookie, version, exchange, flags, message ID, lengths, selected offered transforms and bounded payload chaining are validated. Both returned version advertisements are retained. Known exact vendor IDs or tightly bounded product/version tokens are labeled unauthenticated advertisements; unknown IDs retain only length and SHA256. No Aggressive Mode, identity/password, authentication continuation, shared-secret/key derivation, phase2, fragmentation, NAT negotiation, returned endpoint or credential validation occurs. UDP4500 marker is framing only".into()},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"IKE (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete correlated supported IKE response; silence, notifications, unknown vendor IDs or unsupported profiles never establish peer identity or secure policy".into()},
    }
}
#[cfg(test)]
#[path = "native_ike_tests.rs"]
mod tests;
