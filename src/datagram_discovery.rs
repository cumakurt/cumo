// SPDX-License-Identifier: AGPL-3.0-only
//! Correlated unauthenticated SNMP engine, IKEv1/IKEv2 and QUIC discovery.
use crate::advanced::{Record, UdpObservation};
use crate::native_wire::Endpoint;
use std::time::Duration;
fn ber(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    if body.len() < 128 {
        out.push(body.len() as u8);
    } else {
        out.extend([0x82, (body.len() >> 8) as u8, body.len() as u8]);
    }
    out.extend(body);
    out
}
fn int(value: u32) -> Vec<u8> {
    let mut b = vec![0];
    b.extend(value.to_be_bytes());
    ber(2, &b)
}
fn join(parts: &[Vec<u8>]) -> Vec<u8> {
    parts.concat()
}
pub fn query(port: u16, nonce: [u8; 8]) -> Option<Vec<u8>> {
    let id = u32::from_be_bytes(nonce[4..8].try_into().ok()?) & 0x7fffffff;
    match port {
        161 => {
            let global = ber(0x30, &join(&[int(id), int(4096), ber(4, &[4]), int(3)]));
            let security = ber(
                4,
                &ber(
                    0x30,
                    &join(&[
                        ber(4, &[]),
                        int(0),
                        int(0),
                        ber(4, &[]),
                        ber(4, &[]),
                        ber(4, &[]),
                    ]),
                ),
            );
            let pdu = ber(0xa0, &join(&[int(id), int(0), int(0), ber(0x30, &[])]));
            let scoped = ber(0x30, &join(&[ber(4, &[]), ber(4, &[]), pdu]));
            Some(ber(0x30, &join(&[int(3), global, security, scoped])))
        }
        443 => {
            let mut p = vec![0xc0, 0x0a, 0x0a, 0x0a, 0x0a, 8];
            p.extend(nonce);
            p.push(8);
            p.extend(nonce.map(|b| b ^ 0xa5));
            p.resize(1200, 0);
            Some(p)
        }
        500 | 4500 => Some(ikev2_request(nonce, port == 4500)),
        _ => None,
    }
}
fn ikev2_request(nonce: [u8; 8], nat_t_marker: bool) -> Vec<u8> {
    // One unencrypted IKE_SA_INIT. No keys are derived and no authentication follows.
    let transform = |last: u8, kind: u8, id: u16, attribute: bool| {
        let mut t = vec![last, 0, 0, if attribute { 12 } else { 8 }, kind, 0];
        t.extend(id.to_be_bytes());
        if attribute {
            t.extend([0x80, 0x0e, 0x01, 0x00]);
        }
        t
    };
    let transforms = join(&[
        transform(3, 1, 12, true),
        transform(3, 2, 5, false),
        transform(3, 3, 12, false),
        transform(0, 4, 14, false),
    ]);
    let mut proposal = vec![0, 0, 0, (8 + transforms.len()) as u8, 1, 1, 0, 4];
    proposal.extend(transforms);
    let mut sa = vec![34, 0, 0, (4 + proposal.len()) as u8];
    sa.extend(proposal);
    let mut ke = vec![40, 0, 1, 8, 0, 14, 0, 0];
    ke.resize(264, 0);
    ke[263] = 2;
    let mut random = vec![0, 0, 0, 36];
    for n in 0..32 {
        random.push(nonce[n % 8].wrapping_add(n as u8));
    }
    let length = 28 + sa.len() + ke.len() + random.len();
    let mut p = nonce.to_vec();
    p.extend([0; 8]);
    p.extend([33, 0x20, 34, 8]);
    p.extend([0; 4]);
    p.extend((length as u32).to_be_bytes());
    p.extend(sa);
    p.extend(ke);
    p.extend(random);
    if nat_t_marker {
        let mut natt = vec![0; 4];
        natt.extend(p);
        natt
    } else {
        p
    }
}
fn tlv<'a>(input: &mut &'a [u8], tag: u8) -> Option<&'a [u8]> {
    if input.len() < 2 || input[0] != tag {
        return None;
    }
    let mut offset = 2;
    let first = input[1];
    let length = if first < 128 {
        usize::from(first)
    } else {
        let n = usize::from(first & 127);
        if n == 0 || n > 2 || input.len() < 2 + n {
            return None;
        }
        offset += n;
        input[2..2 + n]
            .iter()
            .fold(0usize, |v, b| v * 256 + usize::from(*b))
    };
    let out = input.get(offset..offset.checked_add(length)?)?;
    *input = &input[offset + length..];
    Some(out)
}
fn number(input: &mut &[u8]) -> Option<u32> {
    let b = tlv(input, 2)?;
    if b.is_empty() || b.len() > 5 || b[0] & 128 != 0 {
        return None;
    }
    let mut n = 0u32;
    for byte in b {
        n = n.checked_mul(256)?.checked_add(u32::from(*byte))?;
    }
    Some(n)
}
pub fn classify(port: u16, request: &[u8], reply: &[u8]) -> Option<UdpObservation> {
    if reply.len() > 8192 {
        return None;
    }
    let mut records = Vec::new();
    let protocol = match port {
        161 => {
            let mut req = request;
            let mut req = tlv(&mut req, 0x30)?;
            if number(&mut req)? != 3 {
                return None;
            }
            let mut req_global = tlv(&mut req, 0x30)?;
            let id = number(&mut req_global)?;
            let mut envelope = reply;
            let mut input = tlv(&mut envelope, 0x30)?;
            if !envelope.is_empty() {
                return None;
            }
            if number(&mut input)? != 3 {
                return None;
            }
            let mut global = tlv(&mut input, 0x30)?;
            if number(&mut global)? != id {
                return None;
            }
            let maximum = number(&mut global)?;
            let flags = tlv(&mut global, 4)?;
            if !(484..=0x7fffffff).contains(&maximum)
                || flags.len() != 1
                || flags[0] & !4 != 0
                || number(&mut global)? != 3
                || !global.is_empty()
            {
                return None;
            }
            let security = tlv(&mut input, 4)?;
            let mut security_envelope = security;
            let mut security = tlv(&mut security_envelope, 0x30)?;
            if !security_envelope.is_empty() {
                return None;
            }
            let engine = tlv(&mut security, 4)?;
            if engine.len() < 5 || engine.len() > 32 {
                return None;
            }
            let boots = number(&mut security)?;
            let time = number(&mut security)?;
            if boots > 0x7fffffff
                || time > 0x7fffffff
                || tlv(&mut security, 4)?.len() > 32
                || !tlv(&mut security, 4)?.is_empty()
                || !tlv(&mut security, 4)?.is_empty()
                || !security.is_empty()
            {
                return None;
            }
            let mut scoped = tlv(&mut input, 0x30)?;
            tlv(&mut scoped, 4)?;
            tlv(&mut scoped, 4)?;
            let pdu_tag = *scoped.first()?;
            if ![0xa8, 0xa2].contains(&pdu_tag) {
                return None;
            }
            let mut pdu = tlv(&mut scoped, pdu_tag)?;
            let request_id = number(&mut pdu)?;
            if (pdu_tag == 0xa2 && request_id != id)
                || (pdu_tag == 0xa8 && ![0, id].contains(&request_id))
            {
                return None;
            }
            let error = number(&mut pdu)?;
            let error_index = number(&mut pdu)?;
            if error > 18 || error_index > 0x7fffffff {
                return None;
            }
            let mut bindings = tlv(&mut pdu, 0x30)?;
            let mut count = 0;
            while !bindings.is_empty() {
                count += 1;
                if count > 64 {
                    return None;
                }
                let mut binding = tlv(&mut bindings, 0x30)?;
                let oid = tlv(&mut binding, 6)?;
                if oid.is_empty() || oid.len() > 128 || oid.last()? & 0x80 != 0 {
                    return None;
                }
                let tag = *binding.first()?;
                if ![
                    2, 4, 5, 6, 0x40, 0x41, 0x42, 0x43, 0x44, 0x46, 0x80, 0x81, 0x82,
                ]
                .contains(&tag)
                {
                    return None;
                }
                let value = tlv(&mut binding, tag)?;
                if (matches!(tag, 5 | 0x80..=0x82) && !value.is_empty()) || !binding.is_empty() {
                    return None;
                }
            }
            if !pdu.is_empty() || !scoped.is_empty() || !input.is_empty() {
                return None;
            }

            {
                records.push(Record {
                    kind: "SNMPv3".into(),
                    name: "enterprise_id".into(),
                    value: (u32::from_be_bytes(engine[..4].try_into().ok()?) & 0x7fffffff)
                        .to_string(),
                });
            }
            records.push(Record {
                kind: "SNMPv3".into(),
                name: "engine_boots".into(),
                value: boots.to_string(),
            });
            records.push(Record {
                kind: "SNMPv3".into(),
                name: "engine_time_seconds".into(),
                value: time.to_string(),
            });
            records.extend(crate::native_snmp::engine(engine)?);
            if error != 0 {
                records.push(Record {
                    kind: "SNMPv3".into(),
                    name: "pdu_error_status".into(),
                    value: error.to_string(),
                });
            }
            "SNMPv3"
        }
        443 => {
            if request.len() < 23
                || reply.len() < 23
                || reply[0] & 0x80 == 0
                || reply[1..5] != [0, 0, 0, 0]
                || reply[5] != 8
                || reply[6..14] != request[15..23]
                || reply[14] != 8
                || reply[15..23] != request[6..14]
                || !(reply.len() - 23).is_multiple_of(4)
            {
                return None;
            }
            for chunk in reply[23..].chunks_exact(4).take(32) {
                records.push(Record {
                    kind: "QUIC".into(),
                    name: "supported_version".into(),
                    value: format!("0x{:08x}", u32::from_be_bytes(chunk.try_into().ok()?)),
                });
            }
            if records.is_empty() {
                return None;
            }
            "QUIC"
        }
        500 | 4500 => {
            let offset = if port == 4500 {
                if !reply.starts_with(&[0; 4]) {
                    return None;
                }
                4
            } else {
                0
            };
            let req = request.get(offset..)?;
            let r = reply.get(offset..)?;
            if req.len() < 28
                || r.len() < 28
                || r[..8] != req[..8]
                || r[17] >> 4 != 2
                || r[18] != 34
                || r[19] & 0x20 == 0
                || r[20..24] != req[20..24]
                || u32::from_be_bytes(r[24..28].try_into().ok()?) as usize != r.len()
            {
                return None;
            }
            records.push(Record {
                kind: "IKE".into(),
                name: "version".into(),
                value: "2".into(),
            });
            "IKEv2"
        }
        _ => return None,
    };
    Some(UdpObservation {
        port,
        status: "responded".into(),
        protocol: protocol.into(),
        evidence: format!(
            "Correlated {protocol} discovery reply; no authentication, key derivation or follow-up session"
        ),
        records,
    })
}

/// Extended IKE inventory uses the fresh-key provider implementation.
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    crate::native_ike::probe_on(endpoint, timeout, active)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;
    // IKEv1 Main Mode discovery.
    //
    // Primary references:
    // - RFC 2408 section 3.1 (ISAKMP header, exchange type 2 = Identity
    //   Protection, flags: 0x01 Encryption, 0x02 Commit, 0x04 Authentication
    //   Only; there is no request/response flag in ISAKMP), section 3.2
    //   (generic payload header), section 3.3 (attribute format: AF=0 is TLV,
    //   AF=1 is a two-octet Type/Value pair), section 3.4 (SA payload with DOI
    //   and Situation), section 3.5 (Proposal) and section 3.6 (Transform).
    // - RFC 2409 section 5 (Main Mode first message: HDR, SA) and Appendix A
    //   (attribute classes: Encryption 1, Hash 2, Authentication 3, Group 4,
    //   Life Type 11, Life Duration 12; 3DES-CBC encryption value 5, SHA
    //   hash value 2, pre-shared key value 1, 1024-bit MODP group value 2,
    //   Life Type seconds value 1).
    // - RFC 2407 sections 4.1/4.2 and 4.4: IPsec DOI 1, SIT_IDENTITY_ONLY
    //   0x01, Protocol ID PROTO_ISAKMP 1 and Transform ID KEY_IKE 1.
    // - RFC 3602 sections 5.1 and 7: IANA assigned Phase 1 Encryption
    //   Algorithm ID 7 to AES-CBC; section 5.3 requires the Key Length
    //   attribute (14) in a Phase 1 exchange because AES has a variable key
    //   length.  AES-128 therefore advertises Encryption=7 and Key Length=128.
    //
    // The probe deliberately offers only two transforms in one proposal and
    // never continues the exchange.
    const ISAKMP_HEADER_LEN: usize = 28;
    const ISAKMP_NEXT_NONE: u8 = 0;
    const ISAKMP_NEXT_SA: u8 = 1;
    const ISAKMP_NEXT_TRANSFORM: u8 = 3;
    const ISAKMP_NEXT_NOTIFY: u8 = 11;
    const ISAKMP_EXCHANGE_IDENTITY_PROTECTION: u8 = 2;
    const ISAKMP_EXCHANGE_INFORMATIONAL: u8 = 5;
    const IKEV1_VERSION: u8 = 0x10;
    const ISAKMP_PROTOCOL_ISAKMP: u8 = 1;
    const IKE_TRANSFORM_KEY_IKE: u8 = 1;
    const IKE_ATTRIBUTE_ENCRYPTION: u16 = 1;
    const IKE_ATTRIBUTE_HASH: u16 = 2;
    const IKE_ATTRIBUTE_AUTHENTICATION: u16 = 3;
    const IKE_ATTRIBUTE_GROUP: u16 = 4;
    const IKE_ATTRIBUTE_LIFE_TYPE: u16 = 11;
    const IKE_ATTRIBUTE_LIFE_DURATION: u16 = 12;
    const IKE_ATTRIBUTE_KEY_LENGTH: u16 = 14;
    const IKE_ENCRYPTION_3DES_CBC: u32 = 5;
    const IKE_ENCRYPTION_AES_CBC: u32 = 7;
    const IKE_HASH_SHA1: u32 = 2;
    const IKE_AUTHENTICATION_PRE_SHARED_KEY: u32 = 1;
    const IKE_GROUP_1024_MODP: u32 = 2;
    const IKE_LIFE_TYPE_SECONDS: u32 = 1;
    const IKE_LIFE_DURATION_SECONDS: u32 = 28_800;
    const IKE_AES_KEY_LENGTH_BITS: u32 = 128;
    const IPSEC_DOI: u32 = 1;
    const SIT_IDENTITY_ONLY: u32 = 1;
    const MAX_IKEV1_PROPOSALS: usize = 8;
    const MAX_IKEV1_TRANSFORMS: usize = 64;
    const MAX_IKEV1_ATTRIBUTES: usize = 64;
    const MAX_IKEV1_ENCRYPTION_VALUES: usize = 8;
    const IKEV1_SCOPE: &str = "One bounded IKEv1 ISAKMP Main Mode SA proposal (3DES-CBC and AES-128-CBC transforms) with a fresh initiator cookie; a correlated response only advertises IKEv1 acceptance and offered transform classes, not policy strength, PSK/certificate validity, peer identity, installed vendor/version or a vulnerability; no phase-2, authentication, credential, key derivation, fragmentation (NAT-T) or retransmission (the fixed four-octet non-ESP marker on UDP 4500 is framing only); silence stays unknown";

    #[derive(Debug, PartialEq, Eq)]
    enum Ikev1Outcome {
        Accepted { protocol: u8, encryption: Vec<u16> },
        Rejected,
        Unrelated,
    }

    /// UDP 4500 carries a fixed four-octet non-ESP marker before ISAKMP
    /// (RFC 3948 section 2.2).  This is framing only, not NAT-T negotiation.
    fn ikev1_offset(port: u16) -> usize {
        if port == 4500 { 4 } else { 0 }
    }

    fn ikev1_tlv_attribute(kind: u16, value: u32) -> Vec<u8> {
        // AF=0 selects TLV in RFC 2408 section 3.3.  Integer values are sent in
        // network byte order, four octets wide.  RFC 2409 Appendix A labels the
        // numeric classes "basic" (Type/Value); this probe uses the TLV form
        // required by its wire contract, and the response parser accepts both
        // forms because RFC 2409 explicitly permits either on the return path.
        let mut bytes = Vec::with_capacity(8);
        bytes.extend(kind.to_be_bytes());
        bytes.extend(4u16.to_be_bytes());
        bytes.extend(value.to_be_bytes());
        bytes
    }

    fn ikev1_transform(number: u8, next: u8, attributes: &[Vec<u8>]) -> Vec<u8> {
        let body = attributes.concat();
        let mut bytes = Vec::with_capacity(8 + body.len());
        bytes.push(next);
        bytes.push(0);
        bytes.extend(((8 + body.len()) as u16).to_be_bytes());
        bytes.push(number);
        bytes.push(IKE_TRANSFORM_KEY_IKE);
        bytes.extend([0, 0]);
        bytes.extend(body);
        bytes
    }

    fn ikev1_transform_attributes(encryption: u32, key_length: Option<u32>) -> Vec<Vec<u8>> {
        let mut attributes = vec![
            ikev1_tlv_attribute(IKE_ATTRIBUTE_ENCRYPTION, encryption),
            ikev1_tlv_attribute(IKE_ATTRIBUTE_HASH, IKE_HASH_SHA1),
            ikev1_tlv_attribute(
                IKE_ATTRIBUTE_AUTHENTICATION,
                IKE_AUTHENTICATION_PRE_SHARED_KEY,
            ),
            ikev1_tlv_attribute(IKE_ATTRIBUTE_GROUP, IKE_GROUP_1024_MODP),
            ikev1_tlv_attribute(IKE_ATTRIBUTE_LIFE_TYPE, IKE_LIFE_TYPE_SECONDS),
            ikev1_tlv_attribute(IKE_ATTRIBUTE_LIFE_DURATION, IKE_LIFE_DURATION_SECONDS),
        ];
        if let Some(bits) = key_length {
            attributes.push(ikev1_tlv_attribute(IKE_ATTRIBUTE_KEY_LENGTH, bits));
        }
        attributes
    }

    fn ikev1_request(cookie: [u8; 8], nat_t_marker: bool) -> Vec<u8> {
        let transform_1 = ikev1_transform(
            1,
            ISAKMP_NEXT_TRANSFORM,
            &ikev1_transform_attributes(IKE_ENCRYPTION_3DES_CBC, None),
        );
        let transform_2 = ikev1_transform(
            2,
            ISAKMP_NEXT_NONE,
            &ikev1_transform_attributes(IKE_ENCRYPTION_AES_CBC, Some(IKE_AES_KEY_LENGTH_BITS)),
        );
        let transforms = [transform_1, transform_2].concat();
        let mut proposal = vec![0, 0];
        proposal.extend(((8 + transforms.len()) as u16).to_be_bytes());
        proposal.extend([1, ISAKMP_PROTOCOL_ISAKMP, 0, 2]);
        proposal.extend(transforms);
        let mut sa = vec![0, 0];
        sa.extend(((12 + proposal.len()) as u16).to_be_bytes());
        sa.extend(IPSEC_DOI.to_be_bytes());
        sa.extend(SIT_IDENTITY_ONLY.to_be_bytes());
        sa.extend(proposal);
        let total = ISAKMP_HEADER_LEN + sa.len();
        let mut packet = Vec::with_capacity(total);
        packet.extend(cookie);
        packet.extend([0; 8]);
        packet.push(ISAKMP_NEXT_SA);
        packet.push(IKEV1_VERSION);
        packet.push(ISAKMP_EXCHANGE_IDENTITY_PROTECTION);
        packet.push(0);
        packet.extend([0; 4]);
        packet.extend((total as u32).to_be_bytes());
        packet.extend(sa);
        if nat_t_marker {
            let mut framed = vec![0; 4];
            framed.extend(packet);
            framed
        } else {
            packet
        }
    }

    /// Parse the DOI, Situation, proposals, transforms and transform attributes
    /// of an IKE SA payload.  Every loop is bounded and every length is checked
    /// against the remaining datagram before it is used.
    fn parse_ikev1_sa(mut body: &[u8]) -> Option<(u8, Vec<u16>)> {
        if body.len() < 8 {
            return None;
        }
        let doi = u32::from_be_bytes(body[..4].try_into().ok()?);
        let situation = u32::from_be_bytes(body[4..8].try_into().ok()?);
        // RFC 2409 section 4 allows an ISAKMP SA with DOI and Situation zero in
        // addition to the IPsec DOI identity-only pair.
        if !matches!(doi, 0 | IPSEC_DOI) || !matches!(situation, 0 | SIT_IDENTITY_ONLY) {
            return None;
        }
        body = &body[8..];
        let mut proposals = 0;
        let mut transforms_seen = 0;
        let mut protocol = None;
        let mut encryption = Vec::new();
        while !body.is_empty() {
            proposals += 1;
            if proposals > MAX_IKEV1_PROPOSALS || body.len() < 8 {
                return None;
            }
            let next = body[0];
            let length = usize::from(u16::from_be_bytes(body[2..4].try_into().ok()?));
            if length < 8 || length > body.len() {
                return None;
            }
            let proposal = &body[..length];
            let protocol_id = proposal[5];
            let spi_size = usize::from(proposal[6]);
            let transform_count = usize::from(proposal[7]);
            if protocol_id != ISAKMP_PROTOCOL_ISAKMP
                || spi_size > 16
                || transform_count == 0
                || 8 + spi_size > proposal.len()
            {
                return None;
            }
            protocol.get_or_insert(protocol_id);
            let mut transforms = &proposal[8 + spi_size..];
            let mut count = 0;
            while !transforms.is_empty() {
                count += 1;
                transforms_seen += 1;
                if count > transform_count
                    || transforms_seen > MAX_IKEV1_TRANSFORMS
                    || transforms.len() < 8
                {
                    return None;
                }
                let transform_length =
                    usize::from(u16::from_be_bytes(transforms[2..4].try_into().ok()?));
                if transform_length < 8 || transform_length > transforms.len() {
                    return None;
                }
                let transform = &transforms[..transform_length];
                // Only KEY_IKE transforms belong to an ISAKMP SA proposal.
                if transform[5] != IKE_TRANSFORM_KEY_IKE || transform[6] != 0 || transform[7] != 0 {
                    return None;
                }
                parse_ikev1_attributes(&transform[8..], &mut encryption)?;
                transforms = &transforms[transform_length..];
            }
            if count != transform_count {
                return None;
            }
            // A proposal chains to another proposal (2) or ends the SA (0).
            if next != ISAKMP_NEXT_NONE && next != 2 {
                return None;
            }
            body = &body[length..];
        }
        if transforms_seen == 0 {
            return None;
        }
        encryption.sort_unstable();
        encryption.dedup();
        encryption.truncate(MAX_IKEV1_ENCRYPTION_VALUES);
        Some((protocol?, encryption))
    }

    fn parse_ikev1_attributes(mut body: &[u8], encryption: &mut Vec<u16>) -> Option<()> {
        let mut seen = 0;
        while !body.is_empty() {
            seen += 1;
            if seen > MAX_IKEV1_ATTRIBUTES || body.len() < 4 {
                return None;
            }
            let raw_type = u16::from_be_bytes(body[..2].try_into().ok()?);
            let attribute_type = raw_type & 0x7fff;
            let (value, consumed) = if raw_type & 0x8000 != 0 {
                // AF=1: two-octet Type/Value pair, no length field.
                (
                    Some(u32::from(u16::from_be_bytes(body[2..4].try_into().ok()?))),
                    4,
                )
            } else {
                let length = usize::from(u16::from_be_bytes(body[2..4].try_into().ok()?));
                if length > body.len() - 4 {
                    return None;
                }
                let value = &body[4..4 + length];
                let numeric = if (1..=4).contains(&length) {
                    Some(
                        value
                            .iter()
                            .fold(0u32, |acc, byte| (acc << 8) | u32::from(*byte)),
                    )
                } else {
                    None
                };
                (numeric, 4 + length)
            };
            if attribute_type == IKE_ATTRIBUTE_ENCRYPTION
                && let Some(value) = value
                && value <= u32::from(u16::MAX)
            {
                encryption.push(value as u16);
            }
            body = &body[consumed..];
        }
        Some(())
    }

    fn classify_ikev1(port: u16, request: &[u8], reply: &[u8]) -> Ikev1Outcome {
        let offset = ikev1_offset(port);
        if offset == 4 && (reply.len() < 4 || reply[..4] != [0; 4]) {
            return Ikev1Outcome::Unrelated;
        }
        let (Some(request), Some(reply)) = (request.get(offset..), reply.get(offset..)) else {
            return Ikev1Outcome::Unrelated;
        };
        if request.len() < ISAKMP_HEADER_LEN
            || reply.len() < ISAKMP_HEADER_LEN
            || reply.len() > 8192
            || reply[..8] != request[..8]
            || reply[17] >> 4 != 1
            || reply[20..24] != [0; 4]
            || u32::from_be_bytes([reply[24], reply[25], reply[26], reply[27]]) as usize
                != reply.len()
        {
            return Ikev1Outcome::Unrelated;
        }
        // RFC 2408 section 3.1 defines only E (0x01), C (0x02) and A (0x04).
        // A clear Main Mode SA response sets none of them; 0x01 is the
        // encryption bit, not an IKEv2-style response bit.
        if reply[19] != 0 {
            return Ikev1Outcome::Unrelated;
        }
        if reply[18] == ISAKMP_EXCHANGE_INFORMATIONAL || reply[16] == ISAKMP_NEXT_NOTIFY {
            return Ikev1Outcome::Rejected;
        }
        if reply[18] != ISAKMP_EXCHANGE_IDENTITY_PROTECTION || reply[16] != ISAKMP_NEXT_SA {
            return Ikev1Outcome::Unrelated;
        }
        let sa = &reply[ISAKMP_HEADER_LEN..];
        if sa.len() < 4 || sa[1] != 0 {
            return Ikev1Outcome::Unrelated;
        }
        let sa_length = usize::from(u16::from_be_bytes([sa[2], sa[3]]));
        // Trailing payloads (for example a Vendor ID) may follow the SA payload;
        // they are ignored rather than parsed or reported.
        if sa_length < 4 || sa_length > sa.len() {
            return Ikev1Outcome::Unrelated;
        }
        match parse_ikev1_sa(&sa[4..sa_length]) {
            Some((protocol, encryption)) => Ikev1Outcome::Accepted {
                protocol,
                encryption,
            },
            None => Ikev1Outcome::Unrelated,
        }
    }

    fn ikev1_observation(port: u16, protocol: u8, encryption: &[u16]) -> UdpObservation {
        let mut records = vec![
            Record {
                kind: "IKE".into(),
                name: "version".into(),
                value: "1".into(),
            },
            Record {
                kind: "IKE".into(),
                name: "protocol_id".into(),
                value: protocol.to_string(),
            },
        ];
        if !encryption.is_empty() {
            records.push(Record {
                kind: "IKE".into(),
                name: "encryption_algorithm_ids".into(),
                value: encryption
                    .iter()
                    .map(u16::to_string)
                    .collect::<Vec<_>>()
                    .join(","),
            });
        }
        UdpObservation {
            port,
            status: "responded".into(),
            protocol: "IKEv1".into(),
            records,
            evidence: format!(
                "Correlated IKEv1 Main Mode SA response with the exact initiator cookie, major version 1, exchange type 2, clear flags, zero message ID and a matching ISAKMP length; one SA payload with a numeric protocol and at least one transform was parsed. {IKEV1_SCOPE}. Exactly one IKEv1 request was sent and at most two datagrams were received per port; no second IKEv1 message was sent"
            ),
        }
    }

    fn ikev1_failure(port: u16, reason: &str) -> UdpObservation {
        UdpObservation {
            port,
            status: "unknown".into(),
            protocol: "IKE (unverified)".into(),
            records: vec![],
            evidence: format!(
                "IKEv1 discovery not assessed: {reason}; no version, transform, peer identity or policy claim was derived"
            ),
        }
    }

    fn fresh_cookie() -> [u8; 8] {
        let mut cookie = [0u8; 8];
        if let Ok(mut source) = std::fs::File::open("/dev/urandom")
            && std::io::Read::read_exact(&mut source, &mut cookie).is_ok()
            && cookie != [0; 8]
        {
            return cookie;
        }
        // Portable fallback for platforms without the random device.  The value
        // only correlates this unauthenticated probe; it is not a security key.
        use std::hash::BuildHasher;
        static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let sequence = SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(u128::from(sequence), |elapsed| elapsed.as_nanos());
        let mut cookie = std::hash::RandomState::new()
            .hash_one((nanos, sequence, std::process::id()))
            .to_be_bytes();
        if cookie == [0; 8] {
            cookie[7] = 1;
        }
        cookie
    }

    fn ikev1_note(
        accepted: Option<&(u8, Vec<u16>)>,
        rejected: bool,
        datagrams: usize,
    ) -> &'static str {
        if accepted.is_some() {
            "The bounded IKEv1 probe was also accepted, but the correlated IKEv2 version claim takes precedence"
        } else if rejected {
            "The bounded IKEv1 probe received a Notify or informational rejection; no IKEv1 version claim is derived"
        } else if datagrams > 0 {
            "The bounded IKEv1 probe received no correlated IKEv1 SA response; an uncorrelated datagram does not establish IKEv1"
        } else {
            "No IKEv1 response was observed; silence remains unknown"
        }
    }

    /// One IKEv1 Main Mode SA proposal plus the existing IKEv2 probe, sharing a
    /// single connected UDP socket, unchanged deadline and cancellation callback.
    /// At most two request datagrams (one per version) and at most two received
    /// datagrams are used; there is no retransmission.
    /// Transport body shared by the production port guard and loopback fixtures;
    /// `port` selects IKE framing while `endpoint.address` selects the peer socket.
    fn probe_ike(
        endpoint: Endpoint<'_>,
        port: u16,
        timeout: Duration,
        active: &mut dyn FnMut() -> bool,
    ) -> UdpObservation {
        if !endpoint.is_unicast() {
            return ikev1_failure(
                port,
                "selected endpoint is not a unicast address; no datagram was sent",
            );
        }
        if endpoint.tls {
            return ikev1_failure(
                port,
                "TLS is not supported on IKE discovery; no datagram was sent",
            );
        }
        if !active() {
            return ikev1_failure(port, "diagnostic cancelled before sending a probe");
        }
        let ikev2_cookie = fresh_cookie();
        let ikev1_cookie = fresh_cookie();
        if ikev2_cookie == ikev1_cookie {
            return ikev1_failure(port, "fresh distinct cookies could not be generated");
        }
        let ikev2 = ikev2_request(ikev2_cookie, port == 4500);
        let ikev1 = ikev1_request(ikev1_cookie, port == 4500);
        let deadline = Instant::now()
            .checked_add(timeout)
            .unwrap_or_else(Instant::now);
        let socket =
            match crate::net_policy::udp_bind(endpoint.interface, endpoint.address.is_ipv6()) {
                Ok(socket) => socket,
                Err(error) => {
                    return ikev1_failure(port, &format!("transport unavailable: {error}"));
                }
            };
        let address = match crate::net_policy::scoped_address(
            endpoint.address.ip(),
            endpoint.address.port(),
            endpoint.interface,
        ) {
            Ok(address) => address,
            Err(error) => return ikev1_failure(port, &format!("transport unavailable: {error}")),
        };
        if let Err(error) = socket.connect(address) {
            return ikev1_failure(port, &format!("transport unavailable: {error}"));
        }
        let budget = deadline.saturating_duration_since(Instant::now());
        if budget.is_zero() {
            return ikev1_failure(port, "diagnostic deadline expired before sending");
        }
        if socket.set_write_timeout(Some(budget)).is_err()
            || socket.set_read_timeout(Some(budget)).is_err()
        {
            return ikev1_failure(port, "transport timeout configuration failed");
        }
        // The IKEv2 request keeps its historical first position.
        if let Err(error) = socket.send(&ikev2) {
            return transport_failure(port, &error, "No IKEv1 datagram was sent");
        }
        if !active() {
            return ikev1_failure(port, "diagnostic cancelled before the IKEv1 request");
        }
        if let Err(error) = socket.send(&ikev1) {
            return transport_failure(port, &error, "The IKEv2 request had already been sent");
        }

        let mut ikev2_reply: Option<UdpObservation> = None;
        let mut ikev1_accept: Option<(u8, Vec<u16>)> = None;
        let mut ikev1_rejected = false;
        let mut datagrams = 0;
        let mut first_length: Option<usize> = None;
        for _ in 0..2 {
            if !active() {
                return ikev1_failure(port, "diagnostic cancelled while awaiting a reply");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                break;
            }
            if socket.set_read_timeout(Some(remaining)).is_err() {
                break;
            }
            let mut buffer = [0u8; 8192];
            match socket.recv(&mut buffer) {
                Ok(size) => {
                    datagrams += 1;
                    first_length.get_or_insert(size);
                    let reply = &buffer[..size];
                    if ikev2_reply.is_none()
                        && let Some(observation) = classify(port, &ikev2, reply)
                    {
                        ikev2_reply = Some(observation);
                    }
                    match classify_ikev1(port, &ikev1, reply) {
                        Ikev1Outcome::Accepted {
                            protocol,
                            encryption,
                        } => {
                            ikev1_accept = Some((protocol, encryption));
                        }
                        Ikev1Outcome::Rejected => ikev1_rejected = true,
                        Ikev1Outcome::Unrelated => {}
                    }
                    if ikev2_reply.is_some() || ikev1_accept.is_some() {
                        break;
                    }
                }
                Err(error) => {
                    if datagrams == 0 {
                        return transport_failure(port, &error, IKEV1_SCOPE);
                    }
                    break;
                }
            }
        }

        if let Some(mut observation) = ikev2_reply {
            observation.evidence = format!(
                "{}. {}. {IKEV1_SCOPE}",
                observation.evidence,
                ikev1_note(ikev1_accept.as_ref(), ikev1_rejected, datagrams)
            );
            return observation;
        }
        if let Some((protocol, encryption)) = ikev1_accept {
            return ikev1_observation(port, protocol, &encryption);
        }
        if datagrams > 0 {
            return UdpObservation {
                port,
                status: "responded".into(),
                protocol: "UDP (unverified)".into(),
                records: vec![],
                evidence: format!(
                    "Received {} bytes from the selected UDP endpoint. {}. {IKEV1_SCOPE}",
                    first_length.unwrap_or(0),
                    ikev1_note(None, ikev1_rejected, datagrams)
                ),
            };
        }
        UdpObservation {
            port,
            status: "unknown".into(),
            protocol: "UDP".into(),
            records: vec![],
            evidence: format!(
                "No UDP response; open/filtered/unsupported probe cannot be distinguished. {}. {IKEV1_SCOPE}",
                ikev1_note(None, ikev1_rejected, datagrams)
            ),
        }
    }

    fn transport_failure(port: u16, error: &std::io::Error, note: &str) -> UdpObservation {
        let timed_out = matches!(
            error.kind(),
            std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
        );
        UdpObservation {
            port,
            status: match error.kind() {
                std::io::ErrorKind::ConnectionRefused => "closed",
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock => "unknown",
                _ => "error",
            }
            .into(),
            protocol: "UDP".into(),
            records: vec![],
            evidence: if timed_out {
                format!(
                    "No UDP response; open/filtered/unsupported probe cannot be distinguished. {note}"
                )
            } else {
                format!("UDP probe: {error}. {note}")
            },
        }
    }

    #[test]
    fn truncated_requests_and_replies_never_match_or_panic() {
        for port in [443, 500, 4500] {
            let request = query(port, [7; 8]).unwrap();
            let reply = if port == 443 {
                let mut bytes = vec![0x80, 0, 0, 0, 0, 8];
                bytes.extend(&request[15..23]);
                bytes.push(8);
                bytes.extend(&request[6..14]);
                bytes.extend(1u32.to_be_bytes());
                bytes
            } else {
                let offset = usize::from(port == 4500) * 4;
                let mut bytes = request[..offset + 28].to_vec();
                bytes[offset + 19] |= 0x20;
                bytes[offset + 24..offset + 28].copy_from_slice(&28u32.to_be_bytes());
                bytes
            };
            assert!(classify(port, &request, &reply).is_some());
            let minimum_request = match port {
                443 => 23,
                500 => 28,
                _ => 32,
            };
            for len in 0..minimum_request {
                assert!(classify(port, &request[..len], &reply).is_none());
            }
            for len in 0..reply.len() {
                assert!(classify(port, &request, &reply[..len]).is_none());
            }
        }
    }
    #[test]
    fn quic_reverses_connection_ids_and_rejects_unrelated_packets() {
        let q = query(443, [7; 8]).unwrap();
        let mut r = vec![0x80, 0, 0, 0, 0, 8];
        r.extend(&q[15..23]);
        r.push(8);
        r.extend(&q[6..14]);
        r.extend(1u32.to_be_bytes());
        assert_eq!(classify(443, &q, &r).unwrap().protocol, "QUIC");
        r[6] ^= 1;
        assert!(classify(443, &q, &r).is_none());
    }
    #[test]
    fn ike_requires_matching_spi_response_flag_and_length() {
        let q = query(500, [5; 8]).unwrap();
        assert_eq!(
            q.len(),
            u32::from_be_bytes(q[24..28].try_into().unwrap()) as usize
        );
        let mut r = q[..28].to_vec();
        r[19] |= 0x20;
        r[24..28].copy_from_slice(&28u32.to_be_bytes());
        assert!(classify(500, &q, &r).is_some());
        r[0] ^= 1;
        assert!(classify(500, &q, &r).is_none());
    }
    #[test]
    fn snmp_engine_report_requires_matching_message_id_and_pdu() {
        let nonce = [2; 8];
        let q = query(161, nonce).unwrap();
        let id = u32::from_be_bytes(nonce[4..8].try_into().unwrap()) & 0x7fffffff;
        let global = ber(0x30, &join(&[int(id), int(4096), ber(4, &[0]), int(3)]));
        let security = ber(
            4,
            &ber(
                0x30,
                &join(&[
                    ber(4, &[0x80, 0, 0, 9, 1, 192, 0, 2, 9]),
                    int(4),
                    int(100),
                    ber(4, &[]),
                    ber(4, &[]),
                    ber(4, &[]),
                ]),
            ),
        );
        let pdu = ber(0xa8, &join(&[int(id), int(0), int(0), ber(0x30, &[])]));
        let scoped = ber(0x30, &join(&[ber(4, &[]), ber(4, &[]), pdu]));
        let response = ber(0x30, &join(&[int(3), global, security, scoped]));
        let observation = classify(161, &q, &response).unwrap();
        assert_eq!(observation.protocol, "SNMPv3");
        assert_eq!(observation.records[0].value, "9");
        assert!(
            observation
                .records
                .iter()
                .any(|record| record.name == "engine_id_data" && record.value == "192.0.2.9")
        );
        for end in 0..response.len() {
            assert!(classify(161, &q, &response[..end]).is_none());
        }
        let mut trailing = response.clone();
        trailing.push(0);
        assert!(classify(161, &q, &trailing).is_none());
        let wrong = query(161, [3; 8]).unwrap();
        assert!(classify(161, &wrong, &response).is_none());
    }
    #[test]
    fn malformed_ber_does_not_panic() {
        let q = query(161, [2; 8]).unwrap();
        for len in 0..q.len() {
            assert!(classify(161, &q, &q[..len]).is_none());
        }
    }

    fn ikev1_fixture_request() -> Vec<u8> {
        ikev1_request([1, 2, 3, 4, 5, 6, 7, 8], false)
    }

    fn ikev1_fixture_response(request: &[u8]) -> Vec<u8> {
        let transform = ikev1_transform(
            1,
            ISAKMP_NEXT_NONE,
            &ikev1_transform_attributes(IKE_ENCRYPTION_3DES_CBC, None),
        );
        let mut proposal = vec![0, 0];
        proposal.extend(((8 + transform.len()) as u16).to_be_bytes());
        proposal.extend([1, ISAKMP_PROTOCOL_ISAKMP, 0, 1]);
        proposal.extend(transform);
        let mut sa = vec![0, 0];
        sa.extend(((12 + proposal.len()) as u16).to_be_bytes());
        sa.extend(IPSEC_DOI.to_be_bytes());
        sa.extend(SIT_IDENTITY_ONLY.to_be_bytes());
        sa.extend(proposal);
        let total = ISAKMP_HEADER_LEN + sa.len();
        let mut reply = vec![0u8; ISAKMP_HEADER_LEN];
        reply[..8].copy_from_slice(&request[..8]);
        reply[8..16].copy_from_slice(&[0xbb; 8]);
        reply[16] = ISAKMP_NEXT_SA;
        reply[17] = IKEV1_VERSION;
        reply[18] = ISAKMP_EXCHANGE_IDENTITY_PROTECTION;
        reply[24..28].copy_from_slice(&(total as u32).to_be_bytes());
        reply.extend(sa);
        reply
    }

    fn ikev1_tlv_attributes(mut body: &[u8]) -> Vec<(u16, u32)> {
        let mut attributes = Vec::new();
        while !body.is_empty() {
            let kind = u16::from_be_bytes(body[..2].try_into().unwrap());
            assert_eq!(kind & 0x8000, 0, "fixture must use TLV attributes");
            let length = usize::from(u16::from_be_bytes(body[2..4].try_into().unwrap()));
            assert!((1..=4).contains(&length));
            let value = body[4..4 + length]
                .iter()
                .fold(0u32, |acc, byte| (acc << 8) | u32::from(*byte));
            attributes.push((kind, value));
            body = &body[4 + length..];
        }
        attributes
    }

    #[test]
    fn ikev1_main_mode_response_is_accepted_with_version_record() {
        let request = ikev1_fixture_request();
        let reply = ikev1_fixture_response(&request);
        assert_eq!(
            classify_ikev1(500, &request, &reply),
            Ikev1Outcome::Accepted {
                protocol: ISAKMP_PROTOCOL_ISAKMP,
                encryption: vec![IKE_ENCRYPTION_3DES_CBC as u16],
            }
        );
        let observation = ikev1_observation(500, ISAKMP_PROTOCOL_ISAKMP, &[5]);
        assert_eq!(observation.status, "responded");
        assert_eq!(observation.protocol, "IKEv1");
        assert!(observation.evidence.len() <= 1024);
        assert_eq!(observation.records.len(), 3);
        assert_eq!(observation.records[0].kind, "IKE");
        assert_eq!(observation.records[0].name, "version");
        assert_eq!(observation.records[0].value, "1");
        assert_eq!(observation.records[1].name, "protocol_id");
        assert_eq!(observation.records[1].value, "1");

        // A trailing Vendor ID after the SA payload is ignored, not reported.
        let mut with_vendor = reply.clone();
        with_vendor[28] = 13;
        let mut vendor = vec![0, 0];
        vendor.extend(8u16.to_be_bytes());
        vendor.extend([0xde, 0xad, 0xbe, 0xef]);
        with_vendor.extend(vendor);
        let total = with_vendor.len() as u32;
        with_vendor[24..28].copy_from_slice(&total.to_be_bytes());
        assert!(matches!(
            classify_ikev1(500, &request, &with_vendor),
            Ikev1Outcome::Accepted { .. }
        ));
    }

    #[test]
    fn ikev1_rejects_uncorrelated_or_malformed_headers() {
        let request = ikev1_fixture_request();
        let valid = ikev1_fixture_response(&request);
        assert!(matches!(
            classify_ikev1(500, &request, &valid),
            Ikev1Outcome::Accepted { .. }
        ));

        let mut wrong_cookie = valid.clone();
        wrong_cookie[0] ^= 1;
        assert_eq!(
            classify_ikev1(500, &request, &wrong_cookie),
            Ikev1Outcome::Unrelated
        );

        let mut wrong_version = valid.clone();
        wrong_version[17] = 0x20;
        assert_eq!(
            classify_ikev1(500, &request, &wrong_version),
            Ikev1Outcome::Unrelated
        );

        // ISAKMP has no response bit; 0x01 is the encryption bit and a clear
        // Main Mode SA response must not set it.
        let mut wrong_flag = valid.clone();
        wrong_flag[19] = 0x01;
        assert_eq!(
            classify_ikev1(500, &request, &wrong_flag),
            Ikev1Outcome::Unrelated
        );

        let mut wrong_length = valid.clone();
        wrong_length[27] = wrong_length[27].wrapping_add(1);
        assert_eq!(
            classify_ikev1(500, &request, &wrong_length),
            Ikev1Outcome::Unrelated
        );

        let mut wrong_exchange = valid.clone();
        wrong_exchange[18] = 4;
        assert_eq!(
            classify_ikev1(500, &request, &wrong_exchange),
            Ikev1Outcome::Unrelated
        );

        let mut wrong_message_id = valid.clone();
        wrong_message_id[23] = 1;
        assert_eq!(
            classify_ikev1(500, &request, &wrong_message_id),
            Ikev1Outcome::Unrelated
        );

        for length in 0..valid.len() {
            assert_eq!(
                classify_ikev1(500, &request, &valid[..length]),
                Ikev1Outcome::Unrelated
            );
        }
        assert_eq!(classify_ikev1(500, &request, &[]), Ikev1Outcome::Unrelated);

        // A malformed SA body after a valid header is never accepted.
        let mut truncated_sa = valid.clone();
        truncated_sa.truncate(ISAKMP_HEADER_LEN + 12);
        let truncated_length = truncated_sa.len() as u32;
        truncated_sa[24..28].copy_from_slice(&truncated_length.to_be_bytes());
        assert_eq!(
            classify_ikev1(500, &request, &truncated_sa),
            Ikev1Outcome::Unrelated
        );
    }

    #[test]
    fn ikev1_port_4500_requires_the_non_esp_marker() {
        let request = ikev1_request([9; 8], true);
        let mut reply = ikev1_fixture_response(&request[4..]);
        let mut framed = vec![0; 4];
        framed.extend(reply.clone());
        assert!(matches!(
            classify_ikev1(4500, &request, &framed),
            Ikev1Outcome::Accepted { .. }
        ));
        assert_eq!(
            classify_ikev1(4500, &request, &reply),
            Ikev1Outcome::Unrelated
        );
        let mut bad_marker = framed;
        bad_marker[0] = 1;
        assert_eq!(
            classify_ikev1(4500, &request, &bad_marker),
            Ikev1Outcome::Unrelated
        );
        reply.truncate(4);
        assert_eq!(
            classify_ikev1(4500, &request, &reply),
            Ikev1Outcome::Unrelated
        );
    }

    #[test]
    fn ikev1_notify_is_a_typed_rejection_not_a_version_claim() {
        let request = ikev1_fixture_request();
        let mut notify = vec![0u8; ISAKMP_HEADER_LEN];
        notify[..8].copy_from_slice(&request[..8]);
        notify[8..16].copy_from_slice(&[0xcc; 8]);
        notify[16] = ISAKMP_NEXT_NOTIFY;
        notify[17] = IKEV1_VERSION;
        notify[18] = ISAKMP_EXCHANGE_INFORMATIONAL;
        notify[24..28].copy_from_slice(&(ISAKMP_HEADER_LEN as u32).to_be_bytes());
        assert_eq!(
            classify_ikev1(500, &request, &notify),
            Ikev1Outcome::Rejected
        );

        let mut notify_in_phase_one = notify.clone();
        notify_in_phase_one[18] = ISAKMP_EXCHANGE_IDENTITY_PROTECTION;
        assert_eq!(
            classify_ikev1(500, &request, &notify_in_phase_one),
            Ikev1Outcome::Rejected
        );

        for length in 0..notify.len() {
            let _ = classify_ikev1(500, &request, &notify[..length]);
        }
    }

    #[test]
    fn ikev1_probe_request_is_a_well_formed_main_mode_sa_and_is_sent_once() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let address = server.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let (ikev2_length, _) = server.recv_from(&mut buffer).unwrap();
            assert!(ikev2_length >= ISAKMP_HEADER_LEN);
            assert_eq!(buffer[17] >> 4, 2, "the IKEv2 probe keeps its position");
            let (length, _) = server.recv_from(&mut buffer).unwrap();
            let request = &buffer[..length];
            assert_eq!(request[17], IKEV1_VERSION);
            assert_eq!(request[16], ISAKMP_NEXT_SA);
            assert_eq!(request[18], ISAKMP_EXCHANGE_IDENTITY_PROTECTION);
            assert_eq!(request[19], 0);
            assert_eq!(&request[20..24], &[0; 4]);
            assert_ne!(&request[..8], &[0; 8], "initiator cookie must be fresh");
            assert_eq!(&request[8..16], &[0; 8]);
            assert_eq!(
                u32::from_be_bytes(request[24..28].try_into().unwrap()) as usize,
                request.len()
            );

            let sa = &request[ISAKMP_HEADER_LEN..];
            assert_eq!(sa[0], ISAKMP_NEXT_NONE);
            assert_eq!(sa[1], 0);
            assert_eq!(
                usize::from(u16::from_be_bytes(sa[2..4].try_into().unwrap())),
                sa.len()
            );
            assert_eq!(u32::from_be_bytes(sa[4..8].try_into().unwrap()), IPSEC_DOI);
            assert_eq!(
                u32::from_be_bytes(sa[8..12].try_into().unwrap()),
                SIT_IDENTITY_ONLY
            );

            let proposal = &sa[12..];
            assert_eq!(proposal[0], ISAKMP_NEXT_NONE);
            assert_eq!(
                usize::from(u16::from_be_bytes(proposal[2..4].try_into().unwrap())),
                proposal.len()
            );
            assert_eq!(proposal[4], 1);
            assert_eq!(proposal[5], ISAKMP_PROTOCOL_ISAKMP);
            assert_eq!(proposal[6], 0);
            assert_eq!(proposal[7], 2);

            let mut transforms = &proposal[8..];
            let mut parsed = Vec::new();
            while !transforms.is_empty() {
                let transform_length =
                    usize::from(u16::from_be_bytes(transforms[2..4].try_into().unwrap()));
                assert!(transform_length >= 8 && transform_length <= transforms.len());
                parsed.push(&transforms[..transform_length]);
                transforms = &transforms[transform_length..];
            }
            assert_eq!(parsed.len(), 2);
            assert_eq!(parsed[0][0], ISAKMP_NEXT_TRANSFORM);
            assert_eq!(parsed[1][0], ISAKMP_NEXT_NONE);
            assert_eq!(parsed[0][4], 1);
            assert_eq!(parsed[1][4], 2);
            for transform in &parsed {
                assert_eq!(transform[5], IKE_TRANSFORM_KEY_IKE);
                assert_eq!(&transform[6..8], &[0, 0]);
            }
            assert_eq!(
                ikev1_tlv_attributes(&parsed[0][8..]),
                vec![
                    (IKE_ATTRIBUTE_ENCRYPTION, IKE_ENCRYPTION_3DES_CBC),
                    (IKE_ATTRIBUTE_HASH, IKE_HASH_SHA1),
                    (
                        IKE_ATTRIBUTE_AUTHENTICATION,
                        IKE_AUTHENTICATION_PRE_SHARED_KEY
                    ),
                    (IKE_ATTRIBUTE_GROUP, IKE_GROUP_1024_MODP),
                    (IKE_ATTRIBUTE_LIFE_TYPE, IKE_LIFE_TYPE_SECONDS),
                    (IKE_ATTRIBUTE_LIFE_DURATION, IKE_LIFE_DURATION_SECONDS),
                ]
            );
            assert_eq!(
                ikev1_tlv_attributes(&parsed[1][8..]),
                vec![
                    (IKE_ATTRIBUTE_ENCRYPTION, IKE_ENCRYPTION_AES_CBC),
                    (IKE_ATTRIBUTE_HASH, IKE_HASH_SHA1),
                    (
                        IKE_ATTRIBUTE_AUTHENTICATION,
                        IKE_AUTHENTICATION_PRE_SHARED_KEY
                    ),
                    (IKE_ATTRIBUTE_GROUP, IKE_GROUP_1024_MODP),
                    (IKE_ATTRIBUTE_LIFE_TYPE, IKE_LIFE_TYPE_SECONDS),
                    (IKE_ATTRIBUTE_LIFE_DURATION, IKE_LIFE_DURATION_SECONDS),
                    (IKE_ATTRIBUTE_KEY_LENGTH, IKE_AES_KEY_LENGTH_BITS),
                ]
            );

            server
                .set_read_timeout(Some(Duration::from_millis(250)))
                .unwrap();
            let mut extra = [0u8; 2048];
            assert!(
                server.recv_from(&mut extra).is_err(),
                "no second IKEv1 datagram may be sent"
            );
        });
        let observation = probe_ike(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            500,
            Duration::from_millis(150),
            &mut || true,
        );
        handle.join().unwrap();
        assert_eq!(observation.status, "unknown");
    }

    #[test]
    fn ikev1_probe_reports_version_one_from_a_correlated_loopback_reply() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let address = server.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            loop {
                let (length, peer) = server.recv_from(&mut buffer).unwrap();
                if buffer[17] >> 4 == 1 {
                    let reply = ikev1_fixture_response(&buffer[..length]);
                    server.send_to(&reply, peer).unwrap();
                    break;
                }
            }
        });
        let observation = probe_ike(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            500,
            Duration::from_secs(1),
            &mut || true,
        );
        handle.join().unwrap();
        assert_eq!(observation.status, "responded");
        assert_eq!(observation.protocol, "IKEv1");
        assert_eq!(observation.records[0].name, "version");
        assert_eq!(observation.records[0].value, "1");
        assert!(observation.evidence.contains("Main Mode"));
    }

    #[test]
    fn ikev2_result_is_preserved_when_the_ikev1_probe_is_unanswered() {
        let server = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let address = server.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            let mut buffer = [0u8; 2048];
            let mut replied = false;
            loop {
                let (length, peer) = server.recv_from(&mut buffer).unwrap();
                if buffer[17] >> 4 == 2 && !replied {
                    let mut reply = buffer[..ISAKMP_HEADER_LEN].to_vec();
                    reply[19] |= 0x20;
                    reply[24..28].copy_from_slice(&(ISAKMP_HEADER_LEN as u32).to_be_bytes());
                    let _ = length;
                    server.send_to(&reply, peer).unwrap();
                    replied = true;
                }
                if buffer[17] >> 4 == 1 {
                    break;
                }
            }
        });
        let observation = probe_ike(
            Endpoint {
                address,
                host: "localhost",
                interface: "",
                tls: false,
            },
            500,
            Duration::from_secs(1),
            &mut || true,
        );
        handle.join().unwrap();
        assert_eq!(observation.status, "responded");
        assert_eq!(observation.protocol, "IKEv2");
        assert_eq!(observation.records[0].name, "version");
        assert_eq!(observation.records[0].value, "2");
        assert!(observation.evidence.contains("IKEv1"));
    }
}
