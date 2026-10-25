// SPDX-License-Identifier: AGPL-3.0-only
//! Correlated unauthenticated SNMP engine, IKEv2 and QUIC discovery.
use crate::advanced::{Record, UdpObservation};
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
        500 | 4500 => {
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
            if port == 4500 {
                let mut natt = vec![0; 4];
                natt.extend(p);
                Some(natt)
            } else {
                Some(p)
            }
        }
        _ => None,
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
#[cfg(test)]
mod tests {
    use super::*;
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
}
