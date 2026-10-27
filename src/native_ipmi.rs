// SPDX-License-Identifier: AGPL-3.0-only
//! RMCP/IPMI metadata and minimal cipher-zero RAKP acceptance; no privileged operations.
use crate::{
    advanced::{Record, UdpObservation},
    native_wire::{Datagram, Endpoint, Error},
};
use std::{io::Read, time::Duration};
#[path = "native_ipmi_zero.rs"]
mod zero;
#[derive(Clone, Copy)]
enum Query {
    Capabilities(bool),
    DeviceId,
    CipherSuites(u8),
}
impl Query {
    fn command(self) -> u8 {
        match self {
            Self::Capabilities(_) => 0x38,
            Self::DeviceId => 1,
            Self::CipherSuites(_) => 0x54,
        }
    }
    fn data(self) -> Vec<u8> {
        match self {
            Self::Capabilities(true) => vec![0x8e, 4],
            Self::Capabilities(false) => vec![0x0e, 4],
            Self::DeviceId => vec![],
            Self::CipherSuites(index) => vec![0x0e, 0, 0x80 | index],
        }
    }
}
fn checksum(bytes: &[u8]) -> u8 {
    0u8.wrapping_sub(bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte)))
}
fn request(query: Query, sequence: u8) -> Vec<u8> {
    let mut body = vec![
        0x20,
        0x18,
        0xc8,
        0x81,
        (sequence & 63) << 2,
        query.command(),
    ];
    body.extend_from_slice(&query.data());
    body.push(checksum(&body[3..]));
    let mut bytes = vec![6, 0, 0xff, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, body.len() as u8];
    bytes.extend(body);
    bytes
}
struct Reply {
    code: u8,
    data: Vec<u8>,
}
fn parse(bytes: &[u8], query: Query, sequence: u8) -> Result<Reply, Error> {
    if bytes.len() < 22
        || bytes.len() > 128
        || bytes[..4] != [6, 0, 0xff, 7]
        || bytes[4..13] != [0; 9]
        || bytes[13] as usize != bytes.len() - 14
    {
        return Err(Error::InvalidResponse);
    }
    let body = &bytes[14..];
    if body.len() < 8
        || body[..2] != [0x81, 0x1c]
        || body[3] != 0x20
        || body[4] != (sequence & 63) << 2
        || body[5] != query.command()
        || checksum(&body[..3]) != 0
        || checksum(&body[3..]) != 0
    {
        return Err(Error::InvalidResponse);
    }
    let data = &body[7..body.len() - 1];
    if body[6] != 0 && !data.is_empty() {
        return Err(Error::InvalidResponse);
    }
    Ok(Reply {
        code: body[6],
        data: data.to_vec(),
    })
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "IPMI management metadata".into(),
        name: name.into(),
        value,
    }
}
fn capability(data: &[u8]) -> Result<Vec<Record>, Error> {
    if data.len() != 8 || data[0] & 0xf0 != 0 || data[0] > 11 {
        return Err(Error::InvalidResponse);
    }
    let mut methods = Vec::new();
    for (mask, name) in [
        (1, "none"),
        (2, "MD2"),
        (4, "MD5"),
        (16, "straight password"),
        (32, "OEM"),
    ] {
        if data[1] & mask != 0 {
            methods.push(name);
        }
    }
    let mut records = vec![
        record("channel_advertisement", data[0].to_string()),
        record(
            "legacy_authentication_type_advertisements",
            if methods.is_empty() {
                "No known legacy authentication-type bits advertised; unknown bits are not interpreted".into()
            } else {
                methods.join(", ")
            },
        ),
    ];
    if data[1] & 0x80 != 0 {
        records.push(record(
            "version_connection_advertisements",
            format!(
                "v2_data_available=true; IPMI_1_5_connection_bit={}; IPMI_2_0_connection_bit={}",
                data[3] & 1 != 0,
                data[3] & 2 != 0
            ),
        ));
        records.push(record(
            "two_key_status_advertisement",
            format!(
                "raw_two_key_status_bit={}; key contents/defaultness not tested",
                data[2] & 0x20 != 0
            ),
        ));
    } else {
        records.push(record("version_connection_advertisements","v2 data not advertised in this selected capability reply; newer connections remain unassessed".into()));
    }
    records.push(record("authentication_configuration_advertisements",format!("per_message_auth_disabled_bit={}; user_level_auth_disabled_bit={}; non_null_users_bit={}; null_username_users_bit={}; anonymous_login_bit={}",data[2]&0x10!=0,data[2]&8!=0,data[2]&4!=0,data[2]&2!=0,data[2]&1!=0)));
    let oem = u32::from_le_bytes([data[4], data[5], data[6], 0]);
    records.push(record(
        "authentication_OEM_identifier_advertisement",
        format!("{oem}; no vendor/product inference; OEM auxiliary byte discarded"),
    ));
    Ok(records)
}
fn device(data: &[u8]) -> Result<Vec<Record>, Error> {
    if !matches!(data.len(), 11 | 15)
        || data[3] >> 4 > 9
        || data[3] & 15 > 9
        || data[4] & 15 == 0
        || data[4] & 15 > 9
        || data[4] >> 4 > 9
    {
        return Err(Error::InvalidResponse);
    }
    let manufacturer = u32::from_le_bytes([data[6], data[7], data[8], 0]);
    let product = u16::from_le_bytes([data[9], data[10]]);
    let mut records = vec![
        record("device_id_advertisement", data[0].to_string()),
        record("device_revision_advertisement", (data[1] & 15).to_string()),
        record(
            "firmware_version_advertisement",
            format!(
                "{}.{:02}",
                data[2] & 0x7f,
                (data[3] >> 4) * 10 + (data[3] & 15)
            ),
        ),
        record(
            "firmware_unavailable_bit_advertisement",
            (data[2] & 0x80 != 0).to_string(),
        ),
        record(
            "device_IPMI_version_advertisement",
            format!("{}.{}", data[4] & 15, data[4] >> 4),
        ),
        record(
            "additional_device_support_advertisement",
            format!(
                "0x{:02x}; capability bits only, no feature invocation",
                data[5]
            ),
        ),
        record(
            "manufacturer_identifier_advertisement",
            manufacturer.to_string(),
        ),
        record("product_identifier_advertisement", product.to_string()),
    ];
    if data.len() == 15 {
        records.push(record(
            "auxiliary_firmware_bytes_advertisement",
            data[11..]
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect(),
        ));
    }
    Ok(records)
}
fn exchange(session: &mut Datagram<'_>, query: Query, sequence: u8) -> Result<Reply, Error> {
    session.send(&request(query, sequence))?;
    parse(&session.receive()?, query, sequence)
}
fn cipher_suites(bytes: &[u8]) -> Result<(Vec<String>, bool), Error> {
    if bytes.is_empty() || bytes.len() > 128 {
        return Err(Error::InvalidResponse);
    }
    let mut at = 0;
    let mut result = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut zero = false;
    while at < bytes.len() {
        let tag = bytes[at];
        at += 1;
        if !matches!(tag, 0xc0 | 0xc1) || at >= bytes.len() {
            return Err(Error::InvalidResponse);
        }
        let id = bytes[at];
        at += 1;
        let oem = if tag == 0xc1 {
            let value = bytes.get(at..at + 3).ok_or(Error::InvalidResponse)?;
            at += 3;
            Some(u32::from_le_bytes([value[0], value[1], value[2], 0]))
        } else {
            None
        };
        if (tag == 0xc0 && id >= 128) || !seen.insert((oem, id)) {
            return Err(Error::InvalidResponse);
        }
        let auth = *bytes.get(at).ok_or(Error::InvalidResponse)?;
        at += 1;
        if auth & 0xc0 != 0 {
            return Err(Error::InvalidResponse);
        }
        let mut integrity = Vec::new();
        let mut confidentiality = Vec::new();
        let mut last = 1;
        while at < bytes.len() && bytes[at] & 0xc0 != 0xc0 {
            let class = bytes[at] >> 6;
            let algorithm = bytes[at] & 63;
            at += 1;
            if !(1..=2).contains(&class) || class < last {
                return Err(Error::InvalidResponse);
            }
            last = class;
            let list = if class == 1 {
                &mut integrity
            } else {
                &mut confidentiality
            };
            if list.len() == 8 || list.contains(&algorithm) {
                return Err(Error::InvalidResponse);
            }
            list.push(algorithm);
        }
        if integrity.is_empty() || confidentiality.is_empty() {
            return Err(Error::InvalidResponse);
        }
        if oem.is_none() && id == 0 {
            if auth != 0 || integrity != [0] || confidentiality != [0] {
                return Err(Error::InvalidResponse);
            }
            zero = true;
        }
        result.push(format!("suite_id={id}; OEM_IANA={oem:?}; authentication_algorithm={auth}; integrity_algorithms={integrity:?}; confidentiality_algorithms={confidentiality:?}"));
    }
    Ok((result, zero))
}
fn collect_ciphers(
    session: &mut Datagram<'_>,
    sequence: &mut u8,
    channel: u8,
) -> Result<Vec<Record>, Error> {
    let mut bytes = Vec::new();
    let mut complete = false;
    for index in 0..8 {
        *sequence = (*sequence + 1) & 63;
        let reply = exchange(session, Query::CipherSuites(index), *sequence)?;
        if reply.code != 0 {
            return Ok(vec![
                record("native-ipmi-cipher-suites/status", "not_assessed".into()),
                record(
                    "cipher_suite_assessment",
                    format!(
                        "Completion code 0x{:02x}; no cipher or authentication conclusion",
                        reply.code
                    ),
                ),
            ]);
        }
        if reply.data.is_empty() || reply.data.len() > 17 || reply.data[0] != channel {
            return Err(Error::InvalidResponse);
        }
        bytes.extend_from_slice(&reply.data[1..]);
        if reply.data.len() < 17 {
            complete = true;
            break;
        }
    }
    if !complete {
        return Err(Error::ByteLimit);
    }
    let (suites, zero) = if bytes.is_empty() {
        (Vec::new(), false)
    } else {
        cipher_suites(&bytes)?
    };
    let mut records=vec![record("native-ipmi-cipher-suites/status",if zero{"risk_indicator"}else{"observed"}.into()),record("cipher_suite_assessment","Sessionless Get Channel Cipher Suites for current-channel IPMI payload only; at most eight 16-byte pages on the same pinned socket and original deadline. Complete packed records required. Suite 0 advertisement is a configuration risk indicator, not proof of authentication bypass, usable privilege or established session. No Open Session, RAKP, username, key, credential, power or management operation".into())];
    records.extend(
        suites
            .into_iter()
            .map(|value| record("cipher_suite_advertisement", value)),
    );
    Ok(records)
}
fn collect(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Vec<Record>, Error> {
    if endpoint.tls || !endpoint.is_unicast() {
        return Err(Error::InvalidResponse);
    }
    let mut session = Datagram::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    let mut random = [0];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let mut sequence = random[0] & 63;
    let mut reply = exchange(&mut session, Query::Capabilities(true), sequence)?;
    let mut records = Vec::new();
    if matches!(reply.code, 0xc1 | 0xcc) {
        records.push(record(
            "capability_compatibility_assessment",
            format!(
                "Extended request completion code 0x{:02x}; one legacy-format retry",
                reply.code
            ),
        ));
        sequence = (sequence + 1) & 63;
        reply = exchange(&mut session, Query::Capabilities(false), sequence)?;
    }
    if reply.code != 0 {
        records.push(record(
            "capability_completion_code",
            format!(
                "0x{:02x}; no device query or authentication attempted",
                reply.code
            ),
        ));
        return Ok(records);
    }
    records.extend(capability(&reply.data)?);
    let cipher_channel = reply.data[0];
    let v2 = reply.data[1] & 0x80 != 0 && reply.data[3] & 2 != 0;
    sequence = (sequence + 1) & 63;
    match exchange(&mut session, Query::DeviceId, sequence).and_then(|reply| {
        if reply.code == 0 {
            device(&reply.data)
        } else {
            Ok(vec![record(
                "device_identity_assessment",
                format!(
                    "Completion code 0x{:02x}; device identity remains unassessed",
                    reply.code
                ),
            )])
        }
    }) {
        Ok(values) => records.extend(values),
        Err(error) => records.push(record(
            "device_identity_assessment",
            format!(
                "Not assessed: {}; completed capability advertisements retained",
                error.reason()
            ),
        )),
    }
    if v2 {
        match collect_ciphers(&mut session, &mut sequence, cipher_channel) {
            Ok(values) => records.extend(values),
            Err(error) => {
                records.push(record(
                    "native-ipmi-cipher-suites/status",
                    "not_assessed".into(),
                ));
                records.push(record("cipher_suite_assessment",format!("Cipher suite metadata unavailable: {}; completed capability/device advertisements retained",error.reason())));
            }
        }
        match zero::assess(&mut session) {
            Ok(values) => records.extend(values),
            Err(error) => {
                records.push(record(
                    "native-ipmi-cipher-zero/status",
                    "not_assessed".into(),
                ));
                records.push(record("cipher_zero_session_assessment", format!("Minimal cipher-zero session flow inconclusive: {}; suite advertisement alone is not proof of usable cipher zero", error.reason())));
            }
        }
    } else {
        records.push(record(
            "native-ipmi-cipher-zero/status",
            "not_assessed".into(),
        ));
        records.push(record("cipher_zero_session_assessment", "The correlated capability response did not advertise IPMI 2.0 sessions; no Open Session or RAKP flow was sent, and no cipher-zero authentication-policy conclusion is established".into()));
    }
    Ok(records)
}
pub fn probe_on(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    match collect(endpoint,timeout,active){
        Ok(mut records)=>{records.push(record("assessment_scope","Capability/device/suite records remain advertisements. Only a separately completed exact cipher-zero Open Session and RAKP 1/2/3/4 establishes credential-free callback-profile session activation. Higher privilege and command authorization remain unassessed. No password, user enumeration, chassis/power, sensor/FRU/SEL or configuration action is sent".into()));UdpObservation{port:endpoint.address.port(),status:"responded".into(),protocol:"IPMI".into(),records,evidence:"Pinned RMCP/IPMI queries validate framing, checksums and fresh sequence. One cancellable deadline covers capability/device metadata, up to eight cipher-suite pages and, after v2 advertisement, one minimal cipher-zero Open Session with empty-name callback-role RAKP. Exact session/tag/algorithm/length correlation and absent authentication-code bytes are required through RAKP4. Best-effort abort or Close Session addresses only this newly opened session. No privileged command, guessed credential or returned-target request is sent; unauthenticated peer replies are not cryptographic identity".into()}},
        Err(error)=>UdpObservation{port:endpoint.address.port(),status:"unknown".into(),protocol:"IPMI (unverified)".into(),records:vec![record("assessment",error.reason().into())],evidence:"No complete correlated supported sessionless capability reply; malformed data, silence, unsupported framing or denial do not establish port state, an empty inventory or authentication policy".into()},
    }
}
#[cfg(test)]
#[path = "native_ipmi_tests.rs"]
mod tests;
