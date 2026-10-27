// SPDX-License-Identifier: AGPL-3.0-only
//! Inspect already-observed certificate names only; no DNS, network or trust checks.
use crate::{native_wire::Error, protocol_checks::ResultRow};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};
struct Der<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Der<'a> {
    fn take(&mut self) -> Result<(u8, &'a [u8]), Error> {
        let tag = *self.bytes.get(self.at).ok_or(Error::InvalidResponse)?;
        let first = *self.bytes.get(self.at + 1).ok_or(Error::InvalidResponse)?;
        self.at += 2;
        if tag & 31 == 31 {
            return Err(Error::InvalidResponse);
        }
        let length = if first < 128 {
            usize::from(first)
        } else {
            let count = usize::from(first & 127);
            if count == 0 || count > 3 || self.bytes.get(self.at) == Some(&0) {
                return Err(Error::InvalidResponse);
            }
            let mut length = 0usize;
            for _ in 0..count {
                length = length
                    .checked_mul(256)
                    .and_then(|length| {
                        self.bytes
                            .get(self.at)
                            .and_then(|byte| length.checked_add(usize::from(*byte)))
                    })
                    .ok_or(Error::InvalidResponse)?;
                self.at += 1;
            }
            if length < 128 {
                return Err(Error::InvalidResponse);
            }
            length
        };
        if length > 65536 {
            return Err(Error::ByteLimit);
        }
        let end = self.at.checked_add(length).ok_or(Error::InvalidResponse)?;
        let value = self.bytes.get(self.at..end).ok_or(Error::InvalidResponse)?;
        self.at = end;
        Ok((tag, value))
    }
    fn expected(&mut self, tag: u8) -> Result<&'a [u8], Error> {
        let (actual, value) = self.take()?;
        if actual != tag {
            return Err(Error::InvalidResponse);
        }
        Ok(value)
    }
    fn done(&self) -> Result<(), Error> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::InvalidResponse)
        }
    }
}
fn private(address: IpAddr) -> Option<IpAddr> {
    let address = match address {
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(address),
        _ => address,
    };
    match address {
        IpAddr::V4(ip) if ip.is_private() || ip.is_loopback() || ip.is_link_local() => {
            Some(address)
        }
        IpAddr::V6(ip)
            if ip.is_unique_local() || ip.is_unicast_link_local() || ip.is_loopback() =>
        {
            Some(address)
        }
        _ => None,
    }
}
fn retain(values: &mut BTreeSet<String>, source: &str, address: IpAddr) -> Result<(), Error> {
    if let Some(address) = private(address) {
        values.insert(format!("{source}: {address}"));
        if values.len() > 64 {
            return Err(Error::ByteLimit);
        }
    }
    Ok(())
}
fn common_names(bytes: &[u8], values: &mut BTreeSet<String>) -> Result<(), Error> {
    let mut name = Der { bytes, at: 0 };
    let mut count = 0;
    while name.at < name.bytes.len() {
        let mut set = Der {
            bytes: name.expected(0x31)?,
            at: 0,
        };
        while set.at < set.bytes.len() {
            count += 1;
            if count > 128 {
                return Err(Error::ByteLimit);
            }
            let mut attribute = Der {
                bytes: set.expected(0x30)?,
                at: 0,
            };
            let oid = attribute.expected(6)?;
            let (tag, value) = attribute.take()?;
            attribute.done()?;
            if oid == [0x55, 4, 3] {
                let text = match tag {
                    0x0c | 0x13 | 0x14 => std::str::from_utf8(value).ok().map(str::to_owned),
                    0x1e if value.len().is_multiple_of(2) => String::from_utf16(
                        &value
                            .chunks_exact(2)
                            .map(|b| u16::from_be_bytes([b[0], b[1]]))
                            .collect::<Vec<_>>(),
                    )
                    .ok(),
                    _ => None,
                };
                if let Some(address) = text
                    .as_deref()
                    .and_then(|value| value.parse::<IpAddr>().ok())
                {
                    retain(values, "Subject CN", address)?;
                }
            }
        }
    }
    Ok(())
}
fn names(bytes: &[u8], values: &mut BTreeSet<String>) -> Result<(), Error> {
    let mut wrapper = Der { bytes, at: 0 };
    let mut names = Der {
        bytes: wrapper.expected(0x30)?,
        at: 0,
    };
    wrapper.done()?;
    let mut count = 0;
    while names.at < names.bytes.len() {
        count += 1;
        if count > 256 {
            return Err(Error::ByteLimit);
        }
        let (tag, value) = names.take()?;
        match tag {
            0x87 => {
                let address = match value.len() {
                    4 => IpAddr::V4(Ipv4Addr::from(
                        <[u8; 4]>::try_from(value).map_err(|_| Error::InvalidResponse)?,
                    )),
                    16 => IpAddr::V6(Ipv6Addr::from(
                        <[u8; 16]>::try_from(value).map_err(|_| Error::InvalidResponse)?,
                    )),
                    _ => return Err(Error::InvalidResponse),
                };
                retain(values, "SAN IP", address)?;
            }
            0x82 => {
                if !value.is_ascii()
                    || value.len() > 253
                    || value.iter().any(|b| b.is_ascii_control())
                {
                    return Err(Error::InvalidResponse);
                }
                if let Some(address) = std::str::from_utf8(value)
                    .ok()
                    .and_then(|value| value.parse::<IpAddr>().ok())
                {
                    retain(values, "SAN DNS literal", address)?;
                }
            }
            0xa0 | 0x81 | 0xa3 | 0xa4 | 0xa5 | 0x86 | 0x88 => {}
            _ => return Err(Error::InvalidResponse),
        }
    }
    Ok(())
}
fn parse(bytes: &[u8]) -> Result<Vec<String>, Error> {
    if bytes.len() > 65536 {
        return Err(Error::ByteLimit);
    }
    let mut envelope = Der { bytes, at: 0 };
    let mut certificate = Der {
        bytes: envelope.expected(0x30)?,
        at: 0,
    };
    envelope.done()?;
    let mut tbs = Der {
        bytes: certificate.expected(0x30)?,
        at: 0,
    };
    let _signature_algorithm = certificate.expected(0x30)?;
    let signature = certificate.expected(3)?;
    if signature.is_empty() || signature[0] > 7 {
        return Err(Error::InvalidResponse);
    }
    certificate.done()?;
    let mut certificate_version = 0;
    if tbs.bytes.first() == Some(&0xa0) {
        let mut version = Der {
            bytes: tbs.expected(0xa0)?,
            at: 0,
        };
        let number = version.expected(2)?;
        if !matches!(number, [0] | [1] | [2]) {
            return Err(Error::InvalidResponse);
        }
        certificate_version = number[0];
        version.done()?;
    }
    let serial = tbs.expected(2)?;
    if serial.is_empty() || serial.len() > 21 || serial[0] & 128 != 0 {
        return Err(Error::InvalidResponse);
    }
    let _algorithm = tbs.expected(0x30)?;
    let _issuer = tbs.expected(0x30)?;
    let _validity = tbs.expected(0x30)?;
    let subject = tbs.expected(0x30)?;
    let _public_key = tbs.expected(0x30)?;
    let mut values = BTreeSet::new();
    common_names(subject, &mut values)?;
    let mut last_optional = 0;
    while tbs.at < tbs.bytes.len() {
        let (tag, body) = tbs.take()?;
        let rank = match tag {
            0x81 => 1,
            0x82 => 2,
            0xa3 => 3,
            _ => return Err(Error::InvalidResponse),
        };
        if rank <= last_optional
            || certificate_version == 0
            || (tag == 0xa3 && certificate_version != 2)
        {
            return Err(Error::InvalidResponse);
        }
        last_optional = rank;
        match tag {
            0x81 | 0x82 => {}
            0xa3 => {
                let mut wrapper = Der { bytes: body, at: 0 };
                let mut extensions = Der {
                    bytes: wrapper.expected(0x30)?,
                    at: 0,
                };
                wrapper.done()?;
                let mut oids = BTreeSet::new();
                while extensions.at < extensions.bytes.len() {
                    if oids.len() >= 64 {
                        return Err(Error::ByteLimit);
                    }
                    let mut extension = Der {
                        bytes: extensions.expected(0x30)?,
                        at: 0,
                    };
                    let oid = extension.expected(6)?;
                    if !oids.insert(oid.to_vec()) {
                        return Err(Error::InvalidResponse);
                    }
                    if extension.bytes.get(extension.at) == Some(&1)
                        && !matches!(extension.expected(1)?, [0] | [255])
                    {
                        return Err(Error::InvalidResponse);
                    }
                    let content = extension.expected(4)?;
                    extension.done()?;
                    if oid == [0x55, 0x1d, 0x11] {
                        names(content, &mut values)?;
                    }
                }
            }
            _ => return Err(Error::InvalidResponse),
        }
    }
    Ok(values.into_iter().collect())
}
pub fn inventory(bytes: &[u8]) -> ResultRow {
    match parse(bytes) {
        Ok(values) => {
            let none = values.is_empty();
            ResultRow{id:"native-certificate-internal-addresses".into(),title:"Certificate private-address advertisements".into(),status:"observed".into(),severity:"info".into(),details:std::collections::BTreeMap::from([("Selected certificate names".into(),if none{vec!["No supported private, loopback or link-local IP literal found in parsed subject CN or SAN IP/DNS fields; other naming forms are not assessed".into()]}else{values})]),evidence:"Inspected the already-observed peer certificate with bounded complete DER framing and exact subject-CN/SAN extension parsing. Private/loopback/link-local IPv4 and IPv6 literals are unverified certificate advertisements; mapped IPv6 is normalized. No DNS lookup, returned-address connection, AIA/CRL request or additional handshake was performed. This is not certificate trust, hostname verification, effective reachability, topology or vulnerability proof".into(),recommendation:"Review whether certificate address disclosure is intentional and validate trust and endpoint access separately".into()}
        }
        Err(error) => crate::native_wire::failed(
            "native-certificate-internal-addresses",
            "Certificate private-address advertisements",
            error,
        ),
    }
}
fn unsigned_integer(bytes: &[u8]) -> Result<&[u8], Error> {
    if bytes.is_empty() || bytes[0] & 0x80 != 0 {
        return Err(Error::InvalidResponse);
    }
    if bytes.len() > 1 && bytes[0] == 0 {
        if bytes[1] & 0x80 == 0 {
            return Err(Error::InvalidResponse);
        }
        return Ok(&bytes[1..]);
    }
    Ok(bytes)
}
pub(crate) fn rsa_key(bytes: &[u8]) -> Result<Option<(&[u8], u64)>, Error> {
    // Reuse complete bounded certificate validation before selecting the public-key field.
    parse(bytes)?;
    let mut envelope = Der { bytes, at: 0 };
    let mut certificate = Der {
        bytes: envelope.expected(0x30)?,
        at: 0,
    };
    let mut tbs = Der {
        bytes: certificate.expected(0x30)?,
        at: 0,
    };
    if tbs.bytes.first() == Some(&0xa0) {
        tbs.expected(0xa0)?;
    }
    tbs.expected(2)?;
    for _ in 0..4 {
        tbs.expected(0x30)?;
    }
    let mut spki = Der {
        bytes: tbs.expected(0x30)?,
        at: 0,
    };
    let mut algorithm = Der {
        bytes: spki.expected(0x30)?,
        at: 0,
    };
    let key = spki.expected(3)?;
    spki.done()?;
    let oid = algorithm.expected(6)?;
    if oid != [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1] {
        return Ok(None);
    }
    if algorithm.at < algorithm.bytes.len() && !algorithm.expected(5)?.is_empty() {
        return Err(Error::InvalidResponse);
    }
    algorithm.done()?;
    let key = key.strip_prefix(&[0]).ok_or(Error::InvalidResponse)?;
    let mut wrapper = Der { bytes: key, at: 0 };
    let mut public = Der {
        bytes: wrapper.expected(0x30)?,
        at: 0,
    };
    wrapper.done()?;
    let modulus = unsigned_integer(public.expected(2)?)?;
    let exponent = unsigned_integer(public.expected(2)?)?;
    public.done()?;
    if exponent.len() > 8 {
        return Err(Error::ByteLimit);
    }
    let exponent = exponent
        .iter()
        .fold(0u64, |value, byte| (value << 8) | u64::from(*byte));
    Ok(Some((modulus, exponent)))
}
#[cfg(test)]
#[path = "native_certificate_tests.rs"]
mod tests;

/// Present the full typed certificate already collected by the TLS transport.
/// Public certificate contents are advertisements, not trust or patch evidence.
pub fn metadata(certificate: &crate::tls::CertificateInfo) -> ResultRow {
    let mut details = std::collections::BTreeMap::new();
    let mut add = |key: &str, value: &str| {
        if !value.is_empty() {
            let mut bounded: String = value.chars().take(512).collect();
            while bounded.len() > 512 {
                bounded.pop();
            }
            details.insert(key.into(), vec![bounded]);
        }
    };
    add("Subject", &certificate.subject);
    add("Issuer", &certificate.issuer);
    add("SHA-256", &certificate.sha256);
    add("Certificate SHA-1 (legacy)", &certificate.sha1);
    add("Public key SHA-256 (SPKI)", &certificate.public_key_sha256);
    add("Serial number", &certificate.serial_number_hex);
    add("Signature algorithm", &certificate.signature_algorithm);
    add("Public key algorithm", &certificate.public_key_algorithm);
    if let Some(bits) = certificate.public_key_bits {
        add("Public key bits", &bits.to_string());
    }
    details.insert("Extension inventory".into(), vec![format!("{} typed public certificate extensions; complete values and encoded metadata are retained in the certificate inventory", certificate.extensions.len())]);
    details.insert(
        "Metadata coverage".into(),
        vec![
            if certificate.metadata_complete {
                "Complete bounded certificate metadata decoded"
            } else {
                "Legacy or incomplete certificate metadata; unavailable fields are not inferred"
            }
            .into(),
        ],
    );
    ResultRow { id:"native-certificate-inventory".into(), title:"TLS certificate inventory".into(),status:if certificate.metadata_complete {"observed"}else{"not_assessed"}.into(),severity:"info".into(),details,evidence:"Typed metadata from the already-observed peer certificate: subject, issuer, validity/name-match state, serial, signature/public-key algorithms and public extensions. Full bounded extension values are preserved separately from the compact result. No additional handshake, AIA/CRL fetch, DNS or returned-target access. Inventory does not establish certificate trust, endpoint ownership or vulnerability".into(),recommendation:"Inspect the stored public certificate fields; validate trusted identity and application access policy separately".into() }
}

#[cfg(test)]
mod metadata_tests {
    #[test]
    fn typed_certificate_inventory_is_display_bounded_without_changing_public_metadata() {
        let certificate = crate::tls::CertificateInfo {
            subject: "İ".repeat(1000),
            serial_number_hex: "01".into(),
            signature_algorithm: "sha256WithRSAEncryption".into(),
            public_key_algorithm: "RSA".into(),
            public_key_bits: Some(2048),
            metadata_complete: true,
            ..Default::default()
        };
        let row = super::metadata(&certificate);
        assert_eq!(row.id, "native-certificate-inventory");
        assert_eq!(row.status, "observed");
        assert!(crate::protocol_checks::validate(&[row]));
        assert_eq!(certificate.subject.len(), 2000);
    }
}
