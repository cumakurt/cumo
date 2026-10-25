// SPDX-License-Identifier: AGPL-3.0-only
//! SNMPv3 authoritative-engine advertisements; returned identifiers are never followed.
use crate::advanced::Record;
use std::net::{Ipv4Addr, Ipv6Addr};
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "SNMPv3".into(),
        name: name.into(),
        value,
    }
}
pub fn engine(bytes: &[u8]) -> Option<Vec<Record>> {
    if !(5..=32).contains(&bytes.len()) {
        return None;
    }
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
    let mut records = vec![record("engine_id_hexadecimal", hex(bytes))];
    if bytes[0] & 0x80 == 0 {
        records.push(record(
            "engine_id_format",
            "legacy enterprise-specific".into(),
        ));
        records.push(record("engine_id_data", hex(&bytes[4..])));
        return Some(records);
    }
    let data = &bytes[5..];
    let (format, value) = match bytes[4] {
        1 if data.len() == 4 => (
            "ipv4",
            Ipv4Addr::from(<[u8; 4]>::try_from(data).ok()?).to_string(),
        ),
        2 if data.len() == 16 => (
            "ipv6",
            Ipv6Addr::from(<[u8; 16]>::try_from(data).ok()?).to_string(),
        ),
        3 if data.len() == 6 => (
            "mac",
            data.iter()
                .map(|b| format!("{b:02x}"))
                .collect::<Vec<_>>()
                .join(":"),
        ),
        1..=3 => return None,
        4 => match std::str::from_utf8(data) {
            Ok(text) if !text.chars().any(char::is_control) => ("text", text.into()),
            _ => ("text (hexadecimal display)", hex(data)),
        },
        5 => ("octets", hex(data)),
        _ => ("enterprise-specific", hex(data)),
    };
    records.push(record("engine_id_format", format.into()));
    records.push(record("engine_id_data", value));
    Some(records)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn engine_formats_are_typed_and_never_relabel_a_pen_as_verified_manufacturer() {
        for (format, data, expected) in [
            (1, vec![192, 0, 2, 9], "192.0.2.9"),
            (2, Ipv6Addr::LOCALHOST.octets().to_vec(), "::1"),
            (3, vec![0, 1, 2, 3, 4, 5], "00:01:02:03:04:05"),
            (4, b"engine-a".to_vec(), "engine-a"),
            (5, vec![255, 0], "ff00"),
        ] {
            let mut bytes = vec![0x80, 0, 0, 9, format];
            bytes.extend(data);
            let records = engine(&bytes).unwrap();
            assert_eq!(records[2].value, expected);
            assert!(
                records
                    .iter()
                    .all(|record| !record.name.contains("manufacturer"))
            );
        }
        assert!(engine(&[0x80, 0, 0, 9, 1, 192, 0, 2]).is_none());
        assert!(engine(&[0; 4]).is_none());
        assert!(engine(&[0; 33]).is_none());
        assert_eq!(
            engine(&[0, 0, 0, 9, 1, 2]).unwrap()[1].value,
            "legacy enterprise-specific"
        );
    }
}
