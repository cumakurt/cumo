// SPDX-License-Identifier: AGPL-3.0-only
//! Offline IPv6 address-format interpretation; embedded values never become scan targets.
use crate::protocol_checks::ResultRow;
use std::{
    collections::BTreeMap,
    net::{IpAddr, Ipv4Addr},
};
fn ipv4(bytes: &[u8]) -> String {
    Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3]).to_string()
}
pub fn assess(address: IpAddr) -> Option<ResultRow> {
    let IpAddr::V6(address) = address else {
        return None;
    };
    if address.is_unspecified() || address.is_loopback() || address.is_multicast() {
        return None;
    }
    let bytes = address.octets();
    let mut details = BTreeMap::<String, Vec<String>>::new();
    let mut format = None;
    if bytes[..12] == [0; 12] {
        format = Some("Deprecated IPv4-compatible IPv6 address format");
        details.insert("Embedded IPv4 value".into(), vec![ipv4(&bytes[12..])]);
    } else if bytes[..10] == [0; 10] && bytes[10..12] == [255, 255] {
        format = Some("IPv4-mapped IPv6 address format");
        details.insert("Embedded IPv4 value".into(), vec![ipv4(&bytes[12..])]);
    } else if bytes[..8] == [0; 8] && bytes[8..12] == [255, 255, 0, 0] {
        format = Some("IPv4-translated IPv6 address format");
        details.insert("Embedded IPv4 value".into(), vec![ipv4(&bytes[12..])]);
    } else if bytes[..12] == [0, 100, 255, 155, 0, 0, 0, 0, 0, 0, 0, 0] {
        format = Some("Well-known IPv4/IPv6 translation prefix 64:ff9b::/96");
        details.insert("Embedded IPv4 value".into(), vec![ipv4(&bytes[12..])]);
    } else if bytes[..4] == [32, 1, 0, 0] {
        format = Some("Teredo IPv6 address format");
        details.insert("Encoded server IPv4 value".into(), vec![ipv4(&bytes[4..8])]);
        let client = bytes[12..].iter().map(|byte| !byte).collect::<Vec<_>>();
        details.insert("Encoded client IPv4 value".into(), vec![ipv4(&client)]);
        details.insert(
            "Encoded UDP port value".into(),
            vec![(!u16::from_be_bytes([bytes[10], bytes[11]])).to_string()],
        );
        details.insert(
            "Raw Teredo flags".into(),
            vec![format!(
                "0x{:04x}",
                u16::from_be_bytes([bytes[8], bytes[9]])
            )],
        );
    } else {
        if bytes[..2] == [32, 2] {
            format = Some("6to4 IPv6 address format");
            details.insert("Embedded IPv4 value".into(), vec![ipv4(&bytes[2..6])]);
        }
        if matches!(bytes[8], 0 | 2) && bytes[9..12] == [0, 94, 254] {
            details.insert(
                "ISATAP interface-ID pattern".into(),
                vec!["Modified EUI-64 ISATAP pattern; operational tunnel state unknown".into()],
            );
            details.insert(
                "ISATAP embedded IPv4 value".into(),
                vec![ipv4(&bytes[12..])],
            );
            if format.is_none() {
                format = Some("ISATAP IPv6 interface-ID format");
            }
        } else if bytes[11..13] == [255, 254] {
            let mac = [
                bytes[8] ^ 2,
                bytes[9],
                bytes[10],
                bytes[13],
                bytes[14],
                bytes[15],
            ];
            details.insert(
                "Modified EUI-64 hardware-address candidate".into(),
                vec![
                    mac.iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<Vec<_>>()
                        .join(":"),
                ],
            );
            if format.is_none() {
                format = Some("Modified EUI-64 interface-ID pattern");
            }
        }
    }
    let format = format?;
    details.insert("Selected IPv6 address".into(), vec![address.to_string()]);
    details.insert("Address format".into(), vec![format.into()]);
    Some(ResultRow{id:"native-address-info".into(),title:"IPv6 embedded address-format interpretation".into(),status:"observed".into(),severity:"info".into(),details,evidence:"Offline interpretation of the selected pinned IPv6 address only. Recognized standardized prefixes and interface-ID bit patterns expose encoded values or candidates, not verified hardware identity, manufacturer, installed OS, tunnel/NAT operation, reachability, a vulnerability or a relationship between independently reachable assets. Modified EUI-64 patterns may be assigned arbitrarily; no OUI vendor lookup or hardware provenance claim is made. Unknown network-specific translation prefixes are not guessed. No DNS query, network request, embedded address follow-up or target expansion is performed".into(),recommendation:"Compare address-format candidates with authorized asset and network inventory; verify topology and hardware identity independently".into()})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn standardized_formats_decode_known_vectors_without_identity_or_reachability_claims() {
        for (address, key, value) in [
            ("::192.0.2.33", "Embedded IPv4 value", "192.0.2.33"),
            ("::ffff:192.0.2.33", "Embedded IPv4 value", "192.0.2.33"),
            ("::ffff:0:c000:221", "Embedded IPv4 value", "192.0.2.33"),
            ("64:ff9b::c000:221", "Embedded IPv4 value", "192.0.2.33"),
            ("2002:c000:221::1", "Embedded IPv4 value", "192.0.2.33"),
            (
                "fe80::200:5efe:c000:221",
                "ISATAP embedded IPv4 value",
                "192.0.2.33",
            ),
            (
                "fe80::5efe:c000:221",
                "ISATAP embedded IPv4 value",
                "192.0.2.33",
            ),
            (
                "fe80::a8bb:ccff:fedd:eeff",
                "Modified EUI-64 hardware-address candidate",
                "aa:bb:cc:dd:ee:ff",
            ),
            (
                "2001:0:506:708:282a:3d75:fefd:fcfb",
                "Encoded client IPv4 value",
                "1.2.3.4",
            ),
        ] {
            let row = assess(address.parse().unwrap()).unwrap();
            assert_eq!(row.details[key], [value]);
            assert!(crate::protocol_checks::validate(&[row]));
        }
        let row = assess("2001:0:506:708:282a:3d75:fefd:fcfb".parse().unwrap()).unwrap();
        assert_eq!(row.details["Encoded server IPv4 value"], ["5.6.7.8"]);
        assert_eq!(row.details["Encoded UDP port value"], ["49802"]);
    }
    #[test]
    fn unrelated_addresses_do_not_gain_invented_embedded_or_vendor_information() {
        for address in [
            "127.0.0.1",
            "192.0.2.33",
            "::",
            "::1",
            "ff02::1",
            "2001:db8::1234",
            "64:ff9b:1::c000:221",
            "fe80::a8bb:ccfe:fedd:eeff",
        ] {
            assert!(assess(address.parse().unwrap()).is_none(), "{address}");
        }
        let row = assess("2002:c000:221:1:a8bb:ccff:fedd:eeff".parse().unwrap()).unwrap();
        assert!(row.details.contains_key("Embedded IPv4 value"));
        assert!(
            row.details
                .contains_key("Modified EUI-64 hardware-address candidate")
        );
    }
}
