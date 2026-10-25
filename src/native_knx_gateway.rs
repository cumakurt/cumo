// SPDX-License-Identifier: AGPL-3.0-only
//! Selected-peer search metadata without multicast, tunnelling or bus operations.
use crate::{
    advanced::Record,
    native_wire::{Datagram, Error},
};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
fn packet(local: SocketAddr) -> Result<Vec<u8>, Error> {
    let IpAddr::V4(ip) = local.ip() else {
        return Err(Error::InvalidResponse);
    };
    let mut request = vec![6, 16, 2, 1, 0, 14, 8, 1];
    request.extend(ip.octets());
    request.extend(local.port().to_be_bytes());
    Ok(request)
}
fn record(name: &str, value: String) -> Record {
    Record {
        kind: "KNX directed gateway search".into(),
        name: name.into(),
        value,
    }
}
fn parse(bytes: &[u8]) -> Result<Vec<Record>, Error> {
    if !(22..=4096).contains(&bytes.len())
        || bytes[..4] != [6, 16, 2, 2]
        || usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != bytes.len()
        || bytes[6..8] != [8, 1]
    {
        return Err(Error::InvalidResponse);
    }
    let address = Ipv4Addr::new(bytes[8], bytes[9], bytes[10], bytes[11]);
    let port = u16::from_be_bytes([bytes[12], bytes[13]]);
    if address.is_multicast() || address.is_broadcast() || port == 0 {
        return Err(Error::InvalidResponse);
    }
    let mut description = vec![6, 16, 2, 4];
    description.extend(((bytes.len() - 8) as u16).to_be_bytes());
    description.extend(&bytes[14..]);
    let details = crate::native_knx::parse(&description)?;
    let mut records = vec![
        record("native-knx-gateway-search/status", "observed".into()),
        record(
            "native-knx-gateway-search/control-port-advertisement",
            port.to_string(),
        ),
        record(
            "native-knx-gateway-search/endpoint-scope",
            if address.is_unspecified() {
                "Unspecified advertised address; never followed"
            } else {
                "Advertised address discarded; selected peer remains pinned"
            }
            .into(),
        ),
    ];
    for detail in details {
        if [
            "friendly_name",
            "service_family",
            "medium_bits",
            "status_bits",
        ]
        .contains(&detail.name.as_str())
        {
            records.push(record(
                &format!("native-knx-gateway-search/{}", detail.name),
                detail.value,
            ));
        }
    }
    Ok(records)
}
pub fn collect(session: &mut Datagram<'_>) -> Vec<Record> {
    let result = (|| {
        let request = packet(session.local_address())?;
        session.send(&request)?;
        for _ in 0..4 {
            if let Ok(records) = parse(&session.receive()?) {
                return Ok(records);
            }
        }
        Err(Error::InvalidResponse)
    })();
    result.unwrap_or_else(|error|vec![record("native-knx-gateway-search/status","not_assessed".into()),record("native-knx-gateway-search/coverage",format!("{}; Description result retained. Search has no transaction ID and advertised endpoints are never contacted",error.reason()))])
}
#[cfg(test)]
mod tests {
    use super::*;
    fn response() -> Vec<u8> {
        let mut out = vec![6, 16, 2, 2, 0, 78, 8, 1, 192, 0, 2, 55, 14, 87];
        let mut device = vec![54, 1, 2, 0, 0, 1, 0, 0];
        device.extend([0; 6]);
        device.extend([224, 0, 23, 12]);
        device.extend([0; 6]);
        let mut name = [0; 30];
        name[..7].copy_from_slice(b"Gateway");
        device.extend(name);
        out.extend(device);
        out.extend([10, 2, 2, 1, 3, 1, 4, 1, 5, 1]);
        out
    }
    #[test]
    fn exact_hpai_and_mandatory_dibs_are_required_without_retaining_addresses() {
        let good = response();
        let records = parse(&good).unwrap();
        assert!(
            records
                .iter()
                .any(|r| r.name == "native-knx-gateway-search/status" && r.value == "observed")
        );
        assert!(
            !serde_json::to_string(&records)
                .unwrap()
                .contains("192.0.2.55")
        );
        for end in 0..good.len() {
            assert!(parse(&good[..end]).is_err());
        }
        for (at, value) in [(3, 4), (6, 7), (7, 2), (8, 224), (12, 0)] {
            let mut wrong = good.clone();
            wrong[at] = value;
            if at == 12 {
                wrong[13] = 0;
            }
            assert!(parse(&wrong).is_err());
        }
    }
    #[test]
    fn request_advertises_only_real_source() {
        assert_eq!(
            packet("127.0.0.1:1234".parse().unwrap()).unwrap(),
            [6, 16, 2, 1, 0, 14, 8, 1, 127, 0, 0, 1, 4, 210]
        );
        assert!(packet("[::1]:1234".parse().unwrap()).is_err());
    }
}
