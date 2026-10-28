// SPDX-License-Identifier: AGPL-3.0-only
//! JSON remoting GET_BROKER_CLUSTER_INFO (106), pinned and read-only.
use crate::{
    native_metadata::{Identity, Inventory, json, row, text},
    native_wire::{Endpoint, Error, Session},
};
use std::{collections::BTreeMap, io::Read, time::Duration};
fn request(id: u32) -> Vec<u8> {
    let header = serde_json::to_vec(
        &serde_json::json!({"code":106,"language":"JAVA","version":0,"opaque":id,"flag":0}),
    )
    .expect("fixed remoting header");
    let mut bytes = ((header.len() + 4) as u32).to_be_bytes().to_vec();
    bytes.extend((header.len() as u32).to_be_bytes());
    bytes.extend(header);
    bytes
}
pub(crate) fn parse(id: u32, frame: &[u8]) -> Result<Inventory, Error> {
    if frame.len() < 4 || frame.len() > 32768 {
        return Err(Error::ByteLimit);
    }
    let marker = u32::from_be_bytes(frame[..4].try_into().map_err(|_| Error::InvalidResponse)?);
    if marker >> 24 != 0 {
        return Err(Error::InvalidResponse);
    }
    let length = (marker & 0xffffff) as usize;
    let header = json(frame.get(4..4 + length).ok_or(Error::InvalidResponse)?)?;
    if header["opaque"].as_u64() != Some(id.into())
        || header["flag"].as_u64() != Some(1)
        || header["language"].as_str() != Some("JAVA")
    {
        return Err(Error::InvalidResponse);
    }
    let numeric = header["version"]
        .as_u64()
        .filter(|n| *n <= u16::MAX.into())
        .ok_or(Error::InvalidResponse)?;
    let code = header["code"].as_i64().ok_or(Error::InvalidResponse)?;
    let mut result = row(
        "native-rocketmq-cluster",
        "RocketMQ remoting version and cluster advertisements",
    );
    let mut details = BTreeMap::from([(
        "Remoting outcome".into(),
        vec![format!(
            "Response code={code}; numeric version={numeric}; release-name mapping unassessed"
        )],
    )]);
    if code != 0 {
        result.row.details = details;
        return Ok(result);
    }
    let body = json(&frame[4 + length..])?;
    let brokers = body["brokerAddrTable"]
        .as_object()
        .ok_or(Error::InvalidResponse)?;
    let clusters = body["clusterAddrTable"]
        .as_object()
        .ok_or(Error::InvalidResponse)?;
    if brokers.len() > 32 || clusters.len() > 32 {
        return Err(Error::ByteLimit);
    }
    let mut cluster_ads = Vec::new();
    for (name, members) in clusters {
        let members = members.as_array().ok_or(Error::InvalidResponse)?;
        if members.len() > 32 {
            return Err(Error::ByteLimit);
        }
        let members = members
            .iter()
            .map(|v| text(v.as_str().ok_or(Error::InvalidResponse)?))
            .collect::<Result<Vec<_>, Error>>()?;
        cluster_ads.push(format!("{}: {}", text(name)?, members.join(", ")));
    }
    if cluster_ads.iter().any(|v| v.len() > 512) {
        return Err(Error::ByteLimit);
    }
    details.insert("Cluster membership advertisements".into(), cluster_ads);
    let mut ads = Vec::new();
    for (name, value) in brokers {
        let cluster = text(value["cluster"].as_str().ok_or(Error::InvalidResponse)?)?;
        if value["brokerName"].as_str() != Some(name) {
            return Err(Error::InvalidResponse);
        }
        let addresses = value["brokerAddrs"]
            .as_object()
            .ok_or(Error::InvalidResponse)?;
        if addresses.len() > 8 {
            return Err(Error::ByteLimit);
        }
        for (id, address) in addresses {
            id.parse::<u64>().map_err(|_| Error::InvalidResponse)?;
            ads.push(format!(
                "cluster={cluster}; broker={}; id={id}; address={}",
                text(name)?,
                text(address.as_str().ok_or(Error::InvalidResponse)?)?
            ));
        }
    }
    if ads.len() > 128 {
        return Err(Error::ByteLimit);
    }
    details.insert("Broker advertisements (not contacted)".into(), ads);
    result.observed(
        Identity {
            source: "rocketmq-remoting-json-106".into(),
            protocol: "RocketMQ".into(),
            product: "Apache RocketMQ".into(),
            ..Default::default()
        },
        details,
    )?;
    Ok(result)
}
pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<Inventory, Error> {
    let mut random = [0; 4];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut random))
        .map_err(|_| Error::Connection)?;
    let id = u32::from_be_bytes(random) & 0x7fffffff;
    let mut wire = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    wire.send(&request(id))?;
    let size = u32::from_be_bytes(
        wire.exact(4)?
            .try_into()
            .map_err(|_| Error::InvalidResponse)?,
    ) as usize;
    if !(4..=32768).contains(&size) {
        return Err(Error::ByteLimit);
    }
    parse(id, &wire.exact(size)?)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn remoting_requires_framing_correlation_and_cluster_schema() {
        let header = br#"{"code":0,"language":"JAVA","version":433,"opaque":17,"flag":1}"#;
        let mut frame = (header.len() as u32).to_be_bytes().to_vec();
        frame.extend(header);
        frame.extend(br#"{"brokerAddrTable":{},"clusterAddrTable":{}}"#);
        let result = parse(17, &frame).unwrap();
        assert_eq!(result.identity.unwrap().version, None);
        assert!(parse(18, &frame).is_err());
        for end in 0..frame.len() {
            assert!(parse(17, &frame[..end]).is_err());
        }
        frame[0] = 1;
        assert!(parse(17, &frame).is_err());
    }
}
