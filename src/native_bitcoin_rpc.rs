// SPDX-License-Identifier: AGPL-3.0-only
//! One fixed public network-information RPC; no wallet or transaction operation.
use crate::protocol_checks::ResultRow;
use std::{collections::BTreeMap, io::Read};
pub struct Query {
    pub id: u32,
    pub body: Vec<u8>,
}
pub fn query() -> Option<Query> {
    let mut random = [0; 4];
    std::fs::File::open("/dev/urandom")
        .ok()?
        .read_exact(&mut random)
        .ok()?;
    let id = (u32::from_be_bytes(random) & 0x7fffffff).max(1);
    let body = serde_json::to_vec(
        &serde_json::json!({"jsonrpc":"1.0","id":id,"method":"getnetworkinfo","params":[]}),
    )
    .ok()?;
    Some(Query { id, body })
}
pub fn candidate(port: u16, server: Option<&str>) -> bool {
    matches!(port, 8332 | 18332 | 18443)
        || server.is_some_and(|server| {
            server.starts_with("Bitcoin-json-rpc/")
                && server.len() <= 128
                && server.bytes().all(|b| b.is_ascii_graphic())
        })
}
pub fn unavailable() -> ResultRow {
    crate::native_wire::failed(
        "native-bitcoin-rpc-info",
        "Selected public network-information RPC",
        crate::native_wire::Error::InvalidResponse,
    )
}
pub fn assess(status: u16, body: &[u8], id: u32) -> ResultRow {
    let mut row = unavailable();
    row.details
        .insert("HTTP response status".into(), vec![status.to_string()]);
    if status != 200 {
        return row;
    }
    let parsed = (|| {
        let root = crate::native_json::parse(body)?;
        let root = root.as_object()?;
        if root.get("id")?.as_u64()? != u64::from(id) {
            return None;
        }
        if let Some(error) = root.get("error").filter(|error| !error.is_null()) {
            let code = error.get("code")?.as_i64()?;
            row.details
                .insert("RPC error code".into(), vec![code.to_string()]);
            return None;
        }
        let result = root.get("result")?.as_object()?;
        let version = result.get("version")?.as_u64()?;
        let protocol = result.get("protocolversion")?.as_u64()?;
        let subversion = result.get("subversion")?.as_str()?;
        if version > u64::from(u32::MAX)
            || protocol > u64::from(u32::MAX)
            || subversion.is_empty()
            || subversion.len() > 128
            || subversion.chars().any(char::is_control)
        {
            return None;
        }
        let mut details = BTreeMap::from([
            (
                "Server version number advertisement".into(),
                vec![version.to_string()],
            ),
            (
                "Peer protocol advertisement".into(),
                vec![protocol.to_string()],
            ),
            (
                "Server subversion advertisement".into(),
                vec![subversion.into()],
            ),
        ]);
        if let Some(active) = result.get("networkactive").and_then(|v| v.as_bool()) {
            details.insert(
                "Advertised network-active flag".into(),
                vec![active.to_string()],
            );
        }
        if let Some(connections) = result
            .get("connections")
            .and_then(|v| v.as_u64())
            .filter(|v| *v <= u64::from(u32::MAX))
        {
            details.insert(
                "Advertised connection count".into(),
                vec![connections.to_string()],
            );
        }
        Some(details)
    })();
    if let Some(details) = parsed {
        row.status = "observed".into();
        row.details.extend(details);
    }
    row.evidence="One fixed getnetworkinfo JSON-RPC request uses the selected pinned HTTP resource with a fresh request ID and no credential. Port convention or an explicit RPC server header only gates this read-only query; complete duplicate-free bounded JSON and correlated result ID with typed version/protocol/subversion markers are required. Only selected network-summary advertisements are retained; peer/local addresses, proxies, fees, warnings, wallet/transaction data and error text are discarded. Metadata does not verify installed software, current network reachability, general RPC authorization, OS, maintenance or a CVE. No wallet, key, transaction, mining, node-management mutation, returned-target request or arbitrary RPC occurs".into();
    row.recommendation="Restrict intended RPC metadata exposure and verify node access and maintenance through trusted administration inventory".into();
    row
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_rpc_correlates_typed_metadata_and_discards_sensitive_or_unrelated_content() {
        let q = query().unwrap();
        let value: serde_json::Value = serde_json::from_slice(&q.body).unwrap();
        assert_eq!(value["method"], "getnetworkinfo");
        assert_eq!(value["params"], serde_json::json!([]));
        let body=serde_json::json!({"id":q.id,"error":null,"result":{"version":280000,"protocolversion":70016,"subversion":"/Satoshi:28.0.0/","networkactive":true,"connections":3,"localaddresses":["PRIVATE"],"warnings":"PRIVATE","networks":[{"proxy":"PRIVATE"}]}}).to_string();
        let row = assess(200, body.as_bytes(), q.id);
        assert_eq!(row.status, "observed");
        assert!(!serde_json::to_string(&row).unwrap().contains("PRIVATE"));
        assert!(crate::protocol_checks::validate(&[row]));
        assert_eq!(
            assess(200, body.as_bytes(), q.id + 1).status,
            "not_assessed"
        );
        assert_eq!(assess(401, b"PRIVATE", q.id).status, "not_assessed");
        assert_eq!(
            assess(200, b"{\"id\":1,\"id\":1}", 1).status,
            "not_assessed"
        );
    }
}
#[cfg(test)]
mod transport_tests {
    use std::{
        io::{Read, Write},
        time::Duration,
    };
    #[test]
    fn selected_rpc_uses_one_fixed_post_only_after_applicable_head_and_never_sends_credentials() {
        for denied in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                for index in 0..if denied { 2 } else { 3 } {
                    let (mut socket, _) = listener.accept().unwrap();
                    socket
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    let mut header = Vec::new();
                    while !header.ends_with(b"\r\n\r\n") {
                        let mut byte = [0];
                        assert_eq!(socket.read(&mut byte).unwrap(), 1);
                        header.push(byte[0]);
                        assert!(header.len() < 8192);
                    }
                    let header = String::from_utf8(header).unwrap();
                    assert!(!header.contains("Authorization:") && !header.contains("Cookie:"));
                    if index < 2 {
                        assert!(header.starts_with(if index == 0 {
                            "HEAD /rpc?private=1 HTTP/1.1"
                        } else {
                            "OPTIONS /rpc?private=1 HTTP/1.1"
                        }));
                        socket.write_all(format!("HTTP/1.1 {} Fixture\r\nServer: Bitcoin-json-rpc/28.0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",if denied{401}else{405}).as_bytes()).unwrap();
                    } else {
                        assert!(header.starts_with("POST /rpc?private=1 HTTP/1.1"));
                        let length = header
                            .lines()
                            .find_map(|line| line.strip_prefix("Content-Length: "))
                            .unwrap()
                            .parse::<usize>()
                            .unwrap();
                        assert!(length < 512);
                        let mut body = vec![0; length];
                        socket.read_exact(&mut body).unwrap();
                        let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                        assert_eq!(value["method"], "getnetworkinfo");
                        assert_eq!(value["params"], serde_json::json!([]));
                        let body=serde_json::json!({"id":value["id"],"error":null,"result":{"version":280000,"protocolversion":70016,"subversion":"/Satoshi:28.0.0/","warnings":"PRIVATE"}}).to_string();
                        socket.write_all(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).unwrap();
                    }
                }
                listener.set_nonblocking(true).unwrap();
                assert!(listener.accept().is_err());
            });
            let rows = crate::native_http::run(
                address,
                "http://selected.invalid/rpc?private=1",
                "http",
                "",
                Duration::from_millis(200),
                false,
                || true,
            );
            server.join().unwrap();
            let row = rows
                .iter()
                .find(|row| row.id == "native-bitcoin-rpc-info")
                .unwrap();
            assert_eq!(row.status, if denied { "not_assessed" } else { "observed" });
            assert!(!serde_json::to_string(row).unwrap().contains("PRIVATE"));
            assert!(!serde_json::to_string(row).unwrap().contains("private=1"));
        }
    }
}
