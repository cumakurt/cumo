// SPDX-License-Identifier: AGPL-3.0-only
//! Parent-side read-only broker. Chromium itself cannot open Internet sockets.
use super::*;

pub(super) struct Network {
    address: std::net::SocketAddr,
    deadline: Instant,
    requests: usize,
    bytes: usize,
}
impl Network {
    pub(super) fn new(url: &str) -> Result<Self, String> {
        let target = crate::targets::Target::parse(url)?;
        let port = target.port.ok_or("Missing capture port")?;
        let address = crate::scanner::capture_address(&target.host, port)?;
        Ok(Self {
            address,
            deadline: Instant::now() + Duration::from_secs(15),
            requests: 0,
            bytes: 0,
        })
    }
}
impl Browser {
    pub(super) fn capture_response(&mut self, message: &Value) -> Option<Value> {
        let request = message.pointer("/params/request")?;
        if request["method"].as_str()? != "GET" {
            return None;
        }
        let url = request["url"].as_str()?;
        let target = crate::targets::Target::parse(url).ok()?;
        let port = target.port?;
        let same_origin = network_origin(url) == self.capture_origin;
        let network = self.capture_network.as_mut()?;
        if network.requests >= 64
            || network.bytes >= 8 * 1024 * 1024
            || Instant::now() >= network.deadline
        {
            return None;
        }
        network.requests += 1;
        let mut headers = Vec::new();
        if let Some(fields) = request["headers"].as_object() {
            for (name, value) in fields {
                let name = name.to_ascii_lowercase();
                if name == "cookie"
                    || (name == "authorization" && same_origin && self.authorization.is_none())
                {
                    headers.push((name, value.as_str()?.to_owned()));
                }
            }
        }
        if same_origin && let Some(auth) = &self.authorization {
            headers.push(("authorization".into(), auth.clone()));
        }
        let response = crate::native_http::capture_resource(
            crate::native_wire::Endpoint {
                address: std::net::SocketAddr::new(network.address.ip(), port),
                host: &target.host,
                interface: "",
                tls: target.scheme.as_deref() == Some("https"),
            },
            &target.path,
            &headers,
            network.deadline,
        )
        .ok()?;
        network.bytes = network.bytes.saturating_add(response.response_wire.len());
        if network.bytes > 8 * 1024 * 1024 {
            return None;
        }
        let mut headers: Vec<Value> = response
            .headers
            .into_iter()
            .filter(|(n, _)| {
                ![
                    "connection",
                    "transfer-encoding",
                    "content-length",
                    "keep-alive",
                    "trailer",
                    "upgrade",
                    "proxy-authenticate",
                    "proxy-authorization",
                    "te",
                ]
                .contains(&n.as_str())
            })
            .map(|(n, v)| json!({"name":n,"value":v}))
            .collect();
        headers.extend(
            response
                .cookies
                .into_iter()
                .map(|v| json!({"name":"Set-Cookie","value":v})),
        );
        headers.push(json!({"name":"Content-Length","value":response.body.len().to_string()}));
        Some(
            json!({"requestId":message["params"]["requestId"],"responseCode":response.status,"responseHeaders":headers,"body":crate::digest::base64_encode(&response.body)}),
        )
    }
}
