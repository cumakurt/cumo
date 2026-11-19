// SPDX-License-Identifier: AGPL-3.0-only
//! Optional, user-initiated external enrichment. Secrets are passed through stdin only.
use serde::Deserialize;
use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    thread,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FofaRequest {
    pub email: String,
    pub key: String,
    pub query: String,
    #[serde(default = "default_size")]
    pub size: usize,
}

fn default_size() -> usize {
    100
}

pub fn fofa_search(request: FofaRequest) -> Result<serde_json::Value, String> {
    if request.email.is_empty()
        || request.email.len() > 256
        || request.key.is_empty()
        || request.key.len() > 512
        || request.email.chars().any(char::is_control)
        || request.key.chars().any(char::is_control)
    {
        return Err("Enter valid FOFA account credentials.".into());
    }
    if request.query.trim().is_empty()
        || request.query.len() > 2048
        || request.query.chars().any(char::is_control)
    {
        return Err("FOFA query must contain 1–2048 printable characters.".into());
    }
    if !(1..=100).contains(&request.size) {
        return Err("FOFA page size must be between 1 and 100.".into());
    }
    let query = base64(request.query.trim().as_bytes());
    let config = format!(
        "url = \"https://fofa.info/api/v1/search/all\"\nget\ndata-urlencode = \"email={}\"\ndata-urlencode = \"key={}\"\ndata-urlencode = \"qbase64={}\"\ndata-urlencode = \"fields=host,ip,port,title\"\ndata-urlencode = \"size={}\"\ndata-urlencode = \"page=1\"\ndata-urlencode = \"r_type=json\"\n",
        config_quote(&request.email),
        config_quote(&request.key),
        query,
        request.size
    );
    let mut child = Command::new("curl")
        .args([
            "--disable",
            "--config",
            "-",
            "--silent",
            "--show-error",
            "--max-time",
            "20",
            "--connect-timeout",
            "5",
            "--max-filesize",
            "1048576",
            "--proto",
            "=https",
            "--tlsv1.2",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| "FOFA lookup requires curl to be installed.".to_string())?;
    child
        .stdin
        .take()
        .ok_or("Could not open FOFA request input")?
        .write_all(config.as_bytes())
        .map_err(|_| "Could not submit FOFA request")?;
    let stdout = child.stdout.take().ok_or("Could not read FOFA response")?;
    let reader = thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = stdout.take(1_048_577).read_to_end(&mut bytes);
        bytes
    });
    let output = child
        .wait_with_output()
        .map_err(|_| "FOFA request did not complete")?;
    let response_bytes = reader.join().map_err(|_| "FOFA response reader failed")?;
    if response_bytes.len() > 1_048_576 {
        return Err("FOFA response exceeded the 1 MiB limit.".into());
    }
    if !output.status.success() {
        return Err("FOFA service request failed; check connectivity and account access.".into());
    }
    let response: serde_json::Value =
        serde_json::from_slice(&response_bytes).map_err(|_| "FOFA returned invalid JSON")?;
    parse_response(response, request.size)
}

fn parse_response(response: serde_json::Value, size: usize) -> Result<serde_json::Value, String> {
    if response["error"].as_bool() == Some(true) {
        return Err("FOFA rejected the query or account credentials.".into());
    }
    let rows = response["results"]
        .as_array()
        .ok_or("FOFA response has no results array")?;
    let results = rows
        .iter()
        .take(size)
        .filter_map(|row| {
            let fields = row.as_array()?;
            let text = |index: usize| {
                fields
                    .get(index)
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("")
                    .to_owned()
            };
            let host = text(0);
            let ip = text(1);
            let port = text(2);
            let title = text(3);
            if host.is_empty() && ip.is_empty() {
                return None;
            }
            Some(serde_json::json!({"host":host,"ip":ip,"port":port,"title":title}))
        })
        .collect::<Vec<_>>();
    Ok(serde_json::json!({"total":response["size"],"returned":results.len(),"results":results}))
}

fn config_quote(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let a = chunk[0];
        let b = *chunk.get(1).unwrap_or(&0);
        let c = *chunk.get(2).unwrap_or(&0);
        output.push(TABLE[(a >> 2) as usize] as char);
        output.push(TABLE[(((a & 3) << 4) | (b >> 4)) as usize] as char);
        output.push(if chunk.len() > 1 {
            TABLE[(((b & 15) << 2) | (c >> 6)) as usize] as char
        } else {
            '='
        });
        output.push(if chunk.len() > 2 {
            TABLE[(c & 63) as usize] as char
        } else {
            '='
        });
    }
    output
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn base64_query_encoding_is_standard() {
        assert_eq!(base64(b"domain=example.com"), "ZG9tYWluPWV4YW1wbGUuY29t");
    }
    #[test]
    fn validates_request_bounds_before_network() {
        assert!(
            fofa_search(FofaRequest {
                email: "e".into(),
                key: "k".into(),
                query: "domain=example.com".into(),
                size: 101
            })
            .is_err()
        );
        assert!(
            fofa_search(FofaRequest {
                email: "e".into(),
                key: "k".into(),
                query: "\n".into(),
                size: 1
            })
            .is_err()
        );
    }
    #[test]
    fn response_parser_keeps_only_requested_columns_and_caps_results() {
        let source = serde_json::json!({"error":false,"size":9,"results":[
            ["one.example","192.0.2.1","443","First","discard"],
            ["two.example","192.0.2.2","80","Second"]
        ]});
        let result = parse_response(source, 1).unwrap();
        assert_eq!(result["total"], 9);
        assert_eq!(result["returned"], 1);
        assert_eq!(result["results"][0]["host"], "one.example");
        assert_eq!(result["results"][0]["port"], "443");
        assert!(result["results"][0].get("discard").is_none());
    }
    #[test]
    fn response_errors_do_not_echo_provider_detail() {
        let response = serde_json::json!({"error":true,"errmsg":"secret-like provider detail"});
        assert!(
            parse_response(response, 1)
                .unwrap_err()
                .contains("credentials")
        );
    }
}
