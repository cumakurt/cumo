// SPDX-License-Identifier: AGPL-3.0-only
//! Offline SAP instance port preparation; roles are conventional hints only.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub instances: String,
    #[serde(default)]
    pub include_static: bool,
}
#[derive(Serialize)]
pub struct Prepared {
    pub instances: Vec<u8>,
    pub ports: Vec<u16>,
    pub port_expression: String,
    pub network_requests: usize,
    pub task_created: bool,
    pub limitation: &'static str,
}
pub fn prepare(request: Request) -> Result<Prepared, String> {
    if request.instances.is_empty() || request.instances.len() > 512 {
        return Err("Select SAP instances from 00 through 99".into());
    }
    let mut instances = BTreeSet::new();
    for token in request
        .instances
        .split([',', ' ', '\n'])
        .filter(|v| !v.is_empty())
    {
        let parse = |v: &str| {
            if v.is_empty() || v.len() > 2 || !v.bytes().all(|b| b.is_ascii_digit()) {
                return Err("SAP instance must be 00 through 99");
            }
            v.parse::<u8>().map_err(|_| "Invalid SAP instance")
        };
        let (first, last) = match token.split_once('-') {
            Some((a, b)) => (parse(a)?, parse(b)?),
            None => {
                let n = parse(token)?;
                (n, n)
            }
        };
        if first > last || last > 99 {
            return Err("SAP instance range must ascend within 00 through 99".into());
        }
        instances.extend(first..=last);
    }
    if instances.is_empty() {
        return Err("Select at least one SAP instance".into());
    }
    let mut ports = BTreeSet::new();
    for n in &instances {
        let n = u16::from(*n);
        // Core dispatcher/gateway/message/ICM and Start Service profiles only.
        for base in [3200, 3300, 3600, 3900, 4800, 8000, 8100] {
            ports.insert(base + n);
        }
        for suffix in [0, 1, 13, 14] {
            ports.insert(50000 + n * 100 + suffix);
        }
    }
    if request.include_static {
        ports.extend([3298, 3299, 7210]);
    }
    let ports: Vec<_> = ports.into_iter().collect();
    let port_expression = ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",");
    Ok(Prepared {
        instances: instances.into_iter().collect(),
        ports,
        port_expression,
        network_requests: 0,
        task_created: false,
        limitation: "Core conventional port profile only. Review the selected scope; neither an instance number nor an open conventional port establishes SAP identity",
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preparation_is_bounded_deduplicated_and_never_a_scan() {
        let result = prepare(Request {
            instances: "00-01,01,99".into(),
            include_static: true,
        })
        .unwrap();
        assert_eq!(result.instances, [0, 1, 99]);
        assert!(result.ports.contains(&59914));
        assert!(result.ports.contains(&3299));
        assert_eq!(result.network_requests, 0);
        assert!(!result.task_created);
        assert_eq!(
            crate::model::parse_ports(&result.port_expression).unwrap(),
            result.ports
        );
        for bad in ["", "100", "-1", "02-01", "00-100", "0x01", "01--02", " "] {
            assert!(
                prepare(Request {
                    instances: bad.into(),
                    include_static: false
                })
                .is_err()
            );
        }
    }
}
