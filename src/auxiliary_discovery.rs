// SPDX-License-Identifier: AGPL-3.0-only
//! Additional profiles reuse Cumo's bounded transports and typed identity projection.
use crate::{
    native_metadata::{Inventory, row},
    native_wire::{Endpoint, Error},
};
use std::time::Duration;

fn profile<'a>(
    endpoint: Endpoint<'_>,
    target: &crate::targets::Target,
    options: &'a crate::advanced::Options,
) -> &'a str {
    if !options.discovery_profile.is_empty() {
        return &options.discovery_profile;
    }
    if target.scheme.is_some() && target.path != "/" {
        return match target.path.as_str() {
            "/version" => "etcd",
            "/api/v1/status/buildinfo" => "prometheus",
            "/metrics" => "exporter",
            p if crate::native_ignition::PATHS.contains(&p) => "ignition",
            _ => "",
        };
    }
    match endpoint.address.port() {
        53 => "dns",
        2379 => "etcd",
        9090 => "prometheus",
        9100 | 9182 => "exporter",
        2181 | 2281 => "zookeeper",
        4840 => "opcua",
        8088 => "ignition",
        9876 => "rocketmq",
        p if p >= 50000 && [13, 14].contains(&(p % 100)) && options.sap_control => "sapcontrol",
        _ => "",
    }
}
pub fn run(
    endpoint: Endpoint<'_>,
    target: &crate::targets::Target,
    options: &crate::advanced::Options,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<Inventory> {
    if !options.extended_checks || !endpoint.is_unicast() || !active() {
        return vec![];
    }
    let profile = profile(endpoint, target, options);
    if target.scheme.is_some() && ["dns", "zookeeper", "opcua", "rocketmq"].contains(&profile) {
        return vec![];
    }
    let failure = |error: Error| {
        let mut r = row(
            &format!("native-{profile}-discovery"),
            &format!("{profile} discovery outcome"),
        );
        r.row.evidence = error.reason().into();
        r
    };
    match profile {
        "dns" if !options.dns_record_types.is_empty() => vec![Inventory {
            row: crate::native_dns_zone::records(
                endpoint,
                &options.dns_zone,
                &options.dns_record_types,
                false,
                timeout,
                active,
            ),
            identity: None,
        }],
        "zookeeper" => crate::native_zookeeper::run(endpoint, timeout, active),
        "opcua" => {
            vec![crate::native_opcua::run(endpoint, timeout, active).unwrap_or_else(failure)]
        }
        "rocketmq" => {
            vec![crate::native_rocketmq::run(endpoint, timeout, active).unwrap_or_else(failure)]
        }
        "sapcontrol" if options.sap_control => {
            crate::native_sap_control::run(endpoint, &target.path, timeout, active)
        }
        "etcd" | "prometheus" | "exporter" | "ignition" => {
            let paths: &[&str] = match profile {
                "etcd" => &["/version"],
                "prometheus" => &["/api/v1/status/buildinfo"],
                "exporter" => &["/metrics"],
                _ => crate::native_ignition::PATHS,
            };
            let deadline = crate::native_wire::deadline(timeout);
            let mut results = Vec::new();
            for path in paths {
                if target.scheme.is_some() && target.path != "/" && target.path != *path {
                    continue;
                }
                let mut result = (|| {
                    let response = if profile == "exporter" {
                        crate::native_http::selected_metrics(endpoint, deadline, active)?
                    } else {
                        crate::native_http::selected_resource(
                            endpoint, path, true, deadline, active,
                        )?
                    };
                    if response.status != 200 {
                        let mut r = row(
                            &format!("native-{profile}-discovery"),
                            &format!("{profile} HTTP metadata"),
                        );
                        r.row.evidence = format!(
                            "GET {path}: HTTP {}; no supported identity was established",
                            response.status
                        );
                        return Ok::<_, Error>(r);
                    }
                    match profile {
                        "etcd" => crate::native_etcd::parse(&response.body),
                        "prometheus" => crate::native_prometheus::build(&response.body),
                        "exporter" => crate::native_prometheus::metrics(&response.body),
                        _ => crate::native_ignition::parse(path, &response.body),
                    }
                })()
                .unwrap_or_else(failure);
                result
                    .row
                    .details
                    .insert("Selected HTTP resource".into(), vec![(*path).into()]);
                let observed = result.identity.is_some();
                results.push(result);
                if observed || !active() {
                    break;
                }
            }
            results
        }
        _ => vec![],
    }
}

#[cfg(test)]
#[path = "auxiliary_discovery_tests.rs"]
mod tests;
