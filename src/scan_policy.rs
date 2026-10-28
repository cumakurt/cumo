// SPDX-License-Identifier: AGPL-3.0-only
//! Fail-closed native scan guardrails. External executors are not a network sandbox.
use crate::model::Task;
use serde::{Deserialize, Serialize};
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub enabled: bool,
    pub allowed: String,
    pub denied: String,
    pub ports: String,
    pub max_rate: u32,
    pub max_concurrency: usize,
    pub window_start: u8,
    pub window_end: u8,
    pub revision: u64,
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            enabled: false,
            allowed: String::new(),
            denied: String::new(),
            ports: "1-65535".into(),
            max_rate: 100,
            max_concurrency: 16,
            window_start: 0,
            window_end: 0,
            revision: 0,
        }
    }
}
pub fn validate(p: &Policy) -> Result<(), String> {
    if p.allowed.len() > 65536
        || p.denied.len() > 65536
        || !(1..=100000).contains(&p.max_rate)
        || !(1..=1024).contains(&p.max_concurrency)
        || p.window_start > 23
        || p.window_end > 23
    {
        return Err("Invalid scan policy limits".into());
    }
    crate::targets::NetworkScope::new(&p.allowed)?;
    crate::targets::NetworkScope::new(&p.denied)?;
    if p.enabled && p.allowed.trim().is_empty() {
        return Err("An enforced policy requires an allowed IP/network scope".into());
    }
    crate::model::parse_ports(&p.ports)?;
    Ok(())
}
pub fn check(
    p: &Policy,
    hosts: &[String],
    ports: &[u16],
    advanced: &crate::advanced::Options,
    audit: bool,
    nuclei: bool,
    time: Option<u64>,
) -> Result<(), String> {
    if !p.enabled {
        return Ok(());
    }
    validate(p)?;
    if audit || nuclei {
        return Err("Enforced scope permits native evidence checks only; disable credential auditing and external Nuclei execution".into());
    }
    if time.is_some_and(|time| !crate::operations::in_window(time, p.window_start, p.window_end)) {
        return Err("Outside the central policy UTC work window".into());
    }
    let allow = crate::targets::NetworkScope::new(&p.allowed)?;
    let deny = crate::targets::NetworkScope::new(&p.denied)?;
    for host in hosts {
        let target = crate::targets::Target::parse(host)?;
        if target.host.parse::<std::net::IpAddr>().is_err() {
            return Err(
                "Enforced scans require literal IP targets to prevent unpinned DNS/tool resolution"
                    .into(),
            );
        }
        if !allow.contains(&target.host) || deny.contains(&target.host) {
            return Err(format!(
                "Target {} is outside the approved scope",
                target.host
            ));
        }
    }
    let allowed = crate::model::parse_ports(&p.ports)?;
    let mut selected = Vec::new();
    if advanced.tcp {
        if hosts
            .iter()
            .any(|h| crate::targets::explicit_port(h).is_none())
        {
            selected.extend_from_slice(ports);
        }
        selected.extend(
            hosts
                .iter()
                .filter_map(|h| crate::targets::explicit_port(h)),
        );
    }
    selected.extend(crate::advanced::ports(advanced)?);
    selected.extend_from_slice(&advanced.ftp_data_ports);
    selected.extend_from_slice(&advanced.tftp_transfer_ports);
    if selected
        .iter()
        .any(|port| allowed.binary_search(port).is_err())
    {
        return Err("Selected TCP/UDP ports exceed the central allowed-port policy".into());
    }
    if advanced.trace_route && allowed.binary_search(&advanced.trace_port).is_err() {
        return Err("Path UDP port exceeds the central allowed-port policy".into());
    }
    if advanced.icmp_ping || advanced.local_neighbor || advanced.arp_discovery {
        return Err(
            "ICMP is outside this port-scoped central policy; disable it for governed scans".into(),
        );
    }
    Ok(())
}
pub fn task(p: &Policy, t: &Task, time: Option<u64>) -> Result<(), String> {
    let hosts = crate::targets::expand_with_exclusions(&t.targets, &t.exclusions)?;
    let ports = if t.advanced.tcp {
        crate::model::parse_ports(&t.ports)?
    } else {
        vec![]
    };
    check(
        p,
        &hosts,
        &ports,
        &t.advanced,
        t.audit.enabled,
        t.nuclei.is_some(),
        time,
    )
}

#[cfg(test)]
mod configured_inventory_tests {
    use super::*;
    #[test]
    fn passive_ftp_data_ports_remain_inside_the_enforced_port_scope() {
        let policy = Policy {
            enabled: true,
            allowed: "127.0.0.1".into(),
            ports: "21,50000".into(),
            ..Default::default()
        };
        let mut options = crate::advanced::Options {
            extended_checks: true,
            ftp_data_ports: vec![50000],
            ..Default::default()
        };
        assert!(
            check(
                &policy,
                &["127.0.0.1".into()],
                &[21],
                &options,
                false,
                false,
                None
            )
            .is_ok()
        );
        options.ftp_data_ports.push(50001);
        assert!(
            check(
                &policy,
                &["127.0.0.1".into()],
                &[21],
                &options,
                false,
                false,
                None
            )
            .unwrap_err()
            .contains("allowed-port")
        );
    }
}
