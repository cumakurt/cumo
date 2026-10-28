// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]
//! External service query orchestration for Phase B host and protocol behaviors.
use crate::{
    advanced::Options, native_external_contract::QueryConfig, native_wire::Endpoint,
    protocol_checks::ResultRow,
};
use std::{net::IpAddr, time::Duration};

pub fn config(options: &Options) -> QueryConfig<'_> {
    QueryConfig {
        enabled: options.external_service_queries,
        endpoint: &options.external_service_endpoint,
        api_key: &options.external_service_api_key,
        aux: &options.external_service_aux,
    }
}

pub fn probe_host(
    ip: IpAddr,
    host: &str,
    options: &Options,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    crate::native_external_host::probe_host(ip, host, &config(options), timeout, active)
}

pub fn probe_smtp(
    endpoint: Endpoint<'_>,
    options: &Options,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !options.external_service_queries {
        return Vec::new();
    }
    let cfg = config(options);
    vec![
        crate::native_external_protocol::run_smtp_enum_users(endpoint, &cfg, timeout, active),
        crate::native_external_protocol::run_smtp_open_relay(endpoint, &cfg, timeout, active),
    ]
}

pub fn probe_dns(
    endpoint: Endpoint<'_>,
    options: &Options,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !options.external_service_queries {
        return Vec::new();
    }
    let cfg = config(options);
    vec![
        crate::native_external_protocol::run_dns_random_srcport(endpoint, &cfg, timeout, active),
        crate::native_external_protocol::run_dns_random_txid(endpoint, &cfg, timeout, active),
    ]
}
