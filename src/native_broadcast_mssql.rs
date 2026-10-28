// SPDX-License-Identifier: AGPL-3.0-only
//! Local SQL Browser SSRP broadcast (CLNT_BCAST_EX); instance advertisements only.
use crate::{
    native_broadcast_scope::{self, MAX_REPLIES, Scope},
    protocol_checks::ResultRow,
};
use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

const ID: &str = "native-broadcast-ms-sql-discover";
const TITLE: &str = "MS-SQL Browser discovery broadcast";
const PORT: u16 = 1434;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SqlInstance {
    pub server: String,
    pub instance: String,
    pub version: String,
    pub clustered: bool,
    pub tcp_port: Option<u16>,
}

fn request() -> Vec<u8> {
    // SSRP CLNT_BCAST_EX
    vec![0x02]
}

pub(crate) fn parse_instances(packet: &[u8]) -> Result<Vec<SqlInstance>, &'static str> {
    if packet.len() < 3 || packet.len() > 8192 || packet[0] != 5 {
        return Err("SQL Browser reply framing is not SVR_RESP");
    }
    let declared = u16::from_le_bytes([packet[1], packet[2]]) as usize;
    if declared != packet.len() - 3 {
        return Err("SQL Browser reply length does not match the payload");
    }
    let body = std::str::from_utf8(&packet[3..]).map_err(|_| "SQL Browser reply is not UTF-8")?;
    if !body.ends_with(";;") || !body.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err("SQL Browser reply body is malformed");
    }
    let mut result = Vec::new();
    let mut seen = BTreeSet::new();
    for raw in body[..body.len() - 2].split(";;") {
        if raw.is_empty() {
            continue;
        }
        if result.len() >= MAX_REPLIES {
            break;
        }
        let fields: Vec<_> = raw.split(';').collect();
        if fields.len() < 8
            || fields[0] != "ServerName"
            || fields[2] != "InstanceName"
            || fields[4] != "IsClustered"
            || fields[6] != "Version"
            || fields[1].is_empty()
            || fields[3].is_empty()
            || !matches!(fields[5], "Yes" | "No")
        {
            return Err("SQL Browser instance record keys are incomplete");
        }
        if !seen.insert(fields[3].to_ascii_lowercase()) {
            return Err("SQL Browser reply contains a duplicate instance name");
        }
        let mut tcp_port = None;
        let mut at = 8;
        while at + 1 < fields.len() {
            match fields[at] {
                "tcp" => {
                    let value = fields[at + 1];
                    tcp_port = Some(
                        value
                            .parse::<u16>()
                            .ok()
                            .filter(|p| *p != 0)
                            .ok_or("SQL Browser TCP port is invalid")?,
                    );
                    at += 2;
                }
                "np" | "via" | "rpc" | "spx" | "adsp" => at += 2,
                "bv" if at + 5 < fields.len() => at += 6,
                _ => return Err("SQL Browser transport token is unsupported"),
            }
        }
        result.push(SqlInstance {
            server: fields[1].into(),
            instance: fields[3].into(),
            version: fields[7].into(),
            clustered: fields[5] == "Yes",
            tcp_port,
        });
    }
    if result.is_empty() {
        return Err("SQL Browser reply contained no instance advertisements");
    }
    Ok(result)
}

pub(crate) fn rows_from_peers(peers: &[(SocketAddr, Vec<SqlInstance>)]) -> Vec<ResultRow> {
    if peers.is_empty() {
        return vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            "No matching SQL Browser advertisements within the bounded window",
        )];
    }
    let mut summaries = Vec::new();
    for (from, instances) in peers.iter().take(MAX_REPLIES) {
        for instance in instances {
            if summaries.len() >= MAX_REPLIES {
                break;
            }
            summaries.push(format!(
                "{} server={} instance={} version={} clustered={} tcp={}",
                from.ip(),
                instance.server,
                instance.instance,
                instance.version,
                instance.clustered,
                instance
                    .tcp_port
                    .map(|p| p.to_string())
                    .unwrap_or_else(|| "not advertised".into())
            ));
        }
    }
    vec![native_broadcast_scope::observed(
        ID,
        TITLE,
        &format!(
            "Observed {} SQL Browser SSRP instance advertisement(s) via one bounded CLNT_BCAST_EX broadcast; server/instance names and ports are advertisements only and were not followed as scan targets; no TDS login, DAC query or SQL execution was attempted",
            summaries.len()
        ),
        vec![("mssql_browser_advertisements".into(), summaries)],
    )]
}

pub fn discover(scope: &mut Scope<'_>) -> Vec<ResultRow> {
    let destination = SocketAddr::new(IpAddr::V4(Ipv4Addr::BROADCAST), PORT);
    match native_broadcast_scope::collect_ipv4(scope, destination, &request()) {
        Err(reason) => vec![native_broadcast_scope::unassessed(
            ID,
            TITLE,
            &format!("SQL Browser broadcast probe was not sent: {reason}"),
        )],
        Ok(replies) => {
            let mut peers = Vec::new();
            let mut seen = BTreeSet::new();
            for (from, bytes) in replies {
                if peers.len() >= MAX_REPLIES {
                    break;
                }
                let Ok(instances) = parse_instances(&bytes) else {
                    continue;
                };
                if !seen.insert(from.ip()) {
                    continue;
                }
                peers.push((from, instances));
            }
            rows_from_peers(&peers)
        }
    }
}

#[cfg(test)]
#[path = "native_broadcast_mssql_tests.rs"]
mod tests;
