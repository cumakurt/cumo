// SPDX-License-Identifier: AGPL-3.0-only
//! RMI registry remote-codebase annotation acceptance indicator (no class load).
//!
//! One pinned JRMP DGC dirty call carries a non-routable `file:./dummy.jar`
//! codebase annotation. If the exceptional return lacks the literal
//! `RMI class loader disabled` marker, the registry advertises remote class
//! loader acceptance. Attacker HTTP(S) URLs are never supplied and no Java
//! class bytes are fetched or executed.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};

const ID: &str = "native-rmi-classloader";
const TITLE: &str = "RMI registry remote class-loader acceptance indicator";
const RECOMMENDATION: &str = "Disable remote codebase loading for rmiregistry (`java.rmi.server.useCodebaseOnly=true`), restrict registry reachability and independently validate application trust boundaries; absence of the disabled marker is a qualified indicator, not confirmed RCE";
const DISABLED: &str = "RMI class loader disabled";
const EVIDENCE_RISK: &str = "One pinned JRMP v2 StreamProtocol Call on the selected registry targeted DGC (ObjID unique=2) opnum 0 with a non-routable file:./dummy.jar codebase annotation only. The return did not contain the literal 'RMI class loader disabled' marker, which is the documented remote class-loader acceptance signal. Detection only: no attacker HTTP(S) URL was supplied, and no Java class bytes were fetched, loaded or executed; no bind/rebind, Registry.lookup follow-up or returned-endpoint request occurred.";
const EVIDENCE_SAFE: &str = "One pinned JRMP v2 StreamProtocol Call on the selected registry targeted DGC (ObjID unique=2) opnum 0 with a non-routable file:./dummy.jar codebase annotation only. The return contained the literal 'RMI class loader disabled' marker. This observes that remote class loading was refused for this probe; it does not prove complete hardening of every RMI endpoint. No attacker URL was contacted and no class bytes were loaded.";

/// DGC dirty arguments with a local-file codebase annotation only (nmap/Metasploit shape).
const ARGS: &[u8] = &[
    0x75, 0x72, 0x00, 0x18, 0x5b, 0x4c, 0x6a, 0x61, 0x76, 0x61, 0x2e, 0x72, 0x6d, 0x69, 0x2e, 0x73,
    0x65, 0x72, 0x76, 0x65, 0x72, 0x2e, 0x4f, 0x62, 0x6a, 0x49, 0x44, 0x3b, 0x87, 0x13, 0x00, 0xb8,
    0xd0, 0x2c, 0x64, 0x7e, 0x02, 0x00, 0x00, 0x70, 0x78, 0x70, 0x00, 0x00, 0x00, 0x00, 0x77, 0x08,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x73, 0x72, 0x00, 0x05, 0x64, 0x75, 0x6d, 0x6d,
    0x79, 0xa1, 0x65, 0x44, 0xba, 0x26, 0xf9, 0xc2, 0xf4, 0x02, 0x00, 0x00, 0x74, 0x00, 0x10, 0x66,
    0x69, 0x6c, 0x65, 0x3a, 0x2e, 0x2f, 0x64, 0x75, 0x6d, 0x6d, 0x79, 0x2e, 0x6a, 0x61, 0x72, 0x78,
    0x70, 0x77, 0x01, 0x00, 0x0a,
];

fn probe() -> Vec<u8> {
    // Same StreamProtocol Call framing as native_rmi::CALL; retarget to DGC dirty.
    // Framing matches native_rmi::CALL: opnum at [36..40], hash at [40..48].
    let mut packet = vec![
        0x4a, 0x52, 0x4d, 0x49, 0x00, 0x02, 0x4c, 0x50, 0xac, 0xed, 0x00, 0x05, 0x77, 0x22, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, // ObjID unique = 2 (DGC)
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, // 14
        0x00, 0x00, 0x00, 0x00, // opnum 0 (dirty)
        0xf6, 0xb6, 0x89, 0x8d, 0x8b, 0xf2, 0x86, 0x43, // DGC interface hash
    ];
    debug_assert_eq!(packet.len(), 48);
    packet.extend_from_slice(ARGS);
    packet
}

fn contains_disabled(bytes: &[u8]) -> bool {
    bytes
        .windows(DISABLED.len())
        .any(|window| window == DISABLED.as_bytes())
}

fn unassessed(reason: &str) -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!(
            "RMI class-loader acceptance was not assessed: {reason}. No remote URL was contacted and no class bytes were loaded"
        ),
        recommendation: RECOMMENDATION.into(),
        ..Default::default()
    }
}

fn risk() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "risk_indicator".into(),
        severity: "high".into(),
        details: BTreeMap::from([(
            "Class loader marker".into(),
            vec!["absent: remote class-loader acceptance advertised".into()],
        )]),
        evidence: EVIDENCE_RISK.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

fn safe() -> ResultRow {
    ResultRow {
        id: ID.into(),
        title: TITLE.into(),
        status: "observed".into(),
        severity: "info".into(),
        details: BTreeMap::from([(
            "Class loader marker".into(),
            vec![format!("present: {DISABLED}")],
        )]),
        evidence: EVIDENCE_SAFE.into(),
        recommendation: RECOMMENDATION.into(),
    }
}

pub fn run(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return Vec::new();
    }
    if !endpoint.is_unicast() {
        return vec![unassessed("selected endpoint is not unicast")];
    }
    let packet = probe();
    if packet.windows(7).any(|w| w == b"http://") || packet.windows(8).any(|w| w == b"https://") {
        return vec![unassessed(
            "internal probe validation rejected an HTTP codebase",
        )];
    }
    if !packet
        .windows(b"file:./dummy.jar".len())
        .any(|w| w == b"file:./dummy.jar")
    {
        return vec![unassessed(
            "internal probe validation requires the local-file annotation",
        )];
    }
    match (|| -> Result<bool, Error> {
        let mut session =
            Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
        session.send(&packet)?;
        let bytes = session.until_eof(32768)?;
        if bytes.is_empty() {
            return Err(Error::InvalidResponse);
        }
        // Accept ReturnData (0x51) or exceptional payloads that still carry the marker text.
        Ok(contains_disabled(&bytes))
    })() {
        Ok(true) => vec![safe()],
        Ok(false) => vec![risk()],
        Err(Error::Cancelled) => Vec::new(),
        Err(error) => vec![unassessed(error.reason())],
    }
}

#[cfg(test)]
#[path = "native_rmi_classloader_tests.rs"]
mod tests;
