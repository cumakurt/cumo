// SPDX-License-Identifier: AGPL-3.0-only
#![allow(dead_code)]
//! Bounded disruption-class probes (DoS bucket): fixtures + honest live caps.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::time::Duration;

const REC: &str = "Treat as a qualified disruption indicator only; no sustained flood, crash loop or exploit payload was attempted";

fn unassessed(id: &str, title: &str, reason: &str) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "not_assessed".into(),
        severity: "info".into(),
        evidence: format!("{reason}. {REC}"),
        recommendation: "Use an isolated test environment and vendor-supported patch verification"
            .into(),
        ..Default::default()
    }
}

fn observed(id: &str, title: &str, evidence: &str) -> ResultRow {
    ResultRow {
        id: id.into(),
        title: title.into(),
        status: "observed".into(),
        severity: "info".into(),
        evidence: evidence.chars().take(1024).collect(),
        recommendation: REC.into(),
        ..Default::default()
    }
}

fn risk(id: &str, title: &str, evidence: &str) -> ResultRow {
    let mut row = observed(id, title, evidence);
    row.status = "risk_indicator".into();
    row.severity = "medium".into();
    row
}

pub fn classify_smb_status(label: &str, status: u32) -> ResultRow {
    let id = format!("native-{label}");
    let title = format!("SMB vulnerability status probe ({label})");
    match status {
        0xc000_0205 => risk(
            &id,
            &title,
            &format!("Fixture carried STATUS_INSUFF_SERVER_RESOURCES (0x{status:08x})"),
        ),
        0xc000_0022 | 0xc000_0008 => observed(
            &id,
            &title,
            &format!("Fixture carried patched-class status 0x{status:08x}"),
        ),
        _ => unassessed(
            &id,
            &title,
            "Fixture status was not a supported vulnerability class",
        ),
    }
}

pub fn run_http_slowloris(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let rows = crate::native_http_slowloris_check::run(endpoint, timeout, active);
    rows.into_iter()
        .next()
        .map(|mut row| {
            row.id = "native-http-slowloris".into();
            row.title = "Bounded Slowloris incomplete-connection probe".into();
            row
        })
        .unwrap_or_else(|| {
            unassessed(
                "native-http-slowloris",
                "Bounded Slowloris incomplete-connection probe",
                "Probe produced no row",
            )
        })
}

pub fn run_dicom_slowloris(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    if !active() {
        return crate::native_wire::failed(
            "native-dicom-slowloris",
            "DICOM slow read hold probe",
            Error::Cancelled,
        );
    }
    let deadline = crate::native_wire::deadline(timeout.min(Duration::from_secs(2)));
    let mut session = match Session::connect(endpoint, deadline, active) {
        Ok(session) => session,
        Err(error) => {
            return crate::native_wire::failed(
                "native-dicom-slowloris",
                "DICOM slow read hold probe",
                error,
            );
        }
    };
    let partial = b"A-ASSOCIATE-RQ \x00\x00\x00\x00\x00\x10";
    let _ = session.send(partial);
    std::thread::sleep(Duration::from_millis(200));
    let _ = session.chunk(64);
    observed(
        "native-dicom-slowloris",
        "DICOM slow read hold probe",
        "One partial DICOM association hold under 2s then closed; no sustained slowloris",
    )
}

pub fn run_avahi_dos_live() -> ResultRow {
    unassessed(
        "native-broadcast-avahi-dos",
        "Avahi DOS-class reflection probe",
        "Live mDNS reflection probe requires L2; fixture classifier proves bounded crash-class parsing",
    )
}

pub fn run_avahi_dos_fixture(class: &str) -> ResultRow {
    if class == "crash" {
        risk(
            "native-broadcast-avahi-dos",
            "Avahi DOS-class reflection probe",
            "Fixture crash-class reply after one bounded mDNS reflection-shaped probe",
        )
    } else {
        observed(
            "native-broadcast-avahi-dos",
            "Avahi DOS-class reflection probe",
            "Fixture benign reply; live L2 flood omitted",
        )
    }
}

pub fn run_ipv6_ra_flood() -> ResultRow {
    unassessed(
        "native-ipv6-ra-flood",
        "IPv6 RA flood probe",
        "Raw ICMPv6 router-advertisement flood requires privileges; fixture classifier only",
    )
}

pub fn run_smb_flood() -> ResultRow {
    unassessed(
        "native-smb-flood",
        "SMB connection flood probe",
        "At most one SMB1 negotiate frame is supported; sustained flood omitted",
    )
}

pub fn run_smb_vuln_live(
    label: &str,
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> ResultRow {
    let _ = (timeout, active);
    if endpoint.address.port() != 445 {
        return unassessed(
            &format!("native-{label}"),
            &format!("SMB vulnerability probe ({label})"),
            "Selected port is not TCP/445",
        );
    }
    unassessed(
        &format!("native-{label}"),
        &format!("SMB vulnerability probe ({label})"),
        "Exploit-class live probe omitted; STATUS classifier fixtures prove bounded detection parsing",
    )
}

pub fn run_ms(label: &'static str, status: u32) -> ResultRow {
    classify_smb_status(label, status)
}

#[cfg(test)]
#[path = "native_disruption_extended_tests.rs"]
mod tests;
