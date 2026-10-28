// SPDX-License-Identifier: AGPL-3.0-only
//! Endpoint-pinned extended UDP inventories shared by scan discovery.
use crate::{
    advanced::{Options, UdpObservation},
    native_wire::Endpoint,
};
use std::time::Duration;
pub fn probe_on(
    endpoint: Endpoint<'_>,
    options: &Options,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    if options.exclude_printers && crate::net_policy::is_printer_port(endpoint.address.port()) {
        return UdpObservation {
            port: endpoint.address.port(),
            status: "unknown".into(),
            protocol: "UDP (excluded)".into(),
            records: vec![],
            evidence: "Selected printer/scanner port excluded by scan policy; no UDP request sent"
                .into(),
        };
    }
    if !active() {
        return UdpObservation {
            port: endpoint.address.port(),
            status: "unknown".into(),
            protocol: "UDP".into(),
            records: vec![],
            evidence: "UDP inventory cancelled before sending a probe".into(),
        };
    }
    let port = endpoint.address.port();
    let basic = || crate::advanced::udp_probe_on(endpoint.address, timeout, endpoint.interface);
    let mut observation = if options.extended_checks {
        if let Some(profile) = selected_metadata_profile(port) {
            metadata_probe(profile, endpoint, timeout, active)
        } else {
            match port {
                34964 if options.profinet_cm_lookup => rows_observation(
                    endpoint,
                    "PROFINET CM",
                    vec![
                        crate::native_profinet_cm::query(endpoint, timeout, &mut *active)
                            .unwrap_or_else(|error| {
                                crate::native_wire::failed(
                                    "native-profinet-cm-lookup",
                                    "PROFINET CM endpoint metadata",
                                    error,
                                )
                            }),
                    ],
                ),
                1604 => browser_inventory(endpoint, timeout, active),
                8767 if options.teamspeak2_guest_inventory => rows_observation(
                    endpoint,
                    "TeamSpeak2",
                    vec![
                        crate::native_teamspeak2::query(endpoint, timeout, &mut *active)
                            .unwrap_or_else(|error| {
                                crate::native_wire::failed(
                                    "native-teamspeak2-version",
                                    "TeamSpeak2 guest version",
                                    error,
                                )
                            }),
                    ],
                ),
                69 if !options.tftp_filenames.is_empty() => rows_observation(
                    endpoint,
                    "TFTP",
                    vec![
                        crate::native_tftp_enum::run(
                            endpoint,
                            timeout,
                            &options.tftp_filenames,
                            &options.tftp_transfer_ports,
                            &mut *active,
                        )
                        .unwrap_or_else(|error| {
                            crate::native_wire::failed(
                                "native-tftp-enum",
                                "TFTP explicit filename inventory",
                                error,
                            )
                        }),
                    ],
                ),
                69 => crate::native_tftp::probe_on(endpoint, timeout, &mut *active),
                67 => crate::native_dhcp::probe_on(endpoint, timeout, &mut *active),
                500 | 4500 => crate::datagram_discovery::probe_on(endpoint, timeout, &mut *active),
                5684 => crate::native_coap::probe_on(
                    Endpoint {
                        tls: true,
                        ..endpoint
                    },
                    &options.coap_resource,
                    timeout,
                    &mut *active,
                ),
                5683 if options.coap_resource != crate::native_coap::DEFAULT_RESOURCE => {
                    crate::native_coap::probe_on(
                        endpoint,
                        &options.coap_resource,
                        timeout,
                        &mut *active,
                    )
                }
                137 => crate::native_netbios::probe_on(endpoint, timeout, &mut *active),
                177 => crate::native_xdmcp::probe_on(endpoint, timeout, &mut *active),
                3702 => crate::native_wsdd::probe_on(endpoint, timeout, &mut *active),
                5353 => crate::native_dnssd::probe_on(
                    endpoint,
                    options.exclude_printers,
                    timeout,
                    &mut *active,
                ),
                8611 | 8612 => crate::native_bjnp::probe_on(
                    endpoint,
                    if port == 8611 {
                        crate::native_bjnp::Device::Printer
                    } else {
                        crate::native_bjnp::Device::Scanner
                    },
                    timeout,
                    &mut *active,
                ),
                623 => crate::native_ipmi::probe_on(endpoint, timeout, &mut *active),
                10001 => crate::native_ubiquiti::probe_on(endpoint, timeout, &mut *active),
                31337 => crate::native_backorifice::probe_on(endpoint, timeout, &mut *active),
                3784 => crate::native_ventrilo::probe_on(endpoint, timeout, &mut *active),
                2302 => crate::native_freelancer::probe_on(endpoint, timeout, &mut *active),
                64738 => crate::native_murmur::probe_on(endpoint, timeout, &mut *active),
                4569 => crate::native_iax2::probe_on(endpoint, timeout, &mut *active),
                5060 => crate::native_sip::probe_on(endpoint, timeout, &mut *active),
                3671 => crate::native_knx::probe_on(endpoint, timeout, &mut *active),
                6481 => crate::native_service_tags::probe_on(endpoint, timeout, &mut *active),
                6881..=6889 => crate::native_dht::probe_on(endpoint, timeout, &mut *active),
                1434 => crate::native_sql_browser::probe_on(endpoint, timeout, &mut *active),
                11211 => crate::native_memcached::udp(endpoint, timeout, &mut *active),
                111 => crate::native_rpc::udp(endpoint, timeout, &mut *active),
                1258 | 2126 | 3123 | 12444 | 13200 | 22126 | 23196 | 27138 | 27244 | 27777
                | 28138 => crate::native_ase::probe_on(endpoint, timeout, &mut *active),
                27960 => crate::native_quake::probe_on(endpoint, timeout, &mut *active),
                27950 => crate::native_quake_master::probe_on(endpoint, timeout, &mut *active),
                26000..=26004 => crate::native_quake1::probe_on(endpoint, timeout, &mut *active),
                _ => basic(),
            }
        }
    } else {
        basic()
    };
    if options.extended_checks && matches!(port, 500 | 4500 | 177) {
        let workflow = if port == 177 {
            "native-xdmcp-discover"
        } else {
            "native-ike-version"
        };
        observation.records.insert(
            0,
            crate::advanced::Record {
                kind: "Native discovery workflow".into(),
                name: format!("{workflow}/status"),
                value: if observation.status == "responded" {
                    "observed"
                } else {
                    "not_assessed"
                }
                .into(),
            },
        );
    }
    if options.extended_checks {
        // Keep the existing DNS-SD exchange on this shared port. The printer
        // metadata query is additional, directed and excluded by printer policy.
        if port == 5353 && !options.exclude_printers && active() {
            let lexmark = metadata_probe(MetadataProfile::Lexmark, endpoint, timeout, active);
            if lexmark.status == "responded" {
                observation.status = "responded".into();
                observation.protocol = "DNS-SD / Lexmark HBN3 advertisements".into();
                observation.evidence = "Bounded directed DNS-SD and Lexmark HBN3 advertisement exchanges on the same selected UDP endpoint. Metadata rows retain their protocol origin; returned addresses are never contacted".into();
            }
            // A shared-port DNS-SD inventory can fill the report budget before
            // printer metadata is appended. Keep the workflow status first so
            // truncation never turns missing or rejected metadata into success.
            let (statuses, details): (Vec<_>, Vec<_>) = lexmark
                .records
                .into_iter()
                .partition(|record| record.name.ends_with("/status"));
            observation.records.splice(..0, statuses);
            observation.records.extend(details);
        }
        if port == 123 && observation.protocol == "NTP" {
            ntp_metadata(&mut observation, endpoint, timeout, &mut *active);
        }
        if port == 123 && options.ntp_monitor_inventory && active() {
            ntp_monitor_metadata(&mut observation, endpoint, timeout, &mut *active);
        }
        if port == 5060 && !options.sip_user_candidates.is_empty() && active() {
            append_workflow_rows(
                &mut observation,
                endpoint,
                "SIP",
                crate::native_sip_users::run(
                    endpoint,
                    &options.sip_user_candidates,
                    timeout,
                    &mut *active,
                ),
            );
        }
        if port == 5060 && options.intrusive_mutation && active() {
            append_workflow_rows(
                &mut observation,
                endpoint,
                "SIP",
                crate::native_sip_call_spoof::run(endpoint, timeout, &mut *active),
            );
        }
        if crate::native_coap::needs_continuation(&observation) {
            observation.records = crate::native_coap::resources_on_uri(
                endpoint,
                &options.coap_resource,
                timeout,
                &mut *active,
            );
        }
        if port == 53 && !options.dns_record_types.is_empty() {
            let initial = observation.evidence.clone();
            append_workflow_rows(
                &mut observation,
                endpoint,
                "DNS",
                vec![crate::native_dns_zone::records(
                    endpoint,
                    &options.dns_zone,
                    &options.dns_record_types,
                    true,
                    timeout,
                    &mut *active,
                )],
            );
            if observation.protocol == "DNS" && observation.status == "responded" {
                observation.evidence = "Correlated selected-owner DNS record replies established the protocol independently of the initial identity probe. Returned names and addresses are advertisements only".into();
                observation.records.insert(
                    0,
                    crate::advanced::Record {
                        kind: "DNS discovery".into(),
                        name: "initial_probe_outcome".into(),
                        value: initial,
                    },
                );
            }
        }
        if port == 53 && observation.protocol == "DNS" {
            observation
                .records
                .extend(crate::native_dns::udp(endpoint, timeout, &mut *active));
            observation
                .records
                .extend(crate::native_dns_recursion::inventory(
                    endpoint,
                    timeout,
                    &mut *active,
                ));
            if options.fuzz_checks && active() {
                append_workflow_rows(
                    &mut observation,
                    endpoint,
                    "DNS",
                    crate::native_fuzz_checks::run_dns_fuzz(endpoint, timeout, &mut *active),
                );
            }
            if options.intrusive_mutation && active() {
                append_workflow_rows(
                    &mut observation,
                    endpoint,
                    "DNS",
                    crate::native_dns_update::run(
                        endpoint,
                        &options.dns_update_name,
                        timeout,
                        &mut *active,
                    ),
                );
            }
        }
        if port == 47808 && observation.protocol == "BACnet/IP" {
            observation.records = crate::native_bacnet::inventory(endpoint, timeout, &mut *active);
        }
    }
    observation
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MetadataProfile {
    Lexmark,
    Vuze,
    Wdb,
}

fn selected_metadata_profile(port: u16) -> Option<MetadataProfile> {
    match port {
        9100 => Some(MetadataProfile::Lexmark),
        17555 | 49160..=49162 => Some(MetadataProfile::Vuze),
        17185 => Some(MetadataProfile::Wdb),
        _ => None,
    }
}

fn metadata_probe(
    profile: MetadataProfile,
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let (protocol, rows) = match profile {
        MetadataProfile::Lexmark => (
            "Lexmark HBN3 advertisement",
            crate::native_lexmark::run(endpoint, timeout, active),
        ),
        MetadataProfile::Vuze => (
            "Vuze/Azureus DHT advertisement",
            crate::native_vuze::run(endpoint, timeout, active),
        ),
        MetadataProfile::Wdb => {
            let mut observation = crate::native_wdb::probe_on(endpoint, timeout, active);
            // The WDB adapter projects only an actual observed row as responded.
            let status = if observation.status == "responded" {
                "observed"
            } else {
                "not_assessed"
            };
            observation.records.insert(
                0,
                crate::advanced::Record {
                    kind: "native-wdb-version".into(),
                    name: "native-wdb-version/status".into(),
                    value: status.into(),
                },
            );
            return observation;
        }
    };
    let mut observation = UdpObservation {
        port: endpoint.address.port(),
        status: "unknown".into(),
        protocol: protocol.into(),
        evidence: "Selected UDP inventory was cancelled before a complete advertisement".into(),
        records: Vec::new(),
    };
    // Persist typed workflow outcomes before fields so a report limit cannot
    // hide the difference between an advertisement and an unassessed exchange.
    for row in &rows {
        observation.records.push(crate::advanced::Record {
            kind: row.id.clone(),
            name: format!("{}/status", row.id),
            value: row.status.clone(),
        });
    }
    if rows.is_empty() {
        let check_id = match profile {
            MetadataProfile::Lexmark => "native-lexmark-config",
            MetadataProfile::Vuze => "native-vuze-dht-info",
            MetadataProfile::Wdb => "native-wdb-version",
        };
        observation.records.push(crate::advanced::Record {
            kind: check_id.into(),
            name: format!("{check_id}/status"),
            value: "not_assessed".into(),
        });
    }
    for row in rows {
        observation.evidence = row.evidence;
        if row.status == "observed" {
            observation.status = "responded".into();
        }
        observation
            .records
            .extend(
                row.details
                    .into_iter()
                    .map(|(name, values)| crate::advanced::Record {
                        kind: row.id.clone(),
                        name,
                        value: values.join("; "),
                    }),
            );
    }
    observation
}
fn ntp_monitor_metadata(
    observation: &mut UdpObservation,
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) {
    let row = if observation
        .records
        .iter()
        .any(|record| record.name == "stratum" && record.value == "0")
    {
        crate::protocol_checks::ResultRow{id:"native-ntp-monlist".into(),title:"NTP monitor inventory".into(),
            status:"not_assessed".into(),severity:"info".into(),
            evidence:"Monitor lookup skipped after a stratum-zero or Kiss-o'-Death reply; no follow-up request sent".into(),..Default::default()}
    } else {
        crate::native_ntp_monitor::query(endpoint, timeout, active).unwrap_or_else(|error| {
            crate::native_wire::failed("native-ntp-monlist", "NTP monitor inventory", error)
        })
    };
    append_workflow_rows(observation, endpoint, "NTP", vec![row]);
}

fn ntp_metadata(
    observation: &mut UdpObservation,
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) {
    if observation
        .records
        .iter()
        .any(|record| record.name == "stratum" && record.value == "0")
    {
        observation.records.push(crate::advanced::Record { kind: "NTP system metadata".into(), name: "assessment".into(), value: "READVAR skipped after a stratum-zero or Kiss-o'-Death reply; no follow-up request sent".into() });
    } else {
        observation.records.extend(crate::native_ntp::inventory(
            endpoint,
            timeout,
            &mut *active,
        ));
    }
    observation.evidence.push_str(" Selected system READVAR outcome retained separately; this query does not enumerate clients/peers or change configuration/time.");
}
// Discovery and identity queries each have their own wire budget, but their
// combined observation must also fit the persisted report contract.
fn bound_records(observation: &mut UdpObservation) {
    const MAX_RECORDS: usize = 64;
    if observation.records.len() > MAX_RECORDS {
        let omitted = observation.records.len() - (MAX_RECORDS - 1);
        observation.records.truncate(MAX_RECORDS - 1);
        observation.records.push(crate::advanced::Record {
            kind: "Inventory limit".into(),
            name: "omitted_records".into(),
            value: format!("{omitted} additional metadata records omitted to fit the report limit; this is not a complete inventory"),
        });
        observation.evidence.push_str(" Additional metadata exceeded the 64-record report limit; the omitted count is retained and this inventory is incomplete.");
    }
}

fn browser_inventory(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> UdpObservation {
    let deadline = crate::native_wire::deadline(timeout);
    let mut rows = Vec::new();
    for apps in [true, false] {
        if !active() {
            break;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        let id = if apps {
            "native-citrix-enum-apps"
        } else {
            "native-citrix-enum-servers"
        };
        rows.push(
            crate::native_ica_browser::query(endpoint, apps, remaining / 4, &mut *active)
                .unwrap_or_else(|error| {
                    crate::native_wire::failed(id, "ICA Browser inventory", error)
                }),
        );
    }
    rows_observation(endpoint, "ICA Browser", rows)
}
fn append_workflow_rows(
    observation: &mut UdpObservation,
    endpoint: Endpoint<'_>,
    protocol: &str,
    rows: Vec<crate::protocol_checks::ResultRow>,
) {
    let extra = rows_observation(endpoint, protocol, rows);
    if extra.status == "responded" {
        observation.status = "responded".into();
        observation.protocol = protocol.into();
    }
    let (statuses, details): (Vec<_>, Vec<_>) = extra
        .records
        .into_iter()
        .partition(|record| record.name.ends_with("/status"));
    observation.records.splice(..0, statuses);
    observation.records.extend(details);
}

fn rows_observation(
    endpoint: Endpoint<'_>,
    protocol: &str,
    mut rows: Vec<crate::protocol_checks::ResultRow>,
) -> UdpObservation {
    crate::protocol_checks::bound(&mut rows);
    let mut observation = UdpObservation {
        port: endpoint.address.port(),
        protocol: protocol.into(),
        status: if rows.iter().any(|row| row.status == "observed") {
            "responded"
        } else {
            "unknown"
        }
        .into(),
        evidence:
            "Bounded pinned UDP workflow outcomes; silence or incomplete exchanges remain unknown"
                .into(),
        records: Vec::new(),
    };
    for row in &rows {
        observation.records.push(crate::advanced::Record {
            kind: row.id.clone(),
            name: format!("{}/status", row.id),
            value: row.status.clone(),
        });
    }
    for row in &rows {
        observation.records.push(crate::advanced::Record {
            kind: row.id.clone(),
            name: format!("{}/scope", row.id),
            value: row.evidence.clone(),
        });
    }
    for row in rows {
        for (name, values) in row.details {
            for value in values {
                observation.records.push(crate::advanced::Record {
                    kind: row.id.clone(),
                    name: name.clone(),
                    value,
                });
            }
        }
    }
    bound_records(&mut observation);
    observation
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selected_dns_records_work_when_the_initial_chaos_identity_probe_is_silent() {
        use std::{
            net::UdpSocket,
            sync::{
                Arc,
                atomic::{AtomicBool, Ordering},
            },
            time::Instant,
        };
        let socket =
            UdpSocket::bind("127.0.0.3:53").expect("exclusive loopback DNS record fixture");
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let address = socket.local_addr().unwrap();
        let stopped = Arc::new(AtomicBool::new(false));
        let stop = stopped.clone();
        let server = std::thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut first = true;
            let mut kinds = Vec::new();
            while !stop.load(Ordering::Relaxed) && Instant::now() < deadline {
                let mut packet = [0; 8192];
                let (length, peer) = match socket.recv_from(&mut packet) {
                    Ok(v) => v,
                    Err(e)
                        if matches!(
                            e.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) =>
                    {
                        continue;
                    }
                    Err(e) => panic!("{e}"),
                };
                if first {
                    first = false;
                    continue;
                }
                let request = &packet[..length];
                let mut at = 12;
                let owner = crate::native_dnssd::name(request, &mut at).unwrap();
                let kind = u16::from_be_bytes(request[at..at + 2].try_into().unwrap());
                let class = u16::from_be_bytes(request[at + 2..at + 4].try_into().unwrap());
                let selected = class == 1
                    && owner == vec![b"example".to_vec(), b"test".to_vec()]
                    && [15, 16, 5].contains(&kind);
                let mut reply = request[..at + 4].to_vec();
                reply[2] = 0x80;
                reply[3] = if selected { 0 } else { 5 };
                reply[6..12].fill(0);
                if selected {
                    kinds.push(kind);
                    reply[7] = 1;
                    let body = match kind {
                        15 => b"\0\x0a\x04mail\x07example\x04test\0".as_slice(),
                        16 => b"\x03one\x03two",
                        5 => b"\x05alias\x07example\x04test\0",
                        _ => unreachable!(),
                    };
                    reply.extend([0xc0, 0x0c]);
                    reply.extend(kind.to_be_bytes());
                    reply.extend([0, 1, 0, 0, 0, 60]);
                    reply.extend((body.len() as u16).to_be_bytes());
                    reply.extend(body);
                }
                socket.send_to(&reply, peer).unwrap();
            }
            kinds
        });
        let options = Options {
            extended_checks: true,
            dns_zone: "example.test".into(),
            dns_record_types: vec!["MX".into(), "TXT".into(), "CNAME".into()],
            ..Default::default()
        };
        let observation = probe_on(
            Endpoint {
                address,
                host: "127.0.0.3",
                interface: "",
                tls: false,
            },
            &options,
            Duration::from_millis(20),
            &mut || true,
        );
        stopped.store(true, Ordering::Relaxed);
        let kinds = server.join().unwrap();
        assert_eq!(kinds, [15, 16, 5]);
        assert_eq!(observation.status, "responded");
        assert_eq!(observation.protocol, "DNS");
        assert!(
            observation
                .records
                .iter()
                .any(|r| r.name == "native-dns-record-inventory/status" && r.value == "observed")
        );
        assert!(
            observation
                .records
                .iter()
                .any(|r| r.name == "initial_probe_outcome")
        );
        crate::advanced::validate_report(&crate::advanced::Report {
            udp: vec![observation],
            ..Default::default()
        })
        .unwrap();
    }
    #[test]
    fn opt_in_inventory_append_preserves_base_evidence_and_typed_failure_without_open_inference() {
        let endpoint = Endpoint {
            address: "192.0.2.1:123".parse().unwrap(),
            host: "192.0.2.1",
            interface: "",
            tls: false,
        };
        let mut observation = UdpObservation {
            port: 123,
            protocol: "NTP".into(),
            status: "unknown".into(),
            evidence: "Base query had no usable reply".into(),
            records: vec![],
        };
        append_workflow_rows(
            &mut observation,
            endpoint,
            "NTP",
            vec![crate::native_wire::failed(
                "native-ntp-monlist",
                "Monitor",
                crate::native_wire::Error::Deadline,
            )],
        );
        assert_eq!(observation.status, "unknown");
        assert!(observation.evidence.contains("Base query"));
        assert_eq!(observation.records[0].name, "native-ntp-monlist/status");
        assert_eq!(observation.records[0].value, "not_assessed");
        append_workflow_rows(
            &mut observation,
            endpoint,
            "NTP",
            vec![crate::protocol_checks::ResultRow {
                id: "native-ntp-monlist".into(),
                title: "Monitor".into(),
                status: "observed".into(),
                severity: "info".into(),
                evidence: "Complete bounded legacy reply".into(),
                ..Default::default()
            }],
        );
        assert_eq!(observation.status, "responded");
        assert_eq!(observation.records[0].value, "observed");
    }
    #[test]
    fn new_directed_metadata_profiles_reject_multicast_broadcast_and_unspecified_peers_before_io() {
        for address in [
            "224.0.0.1:1434",
            "255.255.255.255:1434",
            "0.0.0.0:1434",
            "[ff02::1]:1434",
            "[::]:1434",
        ] {
            let endpoint = Endpoint {
                address: address.parse().unwrap(),
                host: "unused.example.test",
                interface: "",
                tls: false,
            };
            let mut forbidden = || panic!("non-unicast metadata must not enter transport");
            assert_eq!(
                crate::native_sql_browser::probe_on(
                    endpoint,
                    Duration::from_secs(1),
                    &mut forbidden
                )
                .status,
                "unknown"
            );
            assert_eq!(
                crate::native_dht::probe_on(endpoint, Duration::from_secs(1), &mut forbidden)
                    .status,
                "unknown"
            );
            assert_eq!(
                crate::native_quake_master::probe_on(
                    endpoint,
                    Duration::from_secs(1),
                    &mut forbidden
                )
                .status,
                "unknown"
            );
            assert!(
                crate::native_tn3270::run(endpoint, Duration::from_secs(1), &mut forbidden)
                    .is_err()
            );
            assert!(
                crate::native_nfs4::run(
                    endpoint,
                    crate::native_wire::deadline(Duration::from_secs(1)),
                    &mut forbidden
                )
                .iter()
                .all(|r| r.status == "not_assessed")
            );
            assert_eq!(
                crate::native_socks_echo::run(
                    endpoint,
                    "192.0.2.9:7007",
                    "",
                    Duration::from_secs(1),
                    &mut forbidden
                )
                .status,
                "not_assessed"
            );
        }
    }
    #[test]
    fn excluded_printer_ports_stop_before_transport_setup_even_for_direct_callers() {
        for extended_checks in [false, true] {
            let options = Options {
                exclude_printers: true,
                extended_checks,
                ..Options::default()
            };
            for port in crate::net_policy::PRINTER_PORTS {
                let observation = probe_on(
                    Endpoint {
                        address: std::net::SocketAddr::from(([127, 0, 0, 1], *port)),
                        host: "localhost",
                        interface: "",
                        tls: false,
                    },
                    &options,
                    Duration::from_secs(1),
                    &mut || panic!("excluded UDP port must not reach transport setup"),
                );
                assert_eq!(observation.status, "unknown");
                assert!(observation.evidence.contains("no UDP request sent"));
            }
        }
    }
    #[test]
    fn ntp_kiss_of_death_prevents_a_followup_control_request() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let mut request = vec![0; 48];
        request[40..48].copy_from_slice(&[1; 8]);
        let mut reply = vec![0; 48];
        reply[0] = 0x24;
        reply[12..16].copy_from_slice(b"RATE");
        reply[24..32].copy_from_slice(&request[40..48]);
        let mut observation = UdpObservation {
            port: 123,
            protocol: "NTP".into(),
            status: "responded".into(),
            evidence: "Correlated NTP reply".into(),
            records: crate::native_ntp::time_records(&request, &reply).unwrap(),
        };
        ntp_metadata(
            &mut observation,
            Endpoint {
                address: socket.local_addr().unwrap(),
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_millis(100),
            &mut || true,
        );
        assert!(
            observation
                .records
                .iter()
                .any(|record| record.value.contains("READVAR skipped"))
        );
        ntp_monitor_metadata(
            &mut observation,
            Endpoint {
                address: socket.local_addr().unwrap(),
                host: "localhost",
                interface: "",
                tls: false,
            },
            Duration::from_millis(100),
            &mut || panic!("KoD must prevent monitor transport"),
        );
        assert!(
            observation
                .records
                .iter()
                .any(|record| record.name == "native-ntp-monlist/status"
                    && record.value == "not_assessed")
        );
        assert!(
            observation
                .records
                .iter()
                .any(|record| record.value.contains("Monitor lookup skipped"))
        );
        assert!(socket.recv_from(&mut [0; 128]).is_err());
    }
    #[test]
    fn combined_dns_metadata_remains_reloadable_with_explicit_incompleteness() {
        for count in [0, 63, 64, 65, 192] {
            let mut observation = UdpObservation {
                port: 53,
                protocol: "DNS".into(),
                status: "responded".into(),
                evidence: "Correlated discovery and two identity replies".into(),
                records: (0..count)
                    .map(|index| crate::advanced::Record {
                        kind: "DNS identity".into(),
                        name: "TXT".into(),
                        value: format!("identity-{index}"),
                    })
                    .collect(),
            };
            bound_records(&mut observation);
            assert_eq!(observation.records.len(), count.min(64));
            if count > 64 {
                assert!(
                    observation
                        .records
                        .last()
                        .unwrap()
                        .value
                        .starts_with(&(count - 63).to_string())
                );
                assert!(observation.evidence.contains("incomplete"));
            }
            let report = crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            };
            let reloaded = serde_json::from_slice::<crate::advanced::Report>(
                &serde_json::to_vec(&report).unwrap(),
            )
            .unwrap();
            crate::advanced::validate_report(&reloaded).unwrap();
        }
    }
    #[test]
    fn udp_inventory_cancellation_prevents_even_a_basic_probe() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket
            .set_read_timeout(Some(Duration::from_millis(20)))
            .unwrap();
        let endpoint = Endpoint {
            address: socket.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        };
        for extended in [false, true] {
            let observation = probe_on(
                endpoint,
                &Options {
                    extended_checks: extended,
                    ..Default::default()
                },
                Duration::from_millis(50),
                &mut || false,
            );
            assert_eq!(observation.status, "unknown");
            assert!(observation.evidence.contains("cancelled"));
        }
        assert!(socket.recv_from(&mut [0]).is_err());
    }
    #[test]
    fn selected_metadata_ports_route_through_the_production_profile_and_persist() {
        for (port, expected_kind) in [
            (9100, "native-lexmark-config"),
            (17555, "native-vuze-dht-info"),
            (17185, "native-wdb-version"),
        ] {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let mut bytes = [0; 512];
                let (size, peer) = socket.recv_from(&mut bytes).unwrap();
                let mut reply = Vec::new();
                match port {
                    9100 => {
                        assert_eq!(size, 17);
                        assert_eq!(&bytes[12..17], &[0, 0, 12, 0, 1]);
                        reply.extend_from_slice(&bytes[..2]);
                        // Answer with no question and a single root IN TXT RR.
                        reply.extend_from_slice(&[0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0]);
                        reply.extend_from_slice(&[0, 0, 16, 0, 1, 0, 0, 0, 0]);
                        let value = b"PASSWORDSET: TRUE";
                        reply.extend_from_slice(&((value.len() + 1) as u16).to_be_bytes());
                        reply.push(value.len() as u8);
                        reply.extend_from_slice(value);
                    }
                    17555 => {
                        assert_eq!(size, 42);
                        assert_eq!(&bytes[8..12], &1024u32.to_be_bytes());
                        reply.extend_from_slice(&1025u32.to_be_bytes());
                        reply.extend_from_slice(&bytes[12..16]);
                        reply.extend_from_slice(&bytes[..8]);
                        reply.extend_from_slice(&[50, 0]);
                        reply.extend_from_slice(&[0; 8]);
                    }
                    17185 => {
                        assert_eq!(size, 64);
                        assert_eq!(&bytes[20..24], &1u32.to_be_bytes());
                        let xid = u32::from_be_bytes(bytes[..4].try_into().unwrap());
                        for word in [xid, 1, 0, 0, 0, 0, 0, 0, 0, 3, 0x322e3000, 1500, 0, 0] {
                            reply.extend_from_slice(&word.to_be_bytes());
                        }
                    }
                    _ => unreachable!(),
                }
                socket.send_to(&reply, peer).unwrap();
                if port == 17185 {
                    let (size, cleanup_peer) = socket.recv_from(&mut bytes).unwrap();
                    assert_eq!(size, 64);
                    assert_eq!(cleanup_peer, peer);
                    assert_eq!(&bytes[20..24], &2u32.to_be_bytes());
                }
            });
            let profile =
                selected_metadata_profile(port).expect("selected production port profile");
            let observation = metadata_probe(
                profile,
                Endpoint {
                    address,
                    host: "localhost",
                    interface: "",
                    tls: false,
                },
                Duration::from_millis(400),
                &mut || true,
            );
            server.join().unwrap();
            assert_eq!(observation.status, "responded", "{port}");
            assert!(
                observation
                    .records
                    .iter()
                    .any(|row| row.kind == expected_kind)
            );
            assert_eq!(
                observation.records[0].name,
                format!("{expected_kind}/status")
            );
            assert_eq!(observation.records[0].value, "observed");
            let report = crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            };
            crate::advanced::validate_report(&report).unwrap();
            let reloaded: crate::advanced::Report =
                serde_json::from_slice(&serde_json::to_vec(&report).unwrap()).unwrap();
            crate::advanced::validate_report(&reloaded).unwrap();
        }
        for port in [49160, 49161, 49162] {
            assert_eq!(selected_metadata_profile(port), Some(MetadataProfile::Vuze));
        }
        // Shared DNS-SD and BitTorrent ports keep their existing primary profiles.
        assert_eq!(selected_metadata_profile(5353), None);
        assert_eq!(selected_metadata_profile(6881), None);
    }
    #[test]
    fn cancelled_selected_metadata_profiles_keep_not_assessed_status_before_any_fields() {
        let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        let endpoint = Endpoint {
            address: socket.local_addr().unwrap(),
            host: "localhost",
            interface: "",
            tls: false,
        };
        for (profile, id) in [
            (MetadataProfile::Lexmark, "native-lexmark-config"),
            (MetadataProfile::Vuze, "native-vuze-dht-info"),
            (MetadataProfile::Wdb, "native-wdb-version"),
        ] {
            let observation =
                metadata_probe(profile, endpoint, Duration::from_millis(100), &mut || false);
            assert_eq!(observation.status, "unknown");
            assert_eq!(observation.records[0].name, format!("{id}/status"));
            assert_eq!(observation.records[0].value, "not_assessed");
            assert!(socket.recv_from(&mut [0; 128]).is_err());
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            })
            .unwrap();
        }
    }

    #[test]
    fn malformed_selected_metadata_stays_not_assessed_in_the_udp_adapter() {
        for (profile, id) in [
            (MetadataProfile::Lexmark, "native-lexmark-config"),
            (MetadataProfile::Vuze, "native-vuze-dht-info"),
        ] {
            let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let address = socket.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let mut request = [0; 128];
                let (_, peer) = socket.recv_from(&mut request).unwrap();
                socket.send_to(&[0; 3], peer).unwrap();
            });
            let observation = metadata_probe(
                profile,
                Endpoint {
                    address,
                    host: "localhost",
                    interface: "",
                    tls: false,
                },
                Duration::from_millis(100),
                &mut || true,
            );
            server.join().unwrap();
            assert_eq!(observation.status, "unknown");
            assert_eq!(observation.records[0].name, format!("{id}/status"));
            assert_eq!(observation.records[0].value, "not_assessed");
            assert!(
                observation
                    .records
                    .iter()
                    .all(|row| row.value != "observed")
            );
            crate::advanced::validate_report(&crate::advanced::Report {
                udp: vec![observation],
                ..Default::default()
            })
            .unwrap();
        }
    }
}
