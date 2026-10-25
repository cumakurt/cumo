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
        match port {
            69 => crate::native_tftp::probe_on(endpoint, timeout, &mut *active),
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
            64738 => crate::native_murmur::probe_on(endpoint, timeout, &mut *active),
            4569 => crate::native_iax2::probe_on(endpoint, timeout, &mut *active),
            5060 => crate::native_sip::probe_on(endpoint, timeout, &mut *active),
            3671 => crate::native_knx::probe_on(endpoint, timeout, &mut *active),
            6481 => crate::native_service_tags::probe_on(endpoint, timeout, &mut *active),
            6881..=6889 => crate::native_dht::probe_on(endpoint, timeout, &mut *active),
            1434 => crate::native_sql_browser::probe_on(endpoint, timeout, &mut *active),
            11211 => crate::native_memcached::udp(endpoint, timeout, &mut *active),
            111 => crate::native_rpc::udp(endpoint, timeout, &mut *active),
            1258 | 2126 | 3123 | 12444 | 13200 | 22126 | 23196 | 27138 | 27244 | 27777 | 28138 => {
                crate::native_ase::probe_on(endpoint, timeout, &mut *active)
            }
            27960 => crate::native_quake::probe_on(endpoint, timeout, &mut *active),
            27950 => crate::native_quake_master::probe_on(endpoint, timeout, &mut *active),
            26000..=26004 => crate::native_quake1::probe_on(endpoint, timeout, &mut *active),
            _ => basic(),
        }
    } else {
        basic()
    };
    if options.extended_checks {
        if port == 123 && observation.protocol == "NTP" {
            ntp_metadata(&mut observation, endpoint, timeout, &mut *active);
        }
        if crate::native_coap::needs_continuation(&observation) {
            observation.records = crate::native_coap::resources_on_uri(
                endpoint,
                &options.coap_resource,
                timeout,
                &mut *active,
            );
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
        }
        if port == 47808 && observation.protocol == "BACnet/IP" {
            observation.records = crate::native_bacnet::inventory(endpoint, timeout, &mut *active);
        }
    }
    bound_records(&mut observation);
    observation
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
    observation.evidence.push_str(" Selected system READVAR outcome retained separately; no client/peer enumeration or configuration/time changes were attempted.");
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
#[cfg(test)]
mod tests {
    use super::*;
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
}
