// SPDX-License-Identifier: AGPL-3.0-only
//! Read-only protocol inventories; advertised modules and services are never followed.
use crate::{
    native_wire::{Endpoint, Error, Session},
    protocol_checks::ResultRow,
};
use std::{collections::BTreeMap, time::Duration};
type Details = BTreeMap<String, Vec<String>>;
#[cfg(test)]
#[path = "native_inventory_tests.rs"]
mod tests;
fn observed(id: &str, title: &str, details: Details, evidence: &str) -> ResultRow {
    ResultRow {id:id.into(),title:title.into(),status:"observed".into(),severity:"info".into(),details,evidence:evidence.into(),recommendation:"Review advertised capabilities and access policy; inventory does not establish effective authorization or a vulnerability".into()}
}
fn implicit_tls(identified: &str, port: u16) -> bool {
    matches!(
        identified.to_ascii_uppercase().as_str(),
        "SMTPS"
            | "IMAPS"
            | "POP3S"
            | "FTPS"
            | "AMQPS"
            | "TELNETS"
            | "RTSPS"
            | "SIPS"
            | "ICAPS"
            | "LDAPS"
            | "NNTPS"
            | "SNEWS"
            | "XMPPS"
            | "XMPP-CLIENT-TLS"
            | "RMI-TLS"
            | "RPCAPS"
            | "ISCSI-TLS"
            | "ISNS-TLS"
            | "MSSQL-TLS"
            | "TDS-TLS"
            | "GIOPS"
            | "IIOPS"
            | "IIOP-TLS"
            | "NRPES"
            | "NRPE-TLS"
            | "NRPE-V2-TLS"
            | "MQTTS"
            | "MQTT-TLS"
            | "IRCS"
            | "IRC-TLS"
            | "FINGERS"
            | "FINGER-TLS"
    ) || (identified.is_empty()
        && matches!(
            port,
            322 | 465
                | 8883
                | 990
                | 992
                | 993
                | 995
                | 636
                | 3269
                | 5061
                | 5666
                | 5671
                | 563
                | 5223
                | 6697
        ))
}
pub(crate) fn codes(session: &mut Session<'_>, strict: bool) -> Result<(u16, Vec<String>), Error> {
    let first = session.line()?;
    if first.len() < 4
        || !first.as_bytes()[..3].iter().all(u8::is_ascii_digit)
        || !matches!(first.as_bytes()[3], b' ' | b'-')
    {
        return Err(Error::InvalidResponse);
    }
    let code = first[..3].parse().map_err(|_| Error::InvalidResponse)?;
    let prefix = first[..3].to_owned();
    let multiline = first.as_bytes()[3] == b'-';
    let mut lines = vec![first[4..].to_owned()];
    if !multiline {
        return Ok((code, lines));
    }
    for _ in 0..64 {
        let line = session.line()?;
        if let Some(line) = line.strip_prefix(&format!("{prefix} ")) {
            lines.push(line.into());
            return Ok((code, lines));
        }
        if strict {
            lines.push(
                line.strip_prefix(&format!("{prefix}-"))
                    .ok_or(Error::InvalidResponse)?
                    .into(),
            );
        } else {
            lines.push(line);
        }
    }
    Err(Error::ByteLimit)
}
fn compact(values: Vec<String>) -> Result<Vec<String>, Error> {
    if values.len() > 128 || values.iter().any(|value| value.len() > 512) {
        return Err(Error::ByteLimit);
    }
    Ok(values)
}
fn mail(
    endpoint: Endpoint<'_>,
    protocol: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
    extra: &mut Vec<ResultRow>,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    match protocol {
        "SMTP" => {
            if codes(&mut session, true)?.0 != 220 {
                return Err(Error::InvalidResponse);
            }
            session.send(b"EHLO cumo.invalid\r\n")?;
            let (code, capabilities) = codes(&mut session, true)?;
            if code != 250 {
                return Err(Error::InvalidResponse);
            }
            let mut details = Details::from([("EHLO capabilities".into(), compact(capabilities)?)]);
            session.send(b"HELP\r\n")?;
            match codes(&mut session, true) {
                Ok((code, help)) => {
                    details.insert("HELP status".into(), vec![code.to_string()]);
                    details.insert("HELP response".into(), compact(help)?);
                }
                Err(error) => {
                    details.insert("HELP assessment".into(), vec![error.reason().into()]);
                }
            }
            if let Some(row) = crate::native_mail_ntlm::assess(&mut session, protocol, &details) {
                extra.push(row);
            }
            Ok(observed(
                "native-smtp-commands",
                "SMTP capabilities and commands",
                details,
                "Validated SMTP EHLO and attempted HELP on the same connection; no credentials, recipient, delivery or relay operation was sent. Any advertised NTLM pre-authentication metadata exchange is reported separately",
            ))
        }
        "IMAP" => {
            let greeting = session.line()?;
            let greeting = greeting.to_ascii_uppercase();
            if !greeting.starts_with("* OK ")
                && greeting != "* OK"
                && !greeting.starts_with("* PREAUTH ")
                && greeting != "* PREAUTH"
            {
                return Err(Error::InvalidResponse);
            }
            session.send(b"cumo1 CAPABILITY\r\n")?;
            let mut capabilities = Vec::new();
            for _ in 0..64 {
                let line = session.line()?;
                if let Some(status) = line.strip_prefix("cumo1 ") {
                    if !status.eq_ignore_ascii_case("OK")
                        && !status.to_ascii_uppercase().starts_with("OK ")
                    {
                        return Err(Error::InvalidResponse);
                    }
                    if capabilities.is_empty() {
                        return Err(Error::InvalidResponse);
                    }
                    let details = Details::from([("Capabilities".into(), compact(capabilities)?)]);
                    if !greeting.starts_with("* PREAUTH")
                        && let Some(row) =
                            crate::native_mail_ntlm::assess(&mut session, protocol, &details)
                    {
                        extra.push(row);
                    }
                    return Ok(observed(
                        "native-imap-capabilities",
                        "IMAP capabilities",
                        details,
                        "Validated CAPABILITY response and the exact command completion tag; no login, mailbox selection or message access was attempted",
                    ));
                }
                if let Some(values) = line
                    .get(..13)
                    .filter(|prefix| prefix.eq_ignore_ascii_case("* CAPABILITY "))
                    .map(|_| &line[13..])
                {
                    capabilities.extend(values.split_whitespace().map(str::to_owned));
                } else if !line.starts_with("* ") {
                    return Err(Error::InvalidResponse);
                }
            }
            Err(Error::ByteLimit)
        }
        "POP3" => {
            let positive = |line: &str| line == "+OK" || line.starts_with("+OK ");
            if !positive(&session.line()?) {
                return Err(Error::InvalidResponse);
            }
            session.send(b"CAPA\r\n")?;
            if !positive(&session.line()?) {
                return Err(Error::InvalidResponse);
            }
            let mut capabilities = Vec::new();
            for _ in 0..=128 {
                let line = session.line()?;
                if line == "." {
                    let details = Details::from([("Capabilities".into(), compact(capabilities)?)]);
                    if let Some(row) =
                        crate::native_mail_ntlm::assess(&mut session, protocol, &details)
                    {
                        extra.push(row);
                    }
                    return Ok(observed(
                        "native-pop3-capabilities",
                        "POP3 capabilities",
                        details,
                        "Validated complete CAPA response including terminator; capability arguments were preserved. No login or mailbox/message operation was attempted",
                    ));
                }
                if line.is_empty() {
                    return Err(Error::InvalidResponse);
                }
                capabilities.push(if line.starts_with("..") {
                    line[1..].into()
                } else {
                    line
                });
            }
            Err(Error::ByteLimit)
        }
        _ => Err(Error::InvalidResponse),
    }
}
fn rsync(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    session.send(b"@RSYNCD: 29.0\n")?;
    let greeting = session.line()?;
    let version =
        crate::service_detect::rsync_protocol_version(&greeting).ok_or(Error::InvalidResponse)?;
    session.send(b"\n")?;
    let mut modules = Vec::new();
    for _ in 0..=128 {
        let line = session.line()?;
        if line == "@RSYNCD: EXIT" {
            return Ok(observed(
                "native-rsync-modules",
                "Rsync module inventory",
                Details::from([
                    ("Protocol version".into(), vec![version.into()]),
                    ("Modules".into(), compact(modules)?),
                ]),
                "Validated daemon negotiation and the complete module-list terminator; module descriptions were retained. No module selection, authentication, directory or file operation was performed",
            ));
        }
        if line.starts_with('@') || line.is_empty() {
            return Err(Error::InvalidResponse);
        }
        modules.push(line);
    }
    Err(Error::ByteLimit)
}
fn socks(
    endpoint: Endpoint<'_>,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let deadline = crate::native_wire::deadline(timeout);
    let mut accepted = Vec::new();
    let mut rejected = Vec::new();
    let mut unknown = Vec::new();
    for (method, label) in [
        (0u8, "No authentication"),
        (1, "GSSAPI"),
        (2, "Username/password"),
    ] {
        let result = (|| {
            let mut session = Session::connect(endpoint, deadline, &mut *active)?;
            session.send(&[5, 1, method])?;
            let response = session.exact(2)?;
            if response[0] != 5 || ![method, 255].contains(&response[1]) {
                return Err(Error::InvalidResponse);
            }
            Ok(response[1] == method)
        })();
        match result {
            Ok(true) => accepted.push(label.into()),
            Ok(false) => rejected.push(label.into()),
            Err(error) => unknown.push(format!("{label}: {}", error.reason())),
        }
    }
    if accepted.is_empty() && rejected.is_empty() {
        return Err(Error::InvalidResponse);
    }
    let unauthenticated = accepted
        .iter()
        .any(|name: &String| name == "No authentication");
    let mut row = observed(
        "native-socks-authentication",
        "SOCKS5 authentication methods",
        Details::from([
            ("Accepted methods".into(), accepted),
            ("Rejected methods".into(), rejected),
            ("Unassessed methods".into(), unknown),
        ]),
        "Each method was offered separately and matched to the reply. No credentials, CONNECT, BIND, UDP association or third-party connection was attempted; no-auth selection is not proof of an open forwarding proxy",
    );
    if unauthenticated {
        row.status = "risk_indicator".into();
        row.severity = "low".into();
    }
    Ok(row)
}
fn time(
    endpoint: Endpoint<'_>,
    protocol: &str,
    timeout: Duration,
    active: &mut dyn FnMut() -> bool,
) -> Result<ResultRow, Error> {
    let mut session = Session::connect(endpoint, crate::native_wire::deadline(timeout), active)?;
    if protocol == "Daytime" {
        let value = session.line()?;
        if value.len() > 512 || value.is_empty() {
            return Err(Error::InvalidResponse);
        }
        return Ok(observed(
            "native-daytime",
            "Daytime server clock advertisement",
            Details::from([("Reported text".into(), vec![value])]),
            "Read one bounded server time line; advertised clock text is not independently verified",
        ));
    }
    let bytes = session.until_eof(8)?;
    let records = crate::native_datagrams::time_records(&bytes).ok_or(Error::InvalidResponse)?;
    Ok(observed(
        "native-rfc868-time",
        "RFC868 server time",
        records
            .into_iter()
            .map(|record| (record.name, vec![record.value]))
            .collect(),
        "Validated a complete 32/64-bit network-order time response; the server clock is unverified and 32-bit era rollover remains ambiguous",
    ))
}
/// Only live, positively decoded protocol rows may refine an unknown service.
pub fn confirmed_protocol(rows: &[ResultRow]) -> Option<&'static str> {
    rows.iter()
        .filter(|row| {
            row.status == "observed"
                || (row.id == "native-socks-authentication" && row.status == "risk_indicator")
        })
        .find_map(|row| match row.id.as_str() {
            "native-ajp-headers" | "native-ajp-methods" => Some("AJP/1.3"),
            "native-rdp-ntlm-info" | "native-rdp-enum-encryption" => Some("RDP"),
            "native-vnc-info" => Some("VNC"),
            "native-socks-authentication" => Some("SOCKS5"),
            "native-smb-enum-domains"
            | "native-smb-enum-users"
            | "native-smb-enum-groups"
            | "native-smb-enum-sessions"
            | "native-smb-enum-services" => Some("SMB"),
            "native-dns-brute" | "native-dns-ip6-arpa-scan" => Some("DNS"),
            "native-omp2-enum-targets" => Some("GMP"),
            "native-pcworx-info" => Some("PC Worx"),
            "native-vnc-title" => Some("VNC"),
            "native-netbus-info"
            | "native-netbus-version"
            | "native-netbus-authenticated-inventory"
            | "native-netbus-anonymous-access" => Some("NetBus"),
            "native-acarsd-info" => Some("acarsd"),
            "native-versant-info" => Some("Versant"),
            "native-maxdb-info" => Some("MaxDB"),
            "native-mikrotik-routeros-version" => Some("MikroTik"),
            "native-msrpc-endpoint-map" => Some("MSRPC"),
            "native-mms-identify" => Some("MMS"),
            "native-iec104-link-test" => Some("IEC-104"),
            "native-hartip-info" => Some("HART-IP"),
            "native-openwebnet-info" => Some("OpenWebNet"),
            "native-ncp-server-info" => Some("NCP"),
            "native-smb2-capabilities" | "native-smb-ntlm-info" | "native-smb1-negotiate" => {
                Some("SMB")
            }
            "native-cassandra-info" => Some("Cassandra Thrift"),
            "native-modbus-device-info" => Some("Modbus"),
            "native-nbd-info" => Some("NBD"),
            "native-ndmp-version" => Some("NDMP"),
            "native-nntp-ntlm-info" => Some("NNTP"),
            "native-drda-info" => Some("DRDA"),
            "native-fox-info" => Some("Niagara Fox"),
            "native-gpsd-info" => Some("GPSD"),
            "native-uptime-agent-info" => Some("Uptime agent"),
            "native-gkrellm-info" => Some("GKrellM"),
            "native-openflow-info" => Some("OpenFlow"),
            "native-mqtt-system-version" => Some("MQTT"),
            "native-jdwp-version" => Some("JDWP"),
            "native-irc-info" | "native-irc-botnet-channels" => Some("IRC"),
            "native-dicom-ping" => Some("DICOM"),
            "native-ganglia-info" => Some("Ganglia"),
            "native-fins-controller-info" => Some("FINS/TCP"),
            "native-afp-server-info" => Some("AFP"),
            "native-voldemort-info" => Some("Voldemort"),
            "native-oracle-tns-version" => Some("Oracle TNS"),
            "native-s7-info" => Some("S7comm"),
            "native-xmpp-info" => Some("XMPP"),
            "native-bitcoin-info" | "native-bitcoin-getaddr" => Some("Bitcoin"),
            "native-openlookup-info" => Some("OpenLookup"),
            "native-rmi-registry-list" | "native-rmi-registry-dump" | "native-rmi-classloader" => {
                Some("RMI registry")
            }
            "native-informix-tables" | "native-informix-query" => Some("Informix"),
            "native-mikrotik-user-brute" => Some("MikroTik"),
            "native-tso-brute" => Some("TN3270"),
            "native-smb-ms10-061" => Some("SMB"),
            "native-giop-naming-list" => Some("GIOP"),
            "native-nrpe-version" | "native-nrpe-configured-checks" => Some("NRPE"),
            "native-finger-users" => Some("Finger"),
            "native-ident-control-owner" => Some("IDENT"),
            "native-tn3270-initial-screen" => Some("TN3270"),
            "native-cics-inventory" => Some("CICS"),
            "native-dicom-info" => Some("DICOM"),
            "native-nfs-showmount" => Some("NFS mount"),
            "native-mssql-instance-inventory" => Some("MSSQL"),
            "native-ftp-anonymous-listing" => Some("FTP"),
            "native-nfs4-space" | "native-nfs4-root-list" => Some("NFSv4"),
            "native-ftp-system"
                if row
                    .details
                    .get("SYST status")
                    .is_some_and(|values| values == &["215"]) =>
            {
                Some("FTP")
            }
            "native-rpcap-info" => Some("RPCAP"),
            "native-rpc-program-identification" => Some("ONC RPC"),
            "native-rpc-rusers" => Some("RUSERS"),
            "native-iscsi-discovery" => Some("iSCSI"),
            "native-isns-info" => Some("iSNS"),
            "native-mssql-ntlm-info" => Some("MSSQL"),
            "native-weblogic-t3-info" => Some("T3"),
            "native-gopher-menu"
                if row
                    .details
                    .get("Validated menu records")
                    .is_some_and(|values| values.first().is_some_and(|value| value != "0")) =>
            {
                Some("Gopher")
            }
            _ => None,
        })
}
/// Transport refinement requires live decoded adapter evidence, never a port convention.
pub fn confirmed_transport(rows: &[ResultRow]) -> Option<&'static str> {
    let mut confirmed = None;
    for row in rows.iter().filter(|row| {
        row.status == "observed"
            && matches!(
                row.id.as_str(),
                "native-nrpe-version" | "native-giop-naming-list" | "native-mqtt-system-version"
            )
    }) {
        let Some(values) = row.details.get("Validated transport") else {
            continue;
        };
        let transport = match values.as_slice() {
            [value] if value == "tls" => "tls",
            [value] if value == "tcp" => "tcp",
            _ => return None,
        };
        if confirmed.is_some_and(|prior| prior != transport) {
            return None;
        }
        confirmed = Some(transport);
    }
    confirmed
}
fn smtp_port_context(base: &ResultRow, port: u16, initial_tls: bool) -> Option<ResultRow> {
    if base.id != "native-smtp-commands" || base.status != "observed" {
        return None;
    }
    Some(observed(
        "native-smtp-port-context",
        "Confirmed SMTP port context",
        Details::from([
            ("Selected TCP port".into(), vec![port.to_string()]),
            (
                "Port profile relation".into(),
                vec![
                    if [25, 465, 587].contains(&port) {
                        "Within the limited SMTP/submission port profile"
                    } else {
                        "Outside the limited SMTP/submission port profile"
                    }
                    .into(),
                ],
            ),
            (
                "Initial connection transport".into(),
                vec![
                    if initial_tls {
                        "TLS"
                    } else {
                        "TCP; subsequent STARTTLS policy not inferred"
                    }
                    .into(),
                ],
            ),
        ]),
        "Offline context from the completed current selected SMTP 220 greeting and successful EHLO exchange; a port number or supplied protocol name alone cannot produce this observation. Compared only with the limited 25/465/587 SMTP/submission profile, not an exhaustive registry or local policy. An alternate port does not prove a backdoor, relay, malware, plaintext credential exposure, authorization failure or vulnerability. No additional connection, SMTP request, recipient/delivery operation or credential attempt was made",
    ))
}
pub fn run(
    mut endpoint: Endpoint<'_>,
    identified: &str,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    if !active() {
        return vec![];
    }
    let protocol = match identified.to_ascii_uppercase().as_str() {
        "SMTP" | "SMTPS" => "SMTP",
        "IMAP" | "IMAPS" => "IMAP",
        "POP3" | "POP3S" => "POP3",
        "FTP" | "FTPS" => "FTP",
        "RSYNC" => "Rsync",
        "SOCKS" | "SOCKS5" => "SOCKS5",
        "DAYTIME" => "Daytime",
        "IDENT" | "AUTH" | "RFC1413" => "Ident",
        "FINGER" | "FINGERS" | "FINGER-TLS" => "Finger",
        "TIME" | "RFC868 TIME" => "Time",
        "AMQP" | "AMQPS" => "AMQP",
        "MQTT" | "MQTTS" | "MQTT-TLS" => "MQTT",
        "IEC-104" | "IEC104" | "IEC-60870-5-104" => "IEC-104",
        "HART-IP" | "HARTIP" | "HART-IP-TLS" => "HART-IP",
        "OPENWEBNET" | "OPENWEBNET-TLS" => "OpenWebNet",
        "NCP" | "NCP-TLS" => "NCP",
        "NETBUS" | "NETBUS-SERVER" => "NetBus",
        "ACARSD" | "ACARS DECODER" | "ACARS" => "acarsd",
        "VERSANT" => "Versant",
        "SKYPE" | "SKYPE2" => "Skype",
        "CCCAM" | "CCCAM-SERVER" => "CCcam",
        "MAXDB" | "SAP DB" | "SAPDB" => "MaxDB",
        "MIKROTIK" | "ROUTEROS" | "WINBOX" => "MikroTik",
        "INFORMIX" | "INFORMIX-SQLI" | "ONEDB" => "Informix",
        "MYSQL" | "MARIADB" => "MySQL",
        "DNS" | "DOMAIN" => "DNS",
        "EPMD" => "EPMD",
        "MONGODB" | "MONGOD" => "MongoDB",
        "TELNET" | "TELNETS" => "Telnet",
        "TN3270" | "TN3270-TLS" => "TN3270",
        "PPTP" => "PPTP",
        "DICT" => "DICT",
        "RTSP" | "RTSPS" => "RTSP",
        "SIP" | "SIPS" => "SIP",
        "ICAP" | "ICAPS" => "ICAP",
        "HDDTEMP" => "HDDTEMP",
        "GOPHER" => "Gopher",
        "X11" => "X11",
        "LDAP" | "LDAPS" => "LDAP",
        "RDP" | "MS-WBT-SERVER" => "RDP",
        "AJP" | "AJP13" | "AJP/1.3" => "AJP",
        "VNC" | "RFB" => "VNC",
        "SMB" | "SMB2" | "MICROSOFT-DS" => "SMB",
        "CASSANDRA THRIFT" | "CASSANDRA-THRIFT" => "Cassandra Thrift",
        "CASSANDRA" if endpoint.address.port() == 9160 => "Cassandra Thrift",
        "MODBUS" | "MODBUS/TCP" => "Modbus",
        "NBD" => "NBD",
        "NDMP" => "NDMP",
        "DRDA" => "DRDA",
        "DB2" if endpoint.address.port() == 50000 => "DRDA",
        "NIAGARA-FOX" | "NIAGARA FOX" | "FOX" | "FOXS" => "Fox",
        "NNTP" | "NNTPS" | "SNEWS" => "NNTP",
        "GPSD" => "GPSD",
        "UPTIME-AGENT" | "UPTIME AGENT" => "Uptime agent",
        "GKRELLM" | "GKRELLMD" => "GKrellM",
        "OPENFLOW" => "OpenFlow",
        "OPENLOOKUP" => "OpenLookup",
        "RPCAP" | "RPCAPS" => "RPCAP",
        "ISCSI" | "ISCSI-TARGET" | "ISCSI TARGET" | "ISCSI-TLS" => "iSCSI",
        "ISNS" | "ISNS-TLS" => "iSNS",
        "GIOP" | "IIOP" | "CORBA" | "GIOPS" | "IIOPS" | "IIOP-TLS" => "GIOP",
        "NRPE" | "NRPES" | "NRPE-TLS" | "NRPE-TCP" | "NRPE-V2-TLS" | "NRPE-V2-TCP" => "NRPE",
        "MSSQL"
        | "MS-SQL"
        | "MS-SQL-S"
        | "MICROSOFT SQL SERVER"
        | "TDS"
        | "MSSQL-TLS"
        | "TDS-TLS" => "MSSQL",
        "RMI" | "JAVA-RMI" | "JAVA RMI" | "RMIREGISTRY" | "RMI REGISTRY" | "RMI-TLS" => {
            "RMI registry"
        }
        "JDWP" => "JDWP",
        "IRC" | "IRCS" => "IRC",
        "DICOM" | "DICOM-TLS" | "DICOMS" => "DICOM",
        "GANGLIA" | "GMOND" | "GMETAD" => "Ganglia",
        "FINS" | "FINS/TCP" | "OMRON-FINS" => "FINS/TCP",
        "AFP" | "AFP/TCP" | "DSI" | "AFPS" => "AFP",
        "VOLDEMORT" | "VP3" => "Voldemort",
        "TNS" | "ORACLE-TNS" | "ORACLE TNS" | "ORACLE-TCPS" => "Oracle TNS",
        "SSH1" | "SSHV1" => "SSH1",
        "MSRPC" | "DCE-RPC" | "DCE/RPC" | "EPMAPPER" | "MSRPC-EPM" => "MSRPC",
        "MMS" | "IEC61850-MMS" | "IEC-61850-MMS" => "MMS",
        "S7" | "S7COMM" | "ISO-TSAP" => "S7comm",
        "JABBER" | "XMPP" | "XMPP-CLIENT" | "XMPPS" | "XMPP-CLIENT-TLS" => "XMPP client",
        "XMPP-SERVER" => "XMPP server",
        "BITCOIN" | "BITCOIN-MAINNET" | "BITCOIN-TESTNET3" | "BITCOIN-REGTEST" => "Bitcoin",
        "T3" | "T3S" | "WEBLOGIC T3" => "T3",
        "PORTMAPPER" | "RPCBIND" | "ONC RPC MAPPER" => "RPC mapper",
        "ONC RPC" | "ONC-RPC" | "RUSERS" => "RPC service",
        "NFS" | "NFS4" | "NFSV4" | "NFSV4.0" => "NFSv4",
        "ENIP" | "ETHERNET/IP" | "ETHERNET/IP-2" | "ETHERNET-IP-2" => "EtherNet/IP",
        "" => match endpoint.address.port() {
            21 | 990 => "FTP",
            25 | 465 | 587 => "SMTP",
            110 | 995 => "POP3",
            143 | 993 => "IMAP",
            873 => "Rsync",
            6666 => "Voldemort",
            1521..=1523 => "Oracle TNS",
            102 => "S7comm",
            135 => "MSRPC",
            5222 | 5223 => "XMPP client",
            5269 => "XMPP server",
            8333 | 18333 | 18444 => "Bitcoin",
            5850 => "OpenLookup",
            1099 => "RMI registry",
            5666 => "NRPE",
            1049 | 1050 | 2809 => "GIOP",
            2002 => "RPCAP",
            3260 => "iSCSI",
            3205 => "iSNS",
            1433 => "MSSQL",
            1080 => "SOCKS5",
            13 => "Daytime",
            79 => "Finger",
            37 => "Time",
            5672 | 5671 => "AMQP",
            3306 => "MySQL",
            53 => "DNS",
            4369 => "EPMD",
            27017 => "MongoDB",
            23 | 992 => "Telnet",
            1723 => "PPTP",
            3389 => "RDP",
            8009 => "AJP",
            5900..=5909 => "VNC",
            445 => "SMB",
            9160 => "Cassandra Thrift",
            502 => "Modbus",
            10809 => "NBD",
            10000 => "NDMP",
            2202 => "acarsd",
            5019 => "Versant",
            7210 => "MaxDB",
            8291 => "MikroTik",
            1526 | 9088 | 9090 | 9092 => "Informix",
            12000 | 12001 | 16000 | 16001 => "CCcam",
            80 => "Skype",
            12345 => "NetBus",
            50000 => "DRDA",
            1911 | 4911 => "Fox",
            2947 => "GPSD",
            9998 => "Uptime agent",
            19150 => "GKrellM",
            6633 | 6653 => "OpenFlow",
            5005 => "JDWP",
            8649 | 8651 => "Ganglia",
            9600 => "FINS/TCP",
            548 => "AFP",
            2404 => "IEC-104",
            5094 => "HART-IP",
            20000 => "OpenWebNet",
            524 => "NCP",
            6660..=6669 | 6697 => "IRC",
            104 | 2345 | 2761 | 2762 | 4242 | 11112 => "DICOM",
            7001..=7003 => "T3",
            119 | 433 | 563 => "NNTP",
            2628 => "DICT",
            554 | 322 => "RTSP",
            5060 | 5061 => "SIP",
            1344 => "ICAP",
            7634 => "HDDTEMP",
            70 => "Gopher",
            111 => "RPC mapper",
            113 => "Ident",
            2049 => "RPC service",
            6000..=6009 => "X11",
            1883 | 8883 => "MQTT",
            389 | 636 | 3268 | 3269 => "LDAP",
            44818 => "EtherNet/IP",
            _ => return vec![],
        },
        _ => return vec![],
    };
    if implicit_tls(identified, endpoint.address.port()) {
        endpoint.tls = true;
    }
    if identified.eq_ignore_ascii_case("AFPS") {
        endpoint.tls = true;
    }
    if identified.eq_ignore_ascii_case("IRCS")
        || matches!(
            identified.to_ascii_uppercase().as_str(),
            "DICOM-TLS" | "DICOMS"
        )
        || (identified.is_empty() && matches!(endpoint.address.port(), 6697 | 2762))
    {
        endpoint.tls = true;
    }
    if identified.eq_ignore_ascii_case("T3S")
        || (identified.is_empty() && endpoint.address.port() == 7002)
    {
        endpoint.tls = true;
    }
    if identified.eq_ignore_ascii_case("Oracle-TCPS") {
        endpoint.tls = true;
    }
    if identified.eq_ignore_ascii_case("FOXS")
        || (identified.is_empty() && endpoint.address.port() == 4911)
    {
        endpoint.tls = true;
    }
    if protocol == "MongoDB" {
        return crate::native_mongodb::run(endpoint, timeout, active);
    }
    if protocol == "FTP" {
        return crate::native_ftp::run(endpoint, timeout, &mut active);
    }
    if protocol == "Telnet" {
        return crate::native_telnet::inventory(endpoint, timeout, active);
    }
    if protocol == "MSRPC" {
        return vec![crate::native_msrpc::run(endpoint, timeout, &mut active)];
    }
    if protocol == "NetBus" {
        return crate::native_netbus::run(endpoint, timeout, &mut active);
    }
    if protocol == "acarsd" {
        return crate::native_acarsd::run(endpoint, timeout, &mut active);
    }
    if protocol == "Versant" {
        return crate::native_versant::run(endpoint, timeout, &mut active);
    }
    if protocol == "Skype" {
        return crate::native_skype::run(endpoint, timeout, &mut active);
    }
    if protocol == "CCcam" {
        return crate::native_cccam::run(endpoint, timeout, &mut active);
    }
    if protocol == "MaxDB" {
        return crate::native_maxdb::run(endpoint, timeout, &mut active);
    }
    if protocol == "MikroTik" {
        return crate::native_mikrotik::run(endpoint, timeout, &mut active);
    }
    // Informix SQLI ports are assessed only through run_configured with an audit account.
    if protocol == "MMS" {
        return vec![crate::native_mms::run(endpoint, timeout, &mut active)];
    }
    if protocol == "NFSv4" {
        return crate::native_nfs4::run(
            endpoint,
            crate::native_wire::deadline(timeout),
            &mut active,
        );
    }
    if protocol == "TN3270" {
        endpoint.tls |= identified.eq_ignore_ascii_case("TN3270-TLS");
        let screen =
            crate::native_tn3270::run(endpoint, timeout, &mut active).unwrap_or_else(|error| {
                crate::native_wire::failed(
                    "native-tn3270-initial-screen",
                    "TN3270 initial display projection",
                    error,
                )
            });
        let mut rows = vec![screen];
        // CICS context reuses this confirmed display; no second terminal
        // connection or input is needed, including for an existing TLS screen.
        if let Some(cics) = crate::native_cics::from_screen(&rows[0]) {
            rows.push(cics);
        }
        return rows;
    }
    if protocol == "SMB" {
        let mut rows = crate::native_smb::run(endpoint, timeout, &mut active);
        // The Double Pulsar detector speaks direct SMB1 over TCP/445 only; it is
        // a credential-free malware advertisement check, never an exploit.
        if !endpoint.tls && endpoint.address.port() == 445 {
            rows.extend(crate::native_smb_pulsar::run(
                endpoint,
                timeout,
                &mut active,
            ));
            rows.extend(crate::native_smb_ms17::run(endpoint, timeout, &mut active));
            rows.extend(crate::native_stuxnet_detect::run(
                endpoint,
                timeout,
                &mut active,
            ));
            rows.extend(crate::native_smb_sambacry_pipe::run(
                endpoint,
                timeout,
                &mut active,
            ));
            rows.extend(crate::native_smb_ms10_061::run(
                endpoint,
                "",
                timeout,
                &mut active,
            ));
        }
        return rows;
    }
    if protocol == "VNC" {
        return crate::native_vnc::inventory(endpoint, timeout, &mut active);
    }
    if identified.eq_ignore_ascii_case("HART-IP-TLS") {
        endpoint.tls = true;
    }
    if identified.eq_ignore_ascii_case("OPENWEBNET-TLS") {
        endpoint.tls = true;
    }
    if protocol == "OpenWebNet" {
        return vec![crate::native_openwebnet::run(
            endpoint,
            timeout,
            &mut active,
        )];
    }
    if identified.eq_ignore_ascii_case("NCP-TLS") {
        endpoint.tls = true;
    }
    if protocol == "NCP" {
        let mut rows = vec![crate::native_ncp::run(endpoint, timeout, &mut active)];
        // The search owns a separate short-lived slot and is attempted only
        // after a correlated server-information response on this pinned peer.
        if rows[0].status == "observed"
            && rows[0]
                .details
                .contains_key("Server protocol version advertisement")
            && active()
        {
            rows.push(crate::native_ncp_users::run(endpoint, timeout, &mut active));
        }
        return rows;
    }
    if protocol == "HART-IP" {
        return vec![crate::native_hartip::run(endpoint, timeout, &mut active)];
    }
    if protocol == "IEC-104" {
        return vec![crate::native_iec104::run(endpoint, timeout, &mut active)];
    }
    if protocol == "AJP" {
        return crate::native_ajp::run(endpoint, timeout, &mut active);
    }
    if protocol == "RDP" {
        return vec![crate::native_rdp::run(endpoint, timeout, &mut active)];
    }
    if protocol == "ICAP" {
        return vec![crate::native_icap::run(endpoint, timeout, &mut active)];
    }
    let (id, title) = match protocol {
        "SMTP" => ("native-smtp-commands", "SMTP capabilities and commands"),
        "IMAP" => ("native-imap-capabilities", "IMAP capabilities"),
        "POP3" => ("native-pop3-capabilities", "POP3 capabilities"),
        "FTP" => ("native-ftp-system", "FTP system and status"),
        "Rsync" => ("native-rsync-modules", "Rsync module inventory"),
        "Daytime" => ("native-daytime", "Daytime server clock advertisement"),
        "Ident" => (
            "native-ident-control-owner",
            "Ident control-connection owner advertisement",
        ),
        "Finger" => (
            "native-finger-users",
            "Finger visible login-name advertisements",
        ),
        "Time" => ("native-rfc868-time", "RFC868 server time"),
        "AMQP" => ("native-amqp-info", "AMQP server properties"),
        "MySQL" => ("native-mysql-info", "MySQL server handshake inventory"),
        "DNS" => ("native-dns-nsid", "DNS nameserver identity"),
        "EPMD" => ("native-epmd-info", "Erlang port-mapper node inventory"),
        "EtherNet/IP" => ("native-enip-info", "EtherNet/IP identity advertisements"),
        "PPTP" => ("native-pptp-version", "PPTP control metadata"),
        "DICT" => ("native-dict-info", "Dictionary server metadata"),
        "RTSP" => ("native-rtsp-methods", "RTSP method advertisements"),
        "SIP" => ("native-sip-methods", "SIP method advertisements"),
        "HDDTEMP" => ("native-hddtemp-info", "Disk sensor advertisements"),
        "Gopher" => ("native-gopher-menu", "Gopher root menu advertisements"),
        "RPC mapper" => ("native-rpc-info", "RPC service registration inventory"),
        "RPC service" => (
            "native-rpc-program-identification",
            "RPC selected-endpoint program identification",
        ),
        "X11" => ("native-x11-access", "X11 connection authorization"),
        "LDAP" => ("native-ldap-rootdse", "LDAP RootDSE metadata"),
        "Cassandra Thrift" => ("native-cassandra-info", "Cassandra Thrift metadata"),
        "Modbus" => ("native-modbus-device-info", "Modbus device identification"),
        "NBD" => ("native-nbd-info", "Network block device metadata"),
        "NDMP" => (
            "native-ndmp-version",
            "NDMPv4 host and server advertisements",
        ),
        "NNTP" => ("native-nntp-ntlm-info", "NNTP NTLM target metadata"),
        "OpenFlow" => (
            "native-openflow-info",
            "OpenFlow hello version advertisements",
        ),
        "MQTT" => (
            "native-mqtt-system-version",
            "MQTT fixed system-topic metadata",
        ),
        "JDWP" => ("native-jdwp-version", "JDWP VM version advertisements"),
        "Fox" => ("native-fox-info", "Fox hello metadata"),
        "AFP" => ("native-afp-server-info", "AFP server status advertisements"),
        "Voldemort" => (
            "native-voldemort-info",
            "Voldemort native metadata-store advertisements",
        ),
        "Oracle TNS" => ("native-oracle-tns-version", "TNS listener VERSION inquiry"),
        "SSH1" => ("native-sshv1", "Legacy SSH protocol assessment"),
        "Bitcoin" => ("native-bitcoin-info", "Bitcoin version advertisements"),
        "RPCAP" => ("native-rpcap-info", "RPCAP selected interface metadata"),
        "iSNS" => ("native-isns-info", "iSNS storage advertisements"),
        "NRPE" => (
            "native-nrpe-version",
            "NRPE built-in daemon version advertisement",
        ),
        "GIOP" => (
            "native-giop-naming-list",
            "CORBA naming binding advertisements",
        ),
        "MSSQL" => (
            "native-mssql-ntlm-info",
            "TDS NTLM pre-authentication target advertisements",
        ),
        "iSCSI" => (
            "native-iscsi-discovery",
            "iSCSI discovery-session target advertisements",
        ),
        "RMI registry" => (
            "native-rmi-registry-list",
            "RMI registry binding advertisements",
        ),
        "OpenLookup" => (
            "native-openlookup-info",
            "OpenLookup passive hello advertisements",
        ),
        "XMPP client" | "XMPP server" => (
            "native-xmpp-info",
            "XMPP selected stream feature advertisements",
        ),
        "S7comm" => (
            "native-s7-info",
            "S7 fixed system-identification advertisements",
        ),
        "FINS/TCP" => (
            "native-fins-controller-info",
            "FINS/TCP controller metadata advertisements",
        ),
        "Ganglia" => (
            "native-ganglia-info",
            "Monitoring cluster snapshot advertisements",
        ),
        "IRC" => ("native-irc-info", "IRC server metadata advertisements"),
        "DICOM" => (
            "native-dicom-ping",
            "DICOM association and implementation advertisements",
        ),
        "GPSD" => ("native-gpsd-info", "GPSD fix advertisements"),
        "Uptime agent" => (
            "native-uptime-agent-info",
            "Monitoring agent system advertisements",
        ),
        "GKrellM" => ("native-gkrellm-info", "Monitoring daemon initial snapshot"),
        "T3" => ("native-weblogic-t3-info", "T3 handshake advertisements"),
        "DRDA" => ("native-drda-info", "DRDA server attribute advertisements"),
        _ => (
            "native-socks-authentication",
            "SOCKS5 authentication methods",
        ),
    };
    let mut extra = Vec::new();
    let result = match protocol {
        "MQTT" => crate::native_mqtt::run(endpoint, timeout, &mut active),
        "Fox" => crate::native_fox::run(endpoint, timeout, &mut active),
        "AFP" => crate::native_afp::run(endpoint, timeout, &mut active),
        "Voldemort" => crate::native_voldemort::run(endpoint, timeout, &mut active),
        "Oracle TNS" => crate::native_tns::run(endpoint, timeout, &mut active),
        "SSH1" => crate::native_ssh1::run(endpoint, timeout, &mut active),
        "S7comm" => crate::native_s7::run(endpoint, timeout, &mut active),
        "OpenLookup" => crate::native_openlookup::run(endpoint, timeout, &mut active),
        "RMI registry" => crate::native_rmi::run(endpoint, timeout, &mut active),
        "RPCAP" => crate::native_rpcap::run(endpoint, timeout, &mut active),
        "iSCSI" => crate::native_iscsi::run(endpoint, timeout, &mut active),
        "iSNS" => crate::native_isns::run(endpoint, timeout, &mut active),
        "NRPE" => crate::native_nrpe::run(
            endpoint,
            if identified.to_ascii_uppercase().starts_with("NRPE-V2-") {
                crate::native_nrpe::Version::V2
            } else {
                crate::native_nrpe::Version::V4
            },
            timeout,
            &mut active,
        ),
        "GIOP" => crate::native_giop::run(endpoint, timeout, &mut active),
        "MSSQL" => crate::native_mssql_ntlm::run(endpoint, timeout, &mut active),
        "Bitcoin" => {
            let network = match identified.to_ascii_uppercase().as_str() {
                "BITCOIN-MAINNET" => crate::native_bitcoin::Network::Main,
                "BITCOIN-TESTNET3" => crate::native_bitcoin::Network::Test3,
                "BITCOIN-REGTEST" => crate::native_bitcoin::Network::Regtest,
                _ => match endpoint.address.port() {
                    18333 => crate::native_bitcoin::Network::Test3,
                    18444 => crate::native_bitcoin::Network::Regtest,
                    _ => crate::native_bitcoin::Network::Main,
                },
            };
            return crate::native_bitcoin::run(endpoint, network, timeout, &mut active);
        }
        "XMPP client" | "XMPP server" => crate::native_xmpp::run(
            endpoint,
            if protocol == "XMPP server" {
                crate::native_xmpp::Mode::Server
            } else {
                crate::native_xmpp::Mode::Client
            },
            timeout,
            &mut active,
        ),
        "FINS/TCP" => crate::native_fins::run(endpoint, timeout, &mut active),
        "Ganglia" => crate::native_ganglia::run(endpoint, timeout, &mut active),
        "IRC" => crate::native_irc::run(endpoint, timeout, &mut active),
        "DICOM" => crate::native_dicom::run(endpoint, timeout, &mut active),
        "OpenFlow" => crate::native_openflow::run(endpoint, timeout, &mut active),
        "JDWP" => crate::native_jdwp::run(endpoint, timeout, &mut active, &mut extra),
        "GPSD" => crate::native_gpsd::run(endpoint, timeout, &mut active),
        "Uptime agent" => crate::native_uptime::run(endpoint, timeout, &mut active),
        "GKrellM" => crate::native_gkrellm::run(endpoint, timeout, &mut active),
        "T3" => crate::native_t3::run(endpoint, timeout, &mut active),
        "DRDA" => crate::native_drda::run(endpoint, timeout, &mut active),
        "Cassandra Thrift" => crate::native_cassandra::run(endpoint, timeout, &mut active),
        "Modbus" => crate::native_modbus::run(endpoint, timeout, &mut active),
        "NBD" => crate::native_nbd::run(endpoint, timeout, &mut active),
        "NDMP" => crate::native_ndmp::run(endpoint, timeout, &mut active, &mut extra),
        "NNTP" => crate::native_nntp::run(endpoint, timeout, &mut active),
        "LDAP" => crate::native_ldap::run(endpoint, timeout, &mut active),
        "X11" => crate::native_x11::run(endpoint, timeout, &mut active),
        "RPC service" => {
            let deadline = crate::native_wire::deadline(timeout);
            let mut rows = crate::native_rpc_programs::run(endpoint, timeout, &mut active);
            if endpoint.address.port() == 2049 {
                rows.extend(crate::native_nfs4::run(endpoint, deadline, &mut active));
            }
            return rows;
        }
        "RPC mapper" => {
            let row = crate::native_rpc::run(endpoint, timeout, &mut active);
            if row.as_ref().is_ok_and(|r| r.status == "observed") {
                extra.extend(crate::native_rpc_programs::run(
                    endpoint,
                    timeout,
                    &mut active,
                ));
            }
            row
        }
        "Ident" => return crate::native_ident::run(endpoint, timeout, &mut active),
        "HDDTEMP" => crate::native_hddtemp::run(endpoint, timeout, &mut active),
        "Gopher" => crate::native_gopher::run(endpoint, timeout, &mut active),
        "SIP" => crate::native_sip::run(endpoint, timeout, &mut active),
        "DICT" => crate::native_dict::run(endpoint, timeout, &mut active),
        "Finger" => crate::native_finger::run(endpoint, timeout, &mut active),
        "RTSP" => crate::native_rtsp::run(endpoint, timeout, &mut active),
        "PPTP" => crate::native_pptp::run(endpoint, timeout, &mut active),
        "EtherNet/IP" => crate::native_enip::run(endpoint, timeout, &mut active),
        "EPMD" => crate::native_epmd::run(endpoint, timeout, &mut active),
        "DNS" => crate::native_dns::run(endpoint, timeout, &mut active),
        "MySQL" => crate::native_mysql::run(endpoint, timeout, &mut active),
        "AMQP" => crate::native_amqp::run(endpoint, timeout, &mut active),
        "Rsync" => rsync(endpoint, timeout, &mut active),
        "Time" | "Daytime" => time(endpoint, protocol, timeout, &mut active),
        "SOCKS5" => socks(endpoint, timeout, &mut active),
        _ => mail(endpoint, protocol, timeout, &mut active, &mut extra),
    };
    let mut rows =
        vec![result.unwrap_or_else(|error| crate::native_wire::failed(id, title, error))];
    rows.extend(extra);
    if protocol == "MySQL" && !endpoint.tls && active() {
        rows.extend(crate::native_mysql_cve2012_2122::run(
            endpoint,
            timeout,
            &mut active,
        ));
    }
    if protocol == "RMI registry" && active() {
        rows.extend(crate::native_rmi_classloader::run(
            endpoint,
            timeout,
            &mut active,
        ));
    }
    if protocol == "DICOM" && !endpoint.tls && rows[0].status == "observed" {
        // One bounded Study Root C-FIND after the association ping succeeded.
        rows.extend(crate::native_dicom_cfind::run(
            endpoint,
            timeout,
            &mut active,
        ));
    }
    if protocol == "SMTP"
        && let Some(row) = smtp_port_context(&rows[0], endpoint.address.port(), endpoint.tls)
    {
        rows.push(row);
    }
    if protocol == "SMTP" && active() {
        // Independent Postfix/Exim CVE advertisement indicators; no mail delivery.
        rows.extend(crate::native_smtp_cve2011_1720::run(
            endpoint,
            timeout,
            &mut active,
        ));
        rows.extend(crate::native_smtp_cve2011_1764::run(
            endpoint,
            timeout,
            &mut active,
        ));
    }
    rows
}

/// Explicitly configured metadata inventories share the normal selected endpoint,
/// cancellation and task lifecycle. Supplied secrets never enter result rows.
pub fn run_configured(
    endpoint: Endpoint<'_>,
    identified: &str,
    options: &crate::advanced::Options,
    allowed_ports: &[u16],
    audit: &crate::auth::AuditConfig,
    timeout: Duration,
    mut active: impl FnMut() -> bool,
) -> Vec<ResultRow> {
    let name = identified.to_ascii_uppercase();
    let selected = |names: &[&str], ports: &[u16]| {
        names.contains(&name.as_str())
            || (name.is_empty() && ports.contains(&endpoint.address.port()))
    };
    let smb = selected(
        &["SMB", "SMB2", "SMB3", "MICROSOFT-DS", "NETBIOS-SSN"],
        &[139, 445],
    );
    let mut rows = if smb {
        crate::native_smb::complete(endpoint, timeout, &mut active)
    } else if selected(
        &["RMI", "RMI REGISTRY", "RMI-REGISTRY", "JRMP", "RMI-TLS"],
        &[1099],
    ) {
        vec![
            crate::native_rmi::run_dumpregistry(
                Endpoint {
                    tls: endpoint.tls || implicit_tls(identified, endpoint.address.port()),
                    ..endpoint
                },
                timeout,
                &mut active,
            )
            .unwrap_or_else(|error| {
                crate::native_wire::failed(
                    "native-rmi-registry-dump",
                    "RMI registry binding metadata",
                    error,
                )
            }),
        ]
    } else {
        run(endpoint, identified, timeout, &mut active)
    };
    let protected = Endpoint {
        tls: endpoint.tls
            || implicit_tls(identified, endpoint.address.port())
            || name == "DICOM-TLS"
            || name == "DICOMS"
            || (name.is_empty() && endpoint.address.port() == 2762),
        ..endpoint
    };
    if selected(
        &["NFS", "MOUNTD", "NFS-MOUNT", "NFS MOUNT", "RPC MAPPER"],
        &[111, 20048],
    ) && active()
    {
        rows.push(crate::native_nfs_mount::run(
            protected,
            allowed_ports,
            timeout,
            &mut active,
        ));
    }
    if selected(&["MSSQL", "MSSQL-TLS", "TDS", "TDS-TLS"], &[1433]) && active() {
        rows.push(crate::native_mssql_info::run(
            protected,
            timeout,
            &mut active,
        ));
    }
    if options.secret_extraction
        && selected(&["MYSQL", "MYSQL-TLS", "MARIADB"], &[3306])
        && active()
    {
        rows.extend(crate::native_mysql_dump_hashes::run(
            protected,
            audit,
            timeout,
            &mut active,
        ));
    }
    if options.secret_extraction
        && selected(&["MSSQL", "MSSQL-TLS", "TDS", "TDS-TLS"], &[1433])
        && active()
    {
        rows.extend(crate::native_mssql_dump_hashes::run(
            protected,
            audit,
            timeout,
            &mut active,
        ));
    }
    if (options.secret_extraction || options.extended_checks)
        && selected(
            &["INFORMIX", "INFORMIX-SQLI", "ONEDB"],
            &[1526, 9088, 9090, 9092],
        )
        && active()
    {
        rows.extend(crate::native_informix_tables::run(
            protected,
            audit,
            &options.informix_instance,
            &options.informix_database,
            timeout,
            &mut active,
        ));
        rows.extend(crate::native_informix_query::run(
            protected,
            audit,
            &options.informix_instance,
            &options.informix_database,
            &options.informix_query,
            timeout,
            &mut active,
        ));
    }
    if options.brute_force && selected(&["MIKROTIK", "ROUTEROS", "WINBOX"], &[8291]) && active() {
        rows.extend(crate::native_mikrotik_user_brute::run(
            protected,
            audit,
            timeout,
            &mut active,
        ));
    }
    if options.brute_force
        && selected(
            &["TN3270", "TN3270-TLS", "TELNET", "TELNETS"],
            &[23, 992, 623],
        )
        && active()
    {
        rows.extend(crate::native_tso_brute::run(
            protected,
            audit,
            timeout,
            &mut active,
        ));
    }
    if options.brute_force && active() {
        rows.extend(crate::native_brute::run_configured(
            protected,
            identified,
            options,
            audit,
            timeout,
            &mut active,
        ));
    }
    if options.smb_inventory && smb && active() {
        let ids = if options.smb_share.is_empty() {
            vec!["native-smb-enum-shares"]
        } else {
            vec!["native-smb-enum-shares", "native-smb-ls"]
        };
        rows.extend(crate::native_smb_inventory::run(
            protected,
            audit,
            &options.smb_share,
            &options.smb_directory,
            &ids,
            timeout,
            &mut active,
        ));
    }
    if options.smb_server_inventory && smb && active() {
        rows.extend(crate::native_smb_server::run(
            protected,
            audit,
            &["native-smb-enum-sessions", "native-smb-server-stats"],
            timeout,
            &mut active,
        ));
    }
    if options.smb_account_inventory && smb && active() {
        rows.extend(crate::native_smb_accounts::run(
            protected,
            audit,
            &[
                "native-smb-enum-domains",
                "native-smb-enum-users",
                "native-smb-enum-groups",
            ],
            timeout,
            &mut active,
        ));
    }
    if options.smb_service_inventory && smb && active() {
        rows.extend(crate::native_smb_services::run(
            protected,
            audit,
            timeout,
            &mut active,
        ));
    }
    if options.smb_registry_inventory && smb && active() {
        rows.extend(crate::native_smb_registry::run(
            protected,
            audit,
            timeout,
            &mut active,
        ));
    }
    if options.execution_checks && !options.execution_command.is_empty() && smb && active() {
        rows.extend(crate::native_smb_psexec::run(
            protected,
            audit,
            &options.execution_command,
            timeout,
            &mut active,
        ));
        rows.extend(crate::native_smb_webexec::run(
            protected,
            audit,
            &options.execution_command,
            timeout,
            &mut active,
        ));
    }
    if options.execution_checks
        && !options.execution_command.is_empty()
        && selected(&["MSSQL", "MSSQL-TLS", "TDS", "TDS-TLS"], &[1433])
        && active()
    {
        rows.extend(crate::native_mssql_xp_cmdshell::run(
            protected,
            audit,
            &options.execution_command,
            timeout,
            &mut active,
        ));
    }
    if options.execution_checks
        && !options.execution_command.is_empty()
        && crate::native_mmouse_exec::selected(endpoint.address.port(), identified)
        && active()
    {
        rows.extend(crate::native_mmouse_exec::run(
            protected,
            audit,
            &options.execution_command,
            timeout,
            &mut active,
        ));
    }
    if options.execution_checks
        && !options.execution_command.is_empty()
        && crate::native_domcon_cmd::selected(endpoint.address.port(), identified)
        && active()
    {
        rows.extend(crate::native_domcon_cmd::run(
            protected,
            audit,
            &options.execution_command,
            timeout,
            &mut active,
        ));
    }
    if options.disruption_checks
        && smb
        && !protected.tls
        && protected.address.port() == 445
        && active()
    {
        rows.extend(crate::native_samba_cve_2012_1182::run(
            protected,
            timeout,
            &mut active,
        ));
    }
    if options.omp_target_inventory
        && crate::native_omp_targets::selected(endpoint.address.port(), identified)
        && active()
    {
        rows.extend(crate::native_omp_targets::run(
            Endpoint {
                tls: true,
                ..endpoint
            },
            audit,
            timeout,
            &mut active,
        ));
    }
    if options.metasploit_info_inventory
        && crate::native_metasploit_info::selected(endpoint.address.port(), identified)
        && active()
    {
        rows.extend(crate::native_metasploit_info::run(
            endpoint,
            audit,
            timeout,
            &mut active,
        ));
    }
    if (!options.dns_candidates.is_empty() || !options.dns_ipv6_scope.is_empty())
        && selected(&["DNS", "DOMAIN"], &[53])
        && active()
    {
        rows.extend(crate::native_dns_candidates::run(
            protected,
            &options.dns_zone,
            &options.dns_candidates,
            &options.dns_ipv6_scope,
            timeout,
            &mut active,
        ));
    }
    if !options.kerberos_user_candidates.is_empty()
        && selected(&["KERBEROS", "KRB5"], &[88])
        && active()
    {
        rows.extend(crate::native_kerberos_users::run(
            protected,
            &options.kerberos_realm,
            &options.kerberos_user_candidates,
            timeout,
            &mut active,
        ));
    }
    if !options.oracle_sid.is_empty()
        && selected(
            &["ORACLE TNS", "ORACLE-TNS", "TNS", "ORACLE"],
            &[1521, 1522, 1523],
        )
        && active()
    {
        rows.extend(crate::native_oracle_enum_users::run(
            protected,
            &options.oracle_sid,
            &options.oracle_user_candidates,
            timeout,
            &mut active,
        ));
    }
    if !options.domino_user_candidates.is_empty()
        && selected(
            &["LOTUSNOTES", "DOMINO", "NRPC", "LOTUS-NOTES", "IBM-DOMINO"],
            &[1352],
        )
        && active()
    {
        rows.extend(crate::native_domino_enum_users::run(
            protected,
            &options.domino_user_candidates,
            timeout,
            &mut active,
        ));
    }
    if selected(&["FTP", "FTPS"], &[21, 990]) && active() {
        rows.extend(crate::native_ftp_bounce::run(
            protected,
            timeout,
            &mut active,
        ));
        if options.disruption_checks {
            rows.extend(crate::native_ftp_libopie::run(
                protected,
                timeout,
                &mut active,
            ));
            rows.extend(crate::native_ftp_cve2010_4221::run(
                protected,
                timeout,
                &mut active,
            ));
        }
    }
    let mut append = |result: Result<ResultRow, Error>, id: &str, title: &str| {
        rows.push(result.unwrap_or_else(|error| crate::native_wire::failed(id, title, error)));
    };
    if selected(
        &["DICOM", "DICOM-TLS", "DICOMS"],
        &[104, 2345, 2761, 2762, 4242, 11112],
    ) && active()
    {
        append(
            crate::native_dicom::inventory(protected, timeout, &mut active),
            "native-dicom-info",
            "DICOM SOP and transfer-syntax inventory",
        );
    }
    if !options.ftp_data_ports.is_empty() && selected(&["FTP", "FTPS"], &[21, 990]) && active() {
        append(
            crate::native_ftp::anonymous_listing(
                protected,
                &options.ftp_data_ports,
                timeout,
                &mut active,
            ),
            "native-ftp-anonymous-listing",
            "Anonymous FTP directory inventory",
        );
    }
    if !options.nrpe_checks.is_empty()
        && selected(
            &[
                "NRPE",
                "NRPES",
                "NRPE-TLS",
                "NRPE-TCP",
                "NRPE-V2-TLS",
                "NRPE-V2-TCP",
            ],
            &[5666],
        )
        && active()
    {
        let version = if name.starts_with("NRPE-V2-") {
            crate::native_nrpe::Version::V2
        } else {
            crate::native_nrpe::Version::V4
        };
        append(
            crate::native_nrpe::configured(
                protected,
                version,
                &options.nrpe_checks,
                timeout,
                &mut active,
            ),
            "native-nrpe-configured-checks",
            "Configured NRPE monitoring checks",
        );
    }
    if options.cics_inventory
        && selected(
            &["CICS", "TN3270", "TN3270E", "TELNET", "TELNETS"],
            &[23, 992, 1023],
        )
        && active()
    {
        let credential =
            if audit.enabled && audit.usernames.len() == 1 && audit.passwords.len() == 1 {
                Some((audit.usernames[0].as_str(), audit.passwords[0].as_str()))
            } else {
                None
            };
        append(
            crate::native_cics::configured(protected, credential, timeout, &mut active),
            "native-cics-inventory",
            "CICS read-only system and resource inventory",
        );
    }
    if options.netbus_inventory && selected(&["NETBUS", "NETBUS-SERVER"], &[12345]) && active() {
        if audit.enabled && audit.passwords.len() == 1 {
            append(
                crate::native_netbus::configured(
                    protected,
                    &audit.passwords[0],
                    timeout,
                    &mut active,
                ),
                "native-netbus-authenticated-inventory",
                "NetBus single-credential host inventory",
            );
        } else {
            append(
                Err(Error::InvalidResponse),
                "native-netbus-authenticated-inventory",
                "NetBus inventory requires one explicitly supplied password",
            );
        }
    }
    if options.netbus_anonymous_check
        && selected(&["NETBUS", "NETBUS-SERVER"], &[12345])
        && active()
    {
        append(
            crate::native_netbus::anonymous_access(protected, timeout, &mut active),
            "native-netbus-anonymous-access",
            "NetBus unauthenticated super-login assessment",
        );
    }
    if selected(&["PCWORX", "PC WORX"], &[1962]) && active() {
        append(
            crate::native_pcworx::query(protected, timeout, &mut active),
            "native-pcworx-info",
            "PC Worx device identification",
        );
    }
    if options.irc_guest_inventory
        && !options.irc_channels.is_empty()
        && selected(&["IRC", "IRCS", "IRC-TLS"], &[194, 6667, 6697])
        && active()
    {
        append(
            crate::native_irc_channels::run(
                protected,
                timeout,
                &options.irc_channels,
                true,
                &mut active,
            ),
            "native-irc-botnet-channels",
            "IRC selected channel inventory",
        );
    }
    if selected(&["RDP", "MS-WBT-SERVER"], &[3389]) && active() {
        rows.extend(crate::native_rdp_encryption::probe_on(
            endpoint,
            timeout,
            &mut active,
        ));
        if options.disruption_checks {
            rows.extend(crate::native_rdp_ms12_020::run(
                endpoint,
                timeout,
                &mut active,
            ));
        }
    }
    if selected(&["VNC", "RFB"], &[5900, 5901, 5902]) && active() {
        rows.extend(crate::native_vnc_title::run(
            protected,
            timeout,
            &mut active,
        ));
    }
    if options.extended_checks
        && crate::native_pjl_ready_message::selected(endpoint.address.port(), identified)
        && active()
    {
        rows.extend(crate::native_pjl_ready_message::run(
            endpoint,
            &options.pjl_ready_message,
            timeout,
            &mut active,
        ));
    }
    if options.secret_extraction
        && selected(&["LDAP", "LDAPS", "LDAPSSL"], &[389, 636, 3268, 3269])
        && active()
    {
        rows.extend(crate::native_ldap_novell_getpass::run(
            Endpoint {
                tls: protected.tls
                    || identified.eq_ignore_ascii_case("LDAPS")
                    || matches!(endpoint.address.port(), 636 | 3269),
                ..protected
            },
            audit,
            &options.ldap_search_base,
            timeout,
            &mut active,
        ));
    }
    if options.disruption_checks
        && selected(
            &["DICOM", "DICOM-TLS", "DICOMS"],
            &[104, 2345, 2761, 2762, 4242, 11112],
        )
        && active()
    {
        rows.push(crate::native_disruption_extended::run_dicom_slowloris(
            protected,
            timeout,
            &mut active,
        ));
    }
    if options.disruption_checks && smb && active() {
        rows.push(crate::native_disruption_extended::run_smb_flood());
        for label in [
            "smb-vuln-conficker",
            "smb-vuln-cve2009-3103",
            "smb-vuln-ms06-025",
            "smb-vuln-ms07-029",
            "smb-vuln-ms08-067",
            "smb-vuln-ms10-054",
            "smb-vuln-regsvc-dos",
        ] {
            rows.push(crate::native_disruption_extended::run_smb_vuln_live(
                label,
                protected,
                timeout,
                &mut active,
            ));
        }
    }
    if options.external_service_queries
        && selected(&["SMTP", "SMTPS", "SUBMISSION"], &[25, 465, 587])
        && active()
    {
        rows.extend(crate::native_external::probe_smtp(
            protected,
            options,
            timeout,
            &mut active,
        ));
    }
    if options.external_service_queries && selected(&["DNS", "DOMAIN"], &[53]) && active() {
        rows.extend(crate::native_external::probe_dns(
            protected,
            options,
            timeout,
            &mut active,
        ));
    }
    if options.fuzz_checks
        && selected(
            &["DICOM", "DICOM-TLS", "DICOMS"],
            &[104, 2345, 2761, 2762, 4242, 11112],
        )
        && active()
    {
        rows.extend(crate::native_fuzz_checks::run_dicom_store_fuzzer(
            protected,
            timeout,
            &mut active,
        ));
    }
    if options.exploit_checks && active() {
        rows.extend(crate::native_exploit_protocol::run_protocol(
            protected,
            audit,
            &options.execution_command,
            timeout,
            &mut active,
        ));
    }
    if options.intrusive_mutation
        && selected(
            &["DICOM", "DICOM-TLS", "DICOMS"],
            &[104, 2345, 2761, 2762, 4242, 11112],
        )
        && active()
    {
        rows.extend(crate::native_dicom_cmove::run(
            protected,
            timeout,
            &mut active,
        ));
        rows.extend(crate::native_dicom_get::run(
            protected,
            timeout,
            &mut active,
        ));
        rows.extend(crate::native_dicom_store_inject::run(
            protected,
            timeout,
            &mut active,
        ));
    }
    if options.intrusive_mutation && smb && active() {
        rows.extend(crate::native_smb_print_text::run(
            protected,
            audit,
            timeout,
            &mut active,
        ));
    }
    if options.intrusive_mutation
        && crate::native_puppet_naivesigning::selected(endpoint.address.port(), identified)
        && active()
    {
        rows.extend(crate::native_puppet_naivesigning::run(
            Endpoint {
                tls: protected.tls || matches!(endpoint.address.port(), 8140 | 8141),
                ..protected
            },
            timeout,
            &mut active,
        ));
    }
    crate::protocol_checks::bound(&mut rows);
    rows
}
