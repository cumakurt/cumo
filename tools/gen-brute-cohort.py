#!/usr/bin/env python3
"""Generate native_brute_specs.rs and READ_ONLY brute cohort catalog lines."""
from __future__ import annotations

BEHAVIORS: list[tuple[str, str, str, str, str]] = [
    # behavior, check_suffix title fragment, backend, ports/names hint for limits line
    ("afp-brute", "AFP", "unsupported", "548,AFP"),
    ("ajp-brute", "AJP", "unsupported", "8009,AJP"),
    ("backorifice-brute", "Back Orifice", "unsupported", "31337,BACKORIFICE"),
    ("cassandra-brute", "Cassandra CQL", "unsupported", "9042,CASSANDRA"),
    ("cics-enum", "CICS region enumeration", "enum", "23,CICS"),
    ("cics-user-brute", "CICS user authentication", "text_telnet", "23,CICS"),
    ("cics-user-enum", "CICS user enumeration", "enum", "23,CICS"),
    ("citrix-brute-xml", "Citrix XML authentication", "unsupported", "8080,CITRIX"),
    ("cvs-brute-repository", "CVS pserver repository", "unsupported", "2401,CVS"),
    ("cvs-brute", "CVS pserver", "unsupported", "2401,CVS"),
    ("deluge-rpc-brute", "Deluge RPC", "unsupported", "58846,DELUGE"),
    ("dicom-brute", "DICOM association", "unsupported", "104,DICOM"),
    ("domcon-brute", "Domino console", "special_domcon", "2050,DOMCON"),
    ("dpap-brute", "DPAP", "unsupported", "8770,DPAP"),
    ("drda-brute", "DRDA", "unsupported", "50000,DRDA"),
    ("ftp-brute", "FTP", "auth:ftp", "21,FTP"),
    ("http-brute", "HTTP Basic", "auth:http-basic", "80,HTTP"),
    ("http-form-brute", "HTTP form", "auth:http-form", "80,HTTP"),
    ("http-iis-short-name-brute", "IIS short-name", "unsupported", "80,IIS"),
    ("http-joomla-brute", "Joomla administrator", "auth:http-basic", "80,HTTP"),
    ("http-wordpress-brute", "WordPress", "auth:http-basic", "80,HTTP"),
    ("iax2-brute", "IAX2", "unsupported", "4569,IAX"),
    ("imap-brute", "IMAP", "text_imap", "143,IMAP"),
    ("impress-remote-discover", "OpenOffice Impress remote", "enum", "8100,IMPRESS"),
    ("informix-brute", "Informix SQLI", "special_informix", "9088,INFORMIX"),
    ("ipmi-brute", "IPMI RMCP+", "unsupported", "623,IPMI"),
    ("irc-brute", "IRC PASS", "text_irc", "6667,IRC"),
    ("irc-sasl-brute", "IRC SASL", "text_irc_sasl", "6667,IRC"),
    ("iscsi-brute", "iSCSI login", "unsupported", "3260,ISCSI"),
    ("ldap-brute", "LDAP simple bind", "unsupported", "389,LDAP"),
    ("lu-enum", "LU name enumeration", "enum", "23,VTAM"),
    ("membase-brute", "Membase/Couchbase", "unsupported", "8091,MEMBASE"),
    ("metasploit-msgrpc-brute", "Metasploit msgrpc", "special_msgrpc", "55553,MSGRPC"),
    ("metasploit-xmlrpc-brute", "Metasploit XML-RPC", "unsupported", "55553,METASPLOIT"),
    ("mikrotik-routeros-brute", "MikroTik Winbox password", "special_mikrotik_pass", "8291,MIKROTIK"),
    ("mmouse-brute", "Mobile Mouse", "special_mmouse", "9099,MMOUSE"),
    ("mongodb-brute", "MongoDB", "unsupported", "27017,MONGODB"),
    ("ms-sql-brute", "Microsoft SQL Server", "auth:mssql", "1433,MSSQL"),
    ("mysql-brute", "MySQL", "auth:mysql", "3306,MYSQL"),
    ("mysql-enum", "MySQL user enumeration", "enum", "3306,MYSQL"),
    ("nessus-brute", "Nessus", "unsupported", "8834,NESSUS"),
    ("nessus-xmlrpc-brute", "Nessus XML-RPC", "unsupported", "8834,NESSUS"),
    ("netbus-brute", "NetBus", "special_netbus", "12345,NETBUS"),
    ("nexpose-brute", "Nexpose", "unsupported", "3780,NEXPOSE"),
    ("nje-node-brute", "NJE node", "unsupported", "150,NJE"),
    ("nje-pass-brute", "NJE password", "unsupported", "150,NJE"),
    ("nping-brute", "Nping echo", "unsupported", "992,NPING"),
    ("omp2-brute", "OMP2", "unsupported", "8080,OMP"),
    ("openvas-otp-brute", "OpenVAS OTP", "unsupported", "9390,OPENVAS"),
    ("oracle-brute-stealth", "Oracle TNS stealth", "special_oracle", "1521,ORACLE"),
    ("oracle-brute", "Oracle TNS", "special_oracle", "1521,ORACLE"),
    ("oracle-sid-brute", "Oracle SID", "enum", "1521,ORACLE"),
    ("pcanywhere-brute", "pcAnywhere", "unsupported", "5631,PCANYWHERE"),
    ("pgsql-brute", "PostgreSQL", "auth:postgres", "5432,POSTGRES"),
    ("pop3-brute", "POP3", "text_pop3", "110,POP3"),
    ("redis-brute", "Redis AUTH", "text_redis", "6379,REDIS"),
    ("rexec-brute", "rexec", "unsupported", "512,REXEC"),
    ("rlogin-brute", "rlogin", "unsupported", "513,RLOGIN"),
    ("rpcap-brute", "RPCAP", "unsupported", "2002,RPCAP"),
    ("rsync-brute", "rsync", "unsupported", "873,RSYNC"),
    ("rtsp-url-brute", "RTSP URL", "unsupported", "554,RTSP"),
    ("sip-brute", "SIP digest", "unsupported", "5060,SIP"),
    ("smb-brute", "SMB", "auth:smb", "445,SMB"),
    ("smtp-brute", "SMTP", "auth:smtp-starttls", "25,SMTP"),
    ("snmp-brute", "SNMP community", "auth:snmp", "161,SNMP"),
    ("socks-brute", "SOCKS", "unsupported", "1080,SOCKS"),
    ("ssh-brute", "SSH", "auth:ssh", "22,SSH"),
    ("svn-brute", "Subversion", "unsupported", "3690,SVN"),
    ("telnet-brute", "Telnet", "text_telnet", "23,TELNET"),
    ("tso-enum", "TSO user enumeration", "enum", "23,TN3270"),
    ("vmauthd-brute", "VMware vmauthd", "unsupported", "902,VMAUTHD"),
    ("vnc-brute", "VNC", "auth:vnc", "5900,VNC"),
    ("vtam-enum", "VTAM LU enumeration", "enum", "23,VTAM"),
    ("xmpp-brute", "XMPP", "unsupported", "5222,XMPP"),
]

LIMITS = (
    "Explicit brute_force with a custom audit dictionary, factory defaults disabled on sensitive paths, "
    "attempts capped by audit.max_attempts with audit.delay_ms spacing. One fresh session per candidate; "
    "accepted and denied classes only; supplied passwords never enter evidence or export ([redacted]). "
    "Independent fixture classifiers prove accept/deny/redaction."
)


def rust_specs() -> str:
    lines = [
        "// @generated by tools/gen-brute-cohort.py — do not edit by hand",
        "use super::{Backend, Spec, SpecialKind, TextProfile};",
        "",
        "pub static SPECS: &[Spec] = &[",
    ]
    for behavior, title, backend, hint in BEHAVIORS:
        port_s, name_s = hint.split(",", 1)
        port = int(port_s)
        check = f"native-{behavior}"
        b = backend
        if b.startswith("auth:"):
            proto = b.split(":", 1)[1]
            backend_rust = f'Backend::Auth("{proto}")'
        elif b == "enum":
            backend_rust = "Backend::UsernameEnum"
        elif b.startswith("special_"):
            kind = b.split("_", 1)[1]
            kind_rust = "".join(p.capitalize() for p in kind.split("_"))
            backend_rust = f"Backend::Special(SpecialKind::{kind_rust})"
        elif b == "unsupported":
            backend_rust = 'Backend::Unsupported("No bounded protocol dial in this cohort; credential bytes were not sent")'
        elif b.startswith("text"):
            profile = b.split("_", 1)[1] if "_" in b else "generic"
            parts = profile.split("_")
            profile_rust = "".join(p.capitalize() for p in parts)
            backend_rust = f"Backend::Text(TextProfile::{profile_rust})"
        else:
            backend_rust = 'Backend::Text(TextProfile::GENERIC)'
        lines.append(
            f'    Spec {{ behavior: "{behavior}", check_id: "{check}", title: "{title} credential probe", '
            f'ports: &[{port}], names: &["{name_s}"], backend: {backend_rust} }},'
        )
    lines.append("];")
    lines.append("#[cfg_attr(not(test), allow(dead_code))]")
    lines.append(f"pub const SPEC_COUNT: usize = {len(BEHAVIORS)};")
    return "\n".join(lines) + "\n"


def catalog_lines() -> str:
    out = []
    for behavior, title, backend, _hint in BEHAVIORS:
        check = f"native-{behavior}"
        limits = f"{LIMITS} {title} on selected matching ports/service names only; no post-auth command execution or returned-target follow-up."
        out.append(
            f"    '{behavior}': ('native_brute/auth_attempt/native_inventory/advanced', '{check}', '{limits}'),"
        )
    return "\n".join(out)


def main() -> None:
    import shutil

    root = __import__("pathlib").Path(__file__).resolve().parents[1]
    tools = root / "tools"
    (root / "src/native_brute_specs.rs").write_text(rust_specs())
    (root / "tasks/brute-cohort-catalog.snippet").write_text(catalog_lines() + "\n")
    for rel in ("src/native_brute.rs", "src/native_brute_tests.rs"):
        path = root / rel
        path.chmod(path.stat().st_mode | 0o200)
    shutil.copyfile(tools / "native_brute_module.rs", root / "src/native_brute.rs")
    shutil.copyfile(tools / "native_brute_tests.rs", root / "src/native_brute_tests.rs")
    print(f"wrote {len(BEHAVIORS)} specs and installed native_brute module")


if __name__ == "__main__":
    main()
