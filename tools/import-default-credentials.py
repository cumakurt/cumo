#!/usr/bin/env python3
"""Build Cumo's embedded manufacturer credential table from the DEFAULT catalog.

The input is the SQLite database written by the DEFAULT application
(https://github.com/cumakurt/default). Only documented default credentials are
copied; blank usernames/passwords stay blank rather than being expanded into a
cross product. Output is deterministic.
"""
from __future__ import annotations

import argparse
import hashlib
import sqlite3
import sys
from pathlib import Path

GENERIC_ALIASES = {
    "default",
    "generic",
    "unknown",
    "n/a",
    "na",
    "none",
    "null",
    "management",
    "web ui",
    "webui",
    "router",
    "switch",
    "camera",
    "printer",
    "firmware",
    "software",
}

WEB_PORTS = {80, 443, 8000, 8008, 8080, 8081, 8443, 8888}
SSH_PORTS = {22, 2222}
FTP_PORTS = {21, 990}
RDP_PORTS = {3389}
SNMP_PORTS = {161}
VNC_PORTS = {5900}

PROTOCOL_ORDER = ["http-basic", "https-basic", "ssh", "ftp", "rdp", "snmp", "vnc"]


def clean(value: str | None, limit: int) -> str:
    if value is None:
        return ""
    text = " ".join(str(value).replace("\t", " ").replace("\r", " ").replace("\n", " ").split())
    return text[:limit].strip()


def normalize_password(value: str | None) -> str:
    text = clean(value, 1024)
    if text.lower() in {
        "(blank)",
        "(empty)",
        "<blank>",
        "blank",
        "n/a",
        "none",
        "null",
        "(no pw)",
        "no password",
    }:
        return ""
    return text


def descriptive_placeholder(value: str) -> bool:
    """Reject notes such as '(any 3 characters)' that are not literal secrets."""
    return value.startswith("(") and value.endswith(")")


def slug(value: str, limit: int) -> str:
    out = "".join(ch for ch in value.lower() if ch.isascii() and (ch.isalnum() or ch == "-"))
    return (out or "record")[:limit].strip("-") or "record"


def protocol_family(name: str, port: int, service: str) -> list[str]:
    name = (name or "").lower()
    service = (service or "").lower()
    result: set[str] = set()
    if name in {"http", "https"}:
        result.update({"http-basic", "https-basic"})
    if name == "ssh" or port in SSH_PORTS:
        result.add("ssh")
    if name in {"ftp", "ftps"} or port in FTP_PORTS:
        result.add("ftp")
    if name == "rdp" or port in RDP_PORTS:
        result.add("rdp")
    if name == "snmp" or port in SNMP_PORTS:
        result.add("snmp")
    if name == "vnc" or port in VNC_PORTS:
        result.add("vnc")
    if name in {"tcp", "udp"}:
        if port in WEB_PORTS:
            result.update({"http-basic", "https-basic"})
        if port in SSH_PORTS:
            result.add("ssh")
        if port in FTP_PORTS:
            result.add("ftp")
        if port in RDP_PORTS:
            result.add("rdp")
        if port in SNMP_PORTS:
            result.add("snmp")
        if port in VNC_PORTS:
            result.add("vnc")
    if "web" in service or "http" in service or "management ui" in service:
        result.update({"http-basic", "https-basic"})
    if "ssh" in service:
        result.add("ssh")
    return result


def load(db: sqlite3.Connection):
    aliases: dict[int, list[str]] = {}
    for product_id, alias in db.execute(
        "SELECT entity_id, alias FROM aliases WHERE entity_type = 'product'"
    ):
        aliases.setdefault(product_id, []).append(alias)
    models: dict[int, list[str]] = {}
    for product_id, number in db.execute(
        "SELECT product_id, model_number FROM models ORDER BY model_number"
    ):
        models.setdefault(product_id, []).append(number)
    manufacturers: dict[int, list[str]] = {}
    for vendor_id, name in db.execute("SELECT vendor_id, name FROM manufacturers"):
        manufacturers.setdefault(vendor_id, []).append(name)
    ports: dict[int, list[tuple[str, int, str]]] = {}
    for product_id, name, number, service in db.execute(
        "SELECT po.product_id, COALESCE(pr.name, ''), po.port_number, COALESCE(po.service, '') "
        "FROM ports po LEFT JOIN protocols pr ON pr.id = po.protocol_id"
    ):
        ports.setdefault(product_id, []).append((name, number, service))
    rows = db.execute(
        "SELECT v.id, v.name, p.id, p.name, c.username, c.password, c.role, c.source_doc "
        "FROM credentials c "
        "JOIN products p ON p.id = c.product_id "
        "JOIN vendors v ON v.id = p.vendor_id"
    ).fetchall()
    return rows, aliases, models, manufacturers, ports


def build(rows, aliases, models, manufacturers, ports):
    output = []
    for vendor_id, vendor, product_id, product, username, password, role, source in rows:
        username = clean(username, 256)
        password = normalize_password(password)
        role = clean(role, 120)
        source = clean(source, 512)
        if not username and not password:
            continue
        if descriptive_placeholder(username) or descriptive_placeholder(password):
            continue
        family: set[str] = set()
        product_ports = ports.get(product_id, [])
        for name, number, service in product_ports:
            family.update(protocol_family(name, number, service))
        if "snmp" in family:
            # SNMP has no username; web/SSH account pairs on a device that also
            # exposes an agent are not communities. Keep only literal community
            # strings so an admin/admin web login is never sent as a community.
            community = (
                not username
                and bool(password)
                and len(password) <= 64
                and not any(ch.isspace() for ch in password)
                and "/" not in password
            )
            if not community:
                family.discard("snmp")
        protocols = "*" if not product_ports else ",".join(
            p for p in PROTOCOL_ORDER if p in family
        )
        if product_ports and not protocols:
            # The catalog documents only console/serial or unsupported protocols.
            protocols = ""
        candidate_aliases = [product, f"{vendor} {product}", *aliases.get(product_id, [])]
        candidate_aliases.extend(models.get(product_id, []))
        candidate_aliases.extend(manufacturers.get(vendor_id, []))
        seen_alias = set()
        result_aliases = []
        for alias in candidate_aliases:
            alias = clean(alias, 160)
            if not alias:
                continue
            key = "".join(ch for ch in alias.lower() if ch.isascii() and ch.isalnum())
            if len(key) < 4 or alias.lower() in GENERIC_ALIASES or key in seen_alias:
                continue
            seen_alias.add(key)
            result_aliases.append(alias)
            first = alias.split()[0]
            first_key = "".join(ch for ch in first.lower() if ch.isascii() and ch.isalnum())
            # Versioned model strings such as "3CRADSL72 1.2" also appear as the
            # bare model in device banners. Generic one-word products do not.
            if (any(ch.isdigit() for ch in first) or len(first_key) >= 10) and first_key not in seen_alias:
                seen_alias.add(first_key)
                result_aliases.append(first)
        output.append(
            (
                vendor,
                product,
                "\x1f".join(result_aliases),
                protocols,
                username,
                password,
                role,
                source,
            )
        )
    output.sort(key=lambda r: (r[0].lower(), r[1].lower(), r[4], r[5], r[6], r[7], r[2]))
    numbered = []
    counters: dict[str, int] = {}
    seen_ids: set[str] = set()
    for vendor, product, alias_text, protocols, username, password, role, source in output:
        base = f"{slug(vendor, 20)}-{slug(product, 24)}"
        ordinal = counters.get(base, 0)
        while True:
            record_id = f"default:{base}-{ordinal}"
            ordinal += 1
            if record_id not in seen_ids:
                break
        counters[base] = ordinal
        seen_ids.add(record_id)
        numbered.append(
            (
                record_id,
                vendor,
                product,
                alias_text,
                protocols,
                username,
                password,
                role,
                source,
            )
        )
    return numbered


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "database",
        nargs="?",
        default=str(Path.home() / ".local/share/default/default.db"),
    )
    parser.add_argument("output", nargs="?", default="resources/manufacturer-defaults.tsv")
    args = parser.parse_args()
    db_path = Path(args.database)
    if not db_path.is_file():
        print(f"database not found: {db_path}", file=sys.stderr)
        return 1
    digest = hashlib.sha256(db_path.read_bytes()).hexdigest()
    with sqlite3.connect(db_path) as db:
        rows, aliases, models, manufacturers, ports = load(db)
    numbered = build(rows, aliases, models, manufacturers, ports)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Cumo embedded manufacturer default credentials",
        "# source: DEFAULT catalog database (GPL-3.0-or-later, https://github.com/cumakurt/default)",
        f"# database-sha256: {digest}",
        f"# records: {len(numbered)}",
        "# columns: id, vendor, product, aliases (unit separator), protocols, username, password, role, source",
    ]
    lines.extend("\t".join(record) for record in numbered)
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"wrote {len(numbered)} records to {output} ({output.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
