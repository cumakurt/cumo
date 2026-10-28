#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate a resumable pending-work checklist, preserving manual checks and notes."""
import json
import os
import tempfile
from pathlib import Path
import re
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'docs/REMAINING-WORK-PLAN.md'
OVERRIDES = {
 'smb-server-stats': ('Prototype exists; disabled and uncredited', 'src/native_smb_server.rs; src/native_smb_rpc.rs; src/native_smb_session.rs', 'The private authenticated administrator-scoped Samba peer returned DCE fault 0x1c010002 for NetrServerStatisticsGet. Verify a supported authorized server, correct request/service semantics and independent response captures before adding production routing. Existing counter parser fixtures are not live interoperability proof.'),
 'smb-enum-services': ('Not implemented', 'src/native_smb_rpc.rs; src/native_smb_session.rs', 'Implement read-only SCMR service enumeration. The shared RPC pipe allowlist currently permits srvsvc/samr only; add svcctl only with a bounded native bind/context/handle implementation and tests. No service creation, start/stop or configuration operation.'),
 'db2-das-info': ('Researched; framing not established', 'src/native_drda.rs; src/native_wire.rs', 'A DAS implementation is distinct from the existing DRDA workflow. Establish independently captured/public protocol framing, cookie/session negotiation and a metadata-only operation before implementation; do not replay opaque export/action blobs or credit a version alias.'),
 'eppc-enum-processes': ('Researched; framing not established', 'src/native_wire.rs', 'Establish actual PPCT/EPPC request/response framing and correlation with independent captures. The old unframed receive/regex approach is insufficient. Implement only process metadata; no remote application events or execution.'),
 'informix-query': ('Researched; SQLI core missing', 'src/native_wire.rs; src/auth.rs', 'Implement genuine SQLI handshake, instance/database selection, one supplied account, framed query/status/row codec and bounded read-only query contract. Reusing another database adapter or returning readiness is not implementation.'),
 'informix-tables': ('Researched; depends on SQLI', 'src/native_wire.rs; src/native_saved_analysis.rs', 'Depends on the Informix session/query codec. Query actual supported catalog metadata for selected database/schema, qualify account visibility and paging, discard row contents and credentials.'),
 'metasploit-info': ('Not implemented', 'src/native_http.rs; src/native_wire.rs', 'Define native MessagePack authentication/version/host-inventory schemas. A console or command operation needs a separate explicit execution contract; do not silently run commands or count a version-only response as full host inventory.'),
 'tls-ticketbleed': ('Explicit deferral; no network trigger', 'src/native_ticketbleed.rs; src/tls.rs', 'The existing module deliberately returns not_assessed and earns no credit. Genuine bounded assessment needs a controlled TLS session-ticket handshake and independent positive/negative protocol evidence; do not promote its explanation row.'),
 'unittest': ('Infrastructure behavior; completion semantics unresolved', 'tools/validate-native.py; tests/native_validation_runner_test.py', 'Define the inventory meaning separately from protocol checks. Existing Rust tests do not automatically complete this reference behavior. If delivered as an offline tool, provide a real documented entrypoint and tests, without a synthetic network ResultRow.'),
}

def family(identifier):
    if identifier.startswith('broadcast-'): return 'local discovery'
    if identifier.startswith('smb-') or identifier.startswith('samba-'): return 'SMB/RPC'
    if identifier.startswith('http-'): return 'HTTP'
    if identifier.startswith('dns-'): return 'DNS'
    if identifier.startswith(('targets-', 'ip-geolocation-map-')): return 'offline preparation/export'
    if identifier.startswith(('ipv6-', 'ip-', 'ipid', 'path-', 'qscan', 'firewalk', 'sniffer-', 'firewall-')): return 'packet/path analysis'
    if identifier.startswith(('ssl', 'tls-')): return 'TLS'
    if identifier.startswith(('mysql-', 'ms-sql-', 'oracle-', 'informix-', 'db2-')): return 'database'
    if identifier.startswith(('dicom-', 'profinet-', 'pjl-', 'stuxnet-')): return 'OT/device protocols'
    if identifier.endswith('-brute') or '-brute-' in identifier: return 'credential audit'
    return 'native protocol'

def design(identifier, area, categories):
    if identifier in OVERRIDES: return OVERRIDES[identifier][2]
    if area == 'SMB/RPC': return 'Use the existing signed SMB2 session and strict DCE/NDR schemas for the actual named operation. Select only canonical pipes and supplied account scope; preserve signatures, context/message IDs, byte/deadline limits and handle cleanup. Existing share/domain metadata must not be reused as completion of this distinct core.'
    if area == 'HTTP': return 'Implement the actual named application assessment with pinned same-origin transport, strict complete response framing, product/schema attribution and matched negative controls. Status codes or version strings alone are not confirmed exposure. Preserve explicit query/path scope, cancellation and sanitized evidence.'
    if area == 'DNS': return 'Implement correlated exact-question DNS wire exchanges against the selected resolver/server; keep delegation/CNAME/zone expansion explicit and bounded. Returned names/addresses are advertisements, not new scan targets. Record incomplete, truncated, refused and unsupported cases separately.'
    if area == 'local discovery': return 'Add explicit interface/family/link-scope selection and a bounded discovery window. Validate source, transaction/protocol framing and deduplication; advertise completeness limits. Existing unicast discovery does not complete a broadcast/listener workflow.'
    if area == 'packet/path analysis': return 'Use the existing network policy/interface and raw-packet facilities with explicit platform/privilege checks. Correlate actual packets/quoted tuples and distinguish silence, filtering and insufficient samples. Do not infer forwarding, path MTU or sequence properties from an unrelated banner or TTL alone.'
    if area == 'TLS': return 'Implement exact bounded native handshake/record behavior with fresh correlation material, provider capability limits, cancellation and independent positive/negative captures. A selected cipher/version or generic certificate is not a substitute for the named assessment.'
    if area == 'database': return 'Implement a genuine selected-engine session and framed typed result/status codec with one explicitly supplied account and selected database/instance. Bound rows/fields/pages and preserve denied/incomplete results. Avoid undocumented SQL, external command wrappers or another-engine aliases.'
    if area == 'OT/device protocols': return 'Define the exact device association/message/transaction grammar and supported read-only core first. Keep device endpoints/ports explicit and bounded. If the named core changes device state, implement it only through a separate explicit operation contract and isolated reversible test fixture.'
    if area == 'credential audit': return 'Integrate an actual protocol-specific authentication attempt adapter with existing audit profiles, explicit dictionary/account scope, attempt/delay caps, identity verification where applicable and secret-free evidence. A pre-authentication advertisement is not authentication success.'
    if area == 'offline preparation/export': return 'Implement a genuine offline API/tool/UI entrypoint with strict input/resource bounds and a reviewable output. Do not invent a protocol check ID or count preview/readiness without the actual transformation/export. Never contact returned targets automatically.'
    return f'Implement the genuine {identifier} protocol operation in original Rust using selected-endpoint transport, strict framing and typed outcomes. Define exact parameters, unsupported conditions and scope before wiring it; a port alias, regex-only banner or not_assessed row is not implementation credit.'

def contract(identifier, categories):
    controls = ['Selected endpoint/interface, absolute deadline, cancellation and byte/row/request caps; no automatic returned-target follow-up.']
    if 'external' in categories: controls.append('Needs a documented external provider/service contract, supplied credentials where required, failure/rate handling and testable fixtures; no implicit third-party queries.')
    if 'broadcast' in categories: controls.append('Needs explicit local-network/interface scope; no global broadcast, multicast or passive capture by default.')
    if 'brute' in categories or '-brute' in identifier: controls.append('Needs existing credential audit opt-in, attempt/delay limits, single-task secret handling and explicit success proof; do not log supplied passwords/tokens.')
    if 'dos' in categories or 'fuzzer' in categories or 'slowloris' in identifier: controls.append('Needs an isolated disposable test target, explicit diagnostic mode, bounded load and verified stop/recovery behavior; a version relation is not the disruptive test.')
    if 'exploit' in categories or identifier in {'dns-update','nat-pmp-mapport','http-put','dicom-store-inject','pjl-ready-message','ssh-run','ms-sql-xp-cmdshell','domcon-cmd'}: controls.append('Needs a separate explicit state-changing/execution contract, exact object/command scope and deterministic cleanup/recovery; no hidden mutation during ordinary discovery.')
    if any(word in identifier for word in ('dump-hashes','getpass','passwords','logins','ios-config')): controls.append('Define protected secret-output access/storage/export behavior before implementation; existing workspace JSON and logs must not gain plaintext credential/hash/configuration material.')
    return ' '.join(controls)

def write_plan(path, content):
    """An interrupted regeneration must not truncate existing personal notes."""
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.'+path.name+'.', suffix='.tmp', delete=False) as output:
            temporary = Path(output.name)
            output.write(content)
            output.flush()
            os.fsync(output.fileno())
        if path.exists():
            os.chmod(temporary, path.stat().st_mode & 0o777)
        os.replace(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def main():
    manifest=json.loads((ROOT/'resources/native-behavior-inventory.json').read_text())
    rows=manifest['behaviors'];pending=[row for row in rows if row['coverage']=='pending']
    ledger=(ROOT/'docs/NATIVE-BATCH-200-01.md').read_text()
    active=set(re.findall(r'^\d+\. `([^`]+)` —',ledger,re.M))
    old=OUTPUT.read_text() if OUTPUT.exists() else ''
    checks={identifier:mark for mark,identifier in re.findall(r'^### \[([ xX])\] `([^`]+)`',old,re.M)}
    notes=dict(re.findall(r'<!-- user-notes:([^>]+) -->\n(.*?)\n<!-- /user-notes -->',old,re.S))
    sources={str(path.relative_to(ROOT)):path.read_text(errors='replace') for path in (ROOT/'src').glob('*.rs')}
    counts=Counter(row['coverage'] for row in rows)
    lines=['# Remaining workflow implementation and self-tracking plan','',
      'This is the detailed manual checklist. The canonical continuation record is [NATIVE-BATCH-200-01.md](NATIVE-BATCH-200-01.md); coverage facts come from `resources/native-behavior-inventory.json`, generated by `tools/build-behavior-inventory.py`. A checkbox does not independently promote catalog coverage.','',
      f"Catalog: **{counts['implemented']} implemented bounded, {counts['partial']} partial, {counts['pending']} pending**, total619; full reference parity is not asserted.",
      f"Active200 group: **{sum(row['id'] in active for row in pending)} pending**. Outside group: **{sum(row['id'] not in active for row in pending)} pending**. IT and OT are both in scope.",'',
      '## Resume instructions and current delivery','',
      '1. Read `/depo/cuma/projelerim/AGENTS.md`, the canonical ledger, this checklist and the current git diff. Preserve existing manual/dirty changes, including the unrelated untracked `test` file. Do not reset/clean/revert the tree or commit without a new explicit request.',
      '2. Read the latest delivery and its collective validation directory from the canonical ledger. If that gate is not marked successful, finish it before new work. Earlier checkpoints do not validate later source changes.',
      '3. The active group remains the first priority. Select dependency-coherent work, keep four agents maximum, give each file ownership, and use one coordinator for shared options/wiring/catalog. Do not edit any source/UI/resources/tests/tools/docs/README while Cargo or the collective runner owns build inputs.',
      '4. Existing integration: `advanced.rs` validates parameters; `model.rs` separates secret-free preview and enqueue credential gates; `native_inventory.rs` routes TCP; `native_udp.rs` routes UDP; `scanner.rs` persists typed evidence; `protocol_checks.rs` bounds rows; `ui/app.js` serializes Advanced controls and displays results.',
      '5. Shared signed SMB2 transport is `native_smb_session.rs`; DCE/RPC/NDR helper is `native_smb_rpc.rs`. Canonical pipe allowlist is explicit in `native_smb_rpc.rs`; extend it only with a strict native RPC schema and tests. SAMR is read-only, max8 domains/4 pages/64 entries; earlier validated pages survive later errors. Server-session level10 falls back to level1 only on a strict unsupported-level124 response.',
      '6. Credential-bearing manager inventory uses `Session::connect_verified` and `TlsStream::wrap_socket_with_ca_cancellable`, system roots or `audit.omp_ca_certificates`. Verify host/chain before credentials; never replace it with inventory-only unverified TLS.',
      '7. The private Samba fixture is `tests/helpers/native_smb_private_fixture.py`; it uses only temporary passdb/config/namespace state. The `--server-admin` switch maps a temporary fixture group, not host groups. Shared Rust harness: `native_smb_fixture.rs`. Product code never starts these fixture tools.',
      '8. KML is `POST /api/native/geolocation-kml`, Reports → Location map, up to512 explicit IP/latitude/longitude/optional-label records within128KiB. No lookup, network, target/task creation or server output path. Catalog type `offline_export`; no synthetic ResultRow. Catalog now splits target_preparation_complete and offline_export_complete.',
      '9. Before promotion, bind the genuine core, add meaningful production-path fixtures, run the collective gate and reconcile counts/check IDs. Do not count an existing alias, readiness, parser-only prototype, not_assessed explanation or unsafe placeholder as complete.',
      '10. Run `python3 tools/build-remaining-work-plan.py` after manifest/ledger changes. Checked boxes and the per-ID user-notes blocks are preserved. Completion remains governed by catalog/test evidence.','',
      '## Collective validation command','',
      '```sh',
      'CARGO_TARGET_DIR=target/ad-validated \\',
      'CUMO_PLAYWRIGHT_MODULE=/depo/cuma/Postman/app/resources/app/node_modules/playwright-core \\',
      'CUMO_CHROMIUM=/usr/bin/chromium \\',
      'python3 tools/validate-native.py --desktop --tls --ssh --rmi --smb \\',
      '  --webdav --ipp --autoindex --snmp --mqtt --mysql --saved-analysis-browser \\',
      '  --target-dir target/ad-validated --logs target/NEXT-unique-validation',
      '```','',
      'Paths for the browser module/executable are environment-specific. The runner needs installed private fixture prerequisites; it must never start system services. Release LTO can take several minutes. Keep files frozen throughout and retain failure logs separately. After success record source hashes, binary hash, exact test counts and per-stage logs. A documentation-only reconciliation after the run must be explicitly distinguished from runtime source changes.','',
      '## Suggested next sequence','',
      '- Finish or confirm the current gate and preserve its handoff proof.',
      '- Resolve `smb-server-stats` interoperability on an actual supported peer; keep it disabled/uncredited meanwhile.',
      '- Extend the signed RPC stack for services and other genuine SMB metadata; account/domain membership graphs and process/hardware inventory are separate missing cores, not completed by current names/SIDs.',
      '- Research framed DB2 DAS/EPPC/Informix support using independent protocol evidence before coding opaque exchanges.',
      '- Implement bounded path/packet and explicit local-discovery workflows with source/transaction and interface controls.',
      '- Treat mutation, execution, disruption, credential extraction and external-service entries as distinct contracts; implement real behavior with controlled proof rather than substituting a passive hint.','',
      '## Completion checklist for each item','',
      '- [ ] Actual bounded Rust core and correct runtime/offline entrypoint.',
      '- [ ] Input/credential/policy validation and intended UI/API controls.',
      '- [ ] Positive, negative/denied/unsupported, framing/correlation, limits and cancellation tests.',
      '- [ ] Stored analysis/export/import and secret handling verified.',
      '- [ ] Collective validation passed on frozen inputs; proof recorded.',
      '- [ ] Manifest generator, catalog, canonical ledger and this checklist reconciled.','']
    lines=[line.rstrip(chr(92))+chr(92) if line.endswith(chr(92)) else line for line in lines]
    pending.sort(key=lambda row:(row['id'] not in active,family(row['id']),row['id']))
    for group,title in [(True,'Priority A: active 200-entry group'),(False,'Priority B: remaining catalog')]:
      lines += ['## '+title,'']
      for row in pending:
        identifier=row['id']
        if (identifier in active)!=group:continue
        area=family(identifier);state=OVERRIDES.get(identifier,('Pending core; related sources are not implementation proof',))[0]
        matched=[path for path,body in sources.items() if ('native-'+identifier) in body]
        refs=OVERRIDES.get(identifier,('', '', ''))[1] or '; '.join(matched[:6]) or f'Proposed new module: src/native_{identifier.replace("-","_")}.rs (confirm architecture before creating)'
        mark=checks.get(identifier,' ')
        lines += [f'### [{mark}] `{identifier}`','',f'- **State:** {state}.',f'- **Area / categories:** {area}; '+', '.join(row['categories'])+'.',f'- **Related/proposed files:** {refs}.',f'- **Core / next implementation:** {design(identifier,area,row["categories"])}',f'- **Required contract:** {contract(identifier,row["categories"])}',
          '- **Verification:** independent positive protocol/operation fixture; deny/unsupported/malformed/correlation negatives; bounded timeout/cancel/resources; no unintended peer or secret retention; actual API/UI/storage path plus final collective gate.',
          '- **Promotion:** assign a unique genuine native check or explicit offline entrypoint only after proof. Keep pending if the missing core, supported-peer evidence or execution contract is unresolved.',
          f'- **Current catalog limits:** {row["limits"]}',
          f'- **Advisory identifiers:** '+(', '.join(row['vulnerability_ids']) or 'None declared by the inventory')+'.',
          f'<!-- user-notes:{identifier} -->',notes.get(identifier,'Owner: unassigned.\nProgress / blockers / proof links: add notes here.'),'<!-- /user-notes -->','']
    # A later catalog promotion must not erase previously tracked owner/proof notes.
    pending_ids={row['id'] for row in pending}
    catalog={row['id']:row for row in rows}
    archived=sorted(identifier for identifier in checks if identifier not in pending_ids)
    if archived:
        lines += ['## Completed or retired items retained from previous checklists','',
                  'These entries preserve prior manual notes; current coverage is recorded explicitly.','']
        for identifier in archived:
            coverage=catalog.get(identifier,{}).get('coverage','removed from catalog; verify manually')
            mark='x' if coverage=='implemented' else checks[identifier]
            lines += [f'### [{mark}] `{identifier}`','',f'- **Current catalog state:** {coverage}.',
                      f'<!-- user-notes:{identifier} -->',notes.get(identifier,'No previous manual notes.'),'<!-- /user-notes -->','']
    write_plan(OUTPUT, '\n'.join(lines).rstrip()+'\n')
    print(f'Wrote {len(pending)} pending checklists to {OUTPUT.relative_to(ROOT)}; manual progress preserved.')

if __name__=='__main__':main()
