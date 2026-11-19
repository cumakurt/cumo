# Active Directory scans

Open **Workspace → Active Directory scan** to assess a controller, run IP/subnet discovery, or download a saved AD report. The former `#ad` bookmark opens the same page. AD reports remain available under **Analysis → Active Directory**, with finding, controller, source-report and time filters.

## Assess a controller

1. Enter the DC IP address and, for an authenticated assessment, an authorized directory read account in UPN or LDAP DN form and its password.
2. If the certificate identifies the DC by DNS name, enter that name under **TLS certificate settings**. For enterprise PKI, add the public CA bundle in PEM format. Cumo verifies LDAPS or StartTLS before sending the supplied identity and password. There is no plaintext credential fallback.
3. Confirm authorization and select **Run read-only assessment**. The single-IP form uses that IP as its allowed scope. Credentials are cleared from the form at submission and are not saved with the assessment.

Leave both credential fields blank for service and RootDSE discovery. Use **Domain discovery and additional controllers** for explicit controllers or DNS discovery. DNS discovery requires a designated resolver IP and a separate DC allowlist. **IP/subnet discovery** queues an unauthenticated discovery for up to 4,096 IPs and retains exclusion and port controls.

## Evidence and coverage

Controller evidence includes the services checked, verification source and directory search coverage. Authenticated AD DS assessment retains readable domain password policy values. The previous values shown for a controller come from a completed policy search in an earlier report with the same scope, IP and domain. A missing current value stays unassessed.

Optional directory inventory counts visible users, computers, groups and group policy objects within the domain naming context. LDAP search attributes are suppressed for this inventory. Reports keep counts and coverage, without exporting object names from the inventory. A complete search covers objects visible to the supplied account. A partial count can result from time, paging or response limits and should not be treated as a directory total.

## Export reports

Select a saved report under **AD reports**, choose a format and download the report. Technical HTML, PDF and DOCX provide evidence and coverage. Executive editions summarize the recorded assessment and prioritize observations. JSON retains the saved snapshot. CSV, JSON Lines, CEF and XML provide structured output for downstream analysis. PDF uses Cumo's existing Chromium renderer.

## Integration structure

- AtilKurt's collectors feed separate analysis and reporting stages. Cumo keeps the corresponding boundaries in `ad_transport`, `ad`, and `ad_reporting`. Inventory uses the existing bounded LDAP session and records aggregate coverage alongside configuration evidence.
- The web workspace combines the controller assessment, discovery queue, latest-controller priorities, saved reports and report-scoped analysis.
- Cumo uses independent Rust implementations for the supported read-only inventory, configuration evidence and reporting workflows. Credential material extraction, exploit execution, attack-path automation and directory modifications are outside this scope.

### API

- `POST /api/ad/assess` runs the existing scoped assessment. Set `directory_inventory` to `true` to request the aggregate inventory with an authenticated read account.
- `POST /api/ad/discover` queues IP/subnet discovery with explicit authorization.
- `GET /api/ad` lists the workspace's reports and discovery jobs. `GET /api/ad/reports/{id}` returns one recorded JSON snapshot.
- `GET /api/ad/reports/{id}/export/{format}?language=en|tr` produces `technical-html`, `executive-html`, `technical-pdf`, `executive-pdf`, `technical-docx`, `executive-docx`, `csv`, `jsonl`, `cef` or `xml`. The HTTP server sends PDF and DOCX as attachments. The other export routes return `filename`, `mime` and `document`.
