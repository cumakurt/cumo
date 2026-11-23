# Active Directory scans

Open **Workspace → Active Directory scan** to assess a controller, run IP/subnet discovery, or download a saved AD report. The former `#ad` bookmark opens the same page. AD reports remain available under **Analysis → Active Directory**, with finding, controller, source-report and time filters.

## Assess a controller

1. Enter a scan name, DC IP address, and authorized directory read account. A short username uses the detected DC domain. Enter a complete UPN or an LDAP DN for verified TLS, or `NETBIOS\username` for explicit LDAP/NTLM account qualification.
2. Under **TLS certificate settings**, enter the certificate DNS name and, for private enterprise PKI, the public CA bundle in PEM format. Cumo tries verified LDAPS and StartTLS first. **Try LDAP/NTLM if TLS is unavailable** is enabled in the form for explicit DC addresses. It uses system Python 3 with `ldap3`; NTLM uses challenge-response and directory traffic on this connection is unencrypted. Certificate validation failures and a supplied private CA keep the assessment on verified TLS.
3. Confirm authorization and select **Test connection** to validate the configured transport and account with RootDSE. It creates no scan task or saved report. Select **Run read-only assessment** to track the assessment in **Scan tasks**. The single-IP form uses that IP as its allowed scope. Starting an assessment clears credentials from the form, and the saved task stores public connection settings only.

Leave both credential fields blank for service and RootDSE discovery. Use **Domain discovery and additional controllers** for explicit controllers or DNS discovery. A direct controller IP can be combined with an authorized DNS domain such as `example.test` to constrain assessment. DNS discovery requires a designated resolver IP and a separate DC allowlist. **IP/subnet discovery** queues an unauthenticated discovery for up to 4,096 IPs and retains exclusion and port controls.

The saved report distinguishes discovery from completed, partial or blocked directory queries. Diagnostics show the chosen transport and failed TLS stages. Direct AD tasks support pause and resume between controller or query steps, stop, log review, deletion and rerun. A rerun of an authenticated task requires the account and password again.

## Evidence and coverage

Controller evidence includes the services checked, verification source and directory search coverage. Authenticated AD DS assessment retains readable domain password policy values, including minimum age, lockout observation window, complexity and reversible encryption settings. Fine-grained password settings are checked for observed weak settings. Resultant per-account policy requires administrator review. The previous values shown for a controller come from a completed policy search in an earlier report with the same scope, IP and domain. A missing current value stays unassessed.

**Include directory inventory when signed in** is selected by default in the assessment form. It counts visible users, computers, groups, group policy objects and organizational units within the domain naming context. Metrics include disabled users and computers, security groups, and group policy objects with both sections disabled. The lifecycle metrics follow AtilKurt’s 180-day inactivity and 365-day password age thresholds for enabled users and its 90- and 180-day inactivity thresholds for computers. Calculations use readable replicated last-logon and password-set timestamps. Each metric gives the matching count and the number of eligible objects with readable values. The inventory keeps aggregate counts and coverage. A complete search covers objects visible to the supplied account, and limits on time, paging or response size can yield partial counts.

## PingCastle-compatible healthcheck

**Run the PingCastle-compatible directory healthcheck** is selected by default for credentialed assessments. It evaluates the rule catalog of the shipped PingCastle 3.5.1.33 assessment against evidence collected with the same bounded, read-only LDAP session. Rule identifiers, risk categories, model categories, computation thresholds, maturity levels, ANSI maturity levels and titles are taken from the shipped rule metadata.

The catalog has 193 rules. Each rule names the evidence source its original implementation consumes:

- **Directory** and **SMB** sources are evaluated here. Directory collection covers domain and schema metadata, the domain object, partitions, `dSHeuristics`, KDS root keys, krbtgt password age, all user and computer accounts, groups with direct members, trusts, and AD-integrated DNS zones. SMB2/3 negotiation supplies the signing requirement.
- **ACL**, **GPO**, **PKI**, **registry**, **live probe**, **replication metadata**, **control path**, **Unicode normalization**, **backup metadata** and **directory analysis** sources are outside this module. Those rules are reported as `not_assessed` with the specific required source; they are never reported as compliant.

Collection is bounded: each search keeps at most 5,000 entries and 8 MiB of response data, and reports at most 20 observed items per rule. A directory large enough to exceed those budgets records partial coverage, and the dependent rules stay `not_assessed` instead of being inferred.

A rule is only decided when every collection it depends on completed. A partial user, computer, group or trust search, a range-limited membership response, or a failed SMB negotiation marks the dependent rules `not_assessed` instead of inferring compliance. Three rules carry a documented evidence gap because the deciding data is not replicated in the directory: `T-Inactive` needs trust last-authentication timestamps, `S-OS-W10` needs a maintained Windows release lifecycle table, and `P-ProtectedUsers` in the shipped build declares no computation model.

Scoring follows PingCastle: each triggered rule contributes its configured points to its category, category scores are capped at 100, the global score is the highest category score, and the maturity level is the lowest maturity of the triggered rules. A triggered rule with a zero-point model is still listed as a finding because PingCastle records it that way.

Healthcheck results are stored per controller in the saved report and appear in the technical HTML/PDF/DOCX exports, the Excel `Healthcheck` sheet, CSV (with the point-based severity band documented in the evidence column), XML and JSON/JSON Lines. The controller page lists the score, maturity, triggered rules with observed values and masked object identifiers, and the grouped reasons for every rule that still needs evidence.

## Export reports

Select **Save named directory inventory and admin group memberships** for a credentialed assessment to retain account name, display name, UPN and enabled state when readable. It also stores computer names and operating systems, group and GPO names, and organizational unit DNs. In the saved report, expand the controller and the roster pages. Domain Admins is identified by the assessed domain SID with RID 512. Enterprise Admins is identified by RID 519 on a forest root domain controller. Reports from child domains label Enterprise Admins membership unassessed. The membership list includes direct LDAP `member` values and gives coverage separately. Nested group expansion, primary-group membership and effective privileges require separate review. Each controller report keeps up to 1,000 named objects per inventory category and 500 direct member DNs. Technical HTML/PDF, JSON and JSON Lines can include this roster, so handle named reports as directory data. API clients can request this with `named_inventory: true`.

Select a saved report under **AD reports**, choose a format and download the report. Technical HTML, PDF and DOCX provide evidence and coverage. Executive editions summarize the recorded assessment and prioritize observations. JSON retains the saved snapshot. Excel (.xlsx) puts users, groups, both admin memberships, computers, GPOs, OUs and coverage on separate sheets. Older reports without named records show the missing coverage. Run a new assessment with named inventory enabled to populate those sheets. CSV, JSON Lines, CEF and XML provide structured output for downstream analysis. PDF uses Cumo's existing Chromium renderer.

## Analysis view

**Analysis → Active Directory** leads with charts and keeps every detail one click away:

- **Directory risk score** shows the PingCastle-compatible global score, the average per category with each category's peak, the maturity level, and how many controllers actually produced a healthcheck.
- **Observation mix** breaks the selected observations down by severity and by control status. Selecting a bar applies that filter to the table below.
- **Exposure by domain** stacks confirmed misconfigurations, risk indicators and unassessed controls per domain.
- **Collection completeness** shows completed versus total directory searches per controller.

Every bar is a real button with an accessible label and prints its own number, so nothing depends on colour or width alone. Below the charts the full observation list with evidence text, the complete healthcheck rule table and the per-controller coverage records remain available, and the existing filters, exports and paging apply to them. The tab bar itself keeps one fixed position on every Analysis tab, and it wraps instead of scrolling sideways so the menu never moves or overflows. Web security and Web landscape are tabs in this same bar, beside Active Directory; their former `#web-security` and `#web` addresses still open the standalone page.

## Integration structure

- AtilKurt's collectors feed separate analysis and reporting stages. Cumo keeps the corresponding boundaries in `ad_transport`, `ad`, and `ad_reporting`. Inventory uses the existing bounded LDAP session and records aggregate coverage alongside configuration evidence.
- The web workspace combines the controller assessment, discovery queue, latest-controller priorities, saved reports and report-scoped analysis.
- Cumo uses independent Rust implementations for the supported read-only inventory, configuration evidence and reporting workflows. Credential material extraction, exploit execution, attack-path automation and directory modifications are outside this scope.

### API

- `POST /api/ad/assess` runs the scoped assessment. Set `directory_inventory` to `true` to request the aggregate inventory and posture metrics with an authenticated read account. Set `healthcheck` to `true` to evaluate the PingCastle-compatible rule catalog; it requires an authenticated AD DS directory context. Technical reports and JSON, JSON Lines and XML include the recorded controller metrics and healthcheck results.
- `POST /api/ad/test-connection` tests the same input without persisting a task or report. `POST /api/ad/tasks` starts an asynchronous assessment with a `name` and an optional `task_id` for reruns. `GET /api/ad/tasks/{id}` returns the public settings used to prefill a rerun. API clients can enable LDAP/NTLM with `allow_ntlm_fallback: true`.
- `POST /api/ad/discover` queues IP/subnet discovery with explicit authorization.
- `GET /api/ad` lists the workspace's reports and discovery jobs. `GET /api/ad/reports/{id}` returns one recorded JSON snapshot.
- `GET /api/ad/reports/{id}/export/{format}?language=en|tr` produces `technical-html`, `executive-html`, `technical-pdf`, `executive-pdf`, `technical-docx`, `executive-docx`, `xlsx`, `csv`, `jsonl`, `cef` or `xml`. The HTTP server sends PDF, DOCX and XLSX as attachments. The other export routes return `filename`, `mime` and `document`.
