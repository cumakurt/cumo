# Cumo product design and assessment reporting

## Inventory reviewed before implementation

The application has 22 hash routes. Shared controls are rendered by `ui/app.js`, module scripts and `ui/ux.js`; `ui/design.css` loads after the module styles. The backend embeds these assets in the Rust binary.

- Workspace: Overview, Scan tasks, Web scan, Findings & exposure, Assets.
- Investigation: Analysis, Network map, Web security, Web landscape, Screenshots, Accounts.
- Operations: Operations center, Control and assurance, Reports, Activity log.
- Reference: Exposure rules, NVD catalog, Technology icon catalog, Capabilities, Connected services.
- Workspace administration: Settings and About Cumo.

Additional surfaces reviewed through contracts or browser scenarios include the network scan wizard, Web Scan launcher and five workspace sections, shared asset/finding inspection, screenshot inspection, AD assessment and analysis, Operations sections, assurance policy/coverage/investigation/SLA/baseline/inventory sections, task actions, table column controls, notifications and dialogs. Native HTTP reporting and the Chromium PDF renderer were inspected separately.

Initial issues: conflicting typography and state palettes, decorative report illustrations consuming most of the report chooser, tiny supporting text, mixed module metrics, a long undifferentiated settings form, mobile search unavailable, route changes clearing search/filters, and component display rules overriding native `hidden` attributes. Web reports provided hashes without structured HTTP exchanges and used a decorative gradient cover.

Reference: [Acunetix product overview](https://www.acunetix.com/support/docs/wvs/overview/) was used for task-oriented security hierarchy, without copying its identity or screens.

## Design and navigation decisions

Shared tokens now govern typography, modest radii, rules, green brand accents and severity colors in both themes. The network map, analysis matrices, registers, settings and report chooser retain layouts suited to their jobs. Report selection uses compact document rows; capabilities use separated text entries. State labels remain alongside colors. Native hidden controls now actually disappear; invalid fields inside advanced groups reveal their group before focus.

All 22 navigation destinations have original, locally authored Cumo circuit symbols. The C-shaped outer trace connects them to the product identity, with distinct interior marks for each destination. Familiar action icons remain conventional. Text labels, current-page state and accessible names remain present.

Web scan moved from Investigate into the daily Workspace menu. No routes were removed, renamed or redirected. `#web-scan`, all other bookmarks and the existing `#ad` alias continue to work. The Web security “New web scan” action now opens the dedicated Web Scan launcher instead of a second network-wizard path. No screens with distinct data sources were merged merely to shorten the menu.

Settings retains one submission form and its original field identifiers. Advanced discovery, interface preferences, network routing and report branding are separate groups; workspaces remain beside the main settings on desktop and follow them on narrow screens. Expanding groups does not discard values.

Search and severity/status/confidence selections survive back navigation within the current workspace session. They are held in memory rather than persisted as target searches. Active scope is visible and can be cleared. Narrow screens have a local search input connected to the same filtering logic. Existing task scope, column preferences, paging, exports and permissions are retained.

Reduced interactions: Web scan needs one direct daily-menu selection; returning to a filtered register no longer requires re-entering the search and filters; finding evidence and source-scan reports can be downloaded directly from inspection. No fixed step-count reduction is claimed for the network scan wizard.

## HTTP evidence and reports

Explicitly prepared Web Scan tasks enable `retain_http_evidence`. Older and programmatically created scan configurations retain their previous default (`false`). New evidence fields deserialize with defaults, so historical tasks remain readable.

Native HTTP collection retains the actual sent request and received response header bytes, separately from the decoded text response body, plus original wire SHA-256 hashes. Discovery, prefetched native resources and common native probe helpers feed the recorder. Each report is bounded to 64 exchanges, 1 MiB aggregate retained text, and 16 KiB per part. Truncation and exhausted retention budgets are explicit. Credential-bearing headers are redacted before persistence; authenticated, binary, encoded and unsupported text bodies have explicit omission notes.

Finding inspection associates exchanges by origin and recorded path. It does **not** claim a particular exchange independently proved the finding: baseline, control and verification requests can share a path. The panels separate request, response headers and body, render HTML as inert text, show recorded page/check/coverage context, and export the finding plus associated evidence as JSON. HTML/PDF actions are explicitly labeled as reports for the source scan.

HTML and PDF now share a plain assessment layout: confidential cover, linked contents, executive summary and priorities, scope/method/configuration, coverage limitations, severity-ordered finding details, remediation/retest information and HTTP evidence appendix. The same retained exchange appears once in the report appendix and is linked from related findings. Executive HTML omits technical task appendices. The wide web register is a concise index; detailed evidence follows it. Chromium supplies A4 pagination, page numbers and running headers/footers.

Historical free-form web evidence without structured exchanges retains its digest representation in the web template. Existing technical reports retain their legacy evidence behavior. New structured exchange bodies are escaped before inclusion. Reports do not invent business impact, CVSS values, exploitability or evidence that was not collected.

## Verification and review artifacts

- UI contracts: 154 empty/populated views, escaping, export and form contracts passed.
- Product browser matrix: all 22 routes at 1440/768/390 in English/light and 1440/390 in Turkish/dark: 110 screenshots, no document overflow or JavaScript errors.
- UI and visual browser scenarios: navigation persistence, keyboard inspection, drafts, responsive dialogs, empty and disconnected states passed.
- Workspace quality: stale-response rejection, volatile AD credentials, preserved detail expansion, task pagination and reduced motion passed.
- Operations and assurance browser scenarios use an isolated real stdio backend. Policy preview/enforcement, coverage, cases, profiles, SLA, baseline, reviewed inventory mapping and encrypted backup workflows passed without target scans or external deliveries.
- Web Scan launcher and workspace navigation passed prepare/start accessibility, task scoping, five tabs, retained filters and distinct page observations.
- HTTP evidence browser scenario passed origin/path association, independent panes, inert HTML, JSON download, mobile layout, filter history and 22 distinct symbol definitions.
- All 616 Web Scan Rust tests, 16 Web Scan API tests, 15 native HTTP workflow tests and 11 report tests passed (658 in these groups). Report tests covered HTML escaping, scope selection, legacy secret omission, deterministic web output and actual Chromium PDF generation. The generated PDF was text-extracted and representative pages visually inspected.
- `git diff --check` and offline build passed. Repository-wide formatting has pre-existing failures; the changed report and new evidence module were formatted separately. A pre-existing unused test-field warning remains in redirect tests.

Representative before/after artifacts contain synthetic fixtures only:

- [Reports before](design-review/reports-before.png) and [after](design-review/reports-after.png).
- [Mobile settings before](design-review/settings-before.png) and [after](design-review/settings-after.png).
- [Generated assessment HTML](design-review/web-assessment.html) and [PDF](design-review/web-assessment.pdf).

## Limits and unverified environments

All 22 routes received shared design changes and browser layout review. Every advanced protocol option, every large-data combination and every permission state was not individually exercised. The suite covers representative populated, empty, disconnected and policy-denied flows, not a complete manual acceptance audit of every feature.

Live FOFA queries, external NVD/template downloads, real production targets and external notification deliveries were not executed. Connected-services credentials and actual remote authorization were unavailable for acceptance testing. These screens were reviewed with fixtures/contracts; their existing integrations were preserved.

Historical raw traffic cannot be recovered. Native evidence retention is bounded; it does not capture every Chromium runtime event as a wire exchange, reconstruct external Nuclei request/response bodies, or persist authenticated response bodies. Where those records contain only summaries/hashes, the UI and report state the absence. A new authorized native scan collects evidence prospectively within the documented limits.

No production data, database schema, authorization policy or external deployment was changed. Pre-existing workspace edits and deletions were preserved.
