# Cumo interface

The interface uses the existing embedded HTML/CSS/JavaScript stack. Its pine
navigation, warm neutral surfaces and restrained green accent are shared across
Overview, Analysis, Operations and Assurance. Risk labels retain separate colors
and readable text in light and dark themes. No additional data collection or
external frontend dependencies are introduced.

## Implemented improvements

1. **Task-oriented navigation.** Overview, scans, network, assets, findings and
   analysis remain immediately visible. Operations management and reference tools
   expand independently. The active destination opens its group automatically.
   Group and rail preferences stay in this browser; compact navigation keeps all
   destination links available with descriptive titles.
2. **Actionable overview.** The central map and severity-ordered findings remain
   the main workspace. A current-work strip opens recorded running, paused,
   queued or failed tasks and overdue cases. Cases use effective SLA deadlines or
   manual due dates and exclude resolved/accepted/false-positive work. Failure to
   load work data is distinguished from an empty queue. The strip shows at most
   three tasks and two overdue cases; the work-queue link opens the full list.
3. **Shared inspection.** Assets, ports and findings open in a native modal drawer
   with previous/next navigation and related-record back navigation. Available
   records follow the originating rendered list/map where possible, otherwise the
   current asset/finding filters. The underlying page, filters and scroll position
   remain intact. Asset notes/tags and review selections survive navigation inside
   the inspector as in-memory drafts; closing discards unsaved drafts. Saving
   still requires the existing explicit save action. Other forms retain their
   existing dialogs. On mobile the drawer occupies the viewport.
4. **Compact analysis controls.** Task and time scopes stay visible; port, review
   and severity live under More filters. Selected scopes and search appear as
   removable chips. Counts retain their original denominators and historical
   semantics. The interpretation disclosure includes the latest recorded task
   timestamp and explains that observations are not live availability.
5. **Expandable network groups.** Task groups and, on the full map, lexical IPv4
   /24 address groups can be collapsed independently. Other address forms remain
   explicitly grouped as other recorded addresses. Expansion survives view refresh
   during the current session. Groups show recorded-host counts and preserve
   service/evidence actions. Selected assets are highlighted during inspection.
   Address groups are navigation aids, not discovered routes or physical links.
6. **Consistent record tables.** Tables share sticky headers in bounded desktop
   scroll regions, readable technical data, row hover/focus, and labeled mobile
   records. Comfortable/compact density is a browser preference in the top bar.
   Multiple row actions keep the first action visible and put additional actions
   under More actions, without removing the existing handlers or confirmations.
7. **Typography and state language.** Panel titles, descriptions, technical values,
   risk badges and focus rings use shared styles. Long informational notices keep
   their opening sentence visible and expose the full explanation in a disclosure.
   Empty, initial loading and connection-error states retain explicit next actions.
8. **Responsive section navigation.** Analysis, Operations, Assurance and port
   tabs become labeled section selectors at widths up to 760px. Desktop tabs retain
   arrow/Home/End keyboard navigation. Mobile tables prioritize identity and
   labeled details with the primary inspection action available.
9. **Shared visual treatment.** Graphics retain textual counts, captions and scope
   explanations. Zero observations remain empty/unknown as appropriate; no
   placeholder metrics, inferred topology or simulated availability are added.
   New controls and explanations support English/Turkish and both themes.

## Validation

`tests/visual_browser.cjs` exercises real presentation controls with synthetic
local records: grouped/compact navigation, overdue-case opening, persisted table
density, expansion through refresh, inspection navigation/drafts/return paths,
retained search, filter chips, desktop keyboard tabs, full-viewport mobile
inspection and English/Turkish themes. It asserts that no mutation API requests
are sent. Screenshots are written to a temporary directory.

The existing general, Operations and Assurance browser suites continue to test
their original workflows. Their tab helper uses desktop tabs or the mobile
section selector according to the viewport. Operations/Assurance suites use an
isolated stdio engine with no target-scan or delivery worker.

```sh
node tests/ui_contract.cjs
node tests/analysis_contract.cjs
CUMO_PLAYWRIGHT_MODULE=/path/to/playwright-core node tests/visual_browser.cjs
CUMO_PLAYWRIGHT_MODULE=/path/to/playwright-core node tests/ui_browser.cjs
CUMO_PLAYWRIGHT_MODULE=/path/to/playwright-core node tests/operations_browser.cjs
CUMO_PLAYWRIGHT_MODULE=/path/to/playwright-core node tests/assurance_browser.cjs
```

Cumo embeds the UI in its binary. Rebuild and restart the intended application
instance to load interface changes; browser refresh alone cannot update an older
running binary. No system installation, running-workspace restart, external scan
or webhook delivery is part of these presentation checks.

## Asset identity

Asset and port inspection includes a shared identity header: structured product
claims, current explicitly mapped profile owner/environment, source-task time and
open findings in that task. Multiple matching profiles remain ambiguous; absent
metadata stays unknown. Current ownership is labeled separately from historical
evidence, and loading/failure states do not masquerade as missing ownership.

## Finding distribution

Overview triage and Findings include a severity distribution of open findings in
the selected task/search scope. Textual counts accompany the proportional bar;
zero totals stay explicit. Selecting a severity opens Findings with that severity
and open review status. These are observation counts, not a calculated risk score.

## Inventory columns

Assets and Findings provide a Columns disclosure with visibility and order controls
for optional fields. Identity and inspection stay fixed. Optional columns expose
current ownership and source observation time; Findings can also show the effective
case deadline. Preferences are validated against supported columns and stored in
this browser. Reset restores the original compact selection. Mobile labels follow
the same order and visibility; exports continue to use the documented full schema.

## Scan stage strip

Task details show discovery, identification, credential audit, capture and Nuclei
stages using actual engine phase, enabled checks and stored evidence/report state.
Active and paused stages are explicit; counts refer to recorded probes, services,
attempts and captures. Earlier phases indicate engine progression, not successful
checks. Historical gaps stay Not recorded, disabled checks stay Disabled, and
capture errors/partial results stay visible. The strip refreshes with task state
without rebuilding the surrounding dialog or changing controls.

## Scan configuration flow

New scans retain the existing fields and defaults, organized into scope, ports /
discovery, checks, and review / scheduling steps. Continue validates required fields;
step navigation can return to edits without clearing inputs. Native invalid-field
handling reveals its step. The final summary shows declared targets, exclusions,
ports and check switches without credential values or inferred expanded target
counts. Scheduling and explicit Create scan task retain the existing API behavior.

## Evidence timeline

Finding inspection groups recorded observations, review/work events and targeted
verification requests/results by calendar date. Icons, labels and timestamps
identify event kinds without relying on color. Expand an event to read evidence
and open its source scan. Repeated copies of the same finding history event are
deduplicated; distinct finding IDs remain separate even on a shared rule/port.
Work events require a matching source finding, verification events require matching
host, port, rule and finding identity. Nothing infers remediation or an attack chain.

## Scan comparison

The existing offline comparison API drives a wider baseline/current interface.
Declared scope, status and source-task time sit side by side; added, changed and
no-longer-observed services expose each scan's recorded evidence independently.
Finding status/evidence changes retain separate before/after columns. Categories
paginate in groups of 25. Changing either selected source clears stale results.
Scope/coverage mismatch warnings and the backend's omission of unsafe absence
comparisons remain intact. No disappearance is labeled a confirmed closure.

## Web capture gallery

Web cards share image dimensions, host/port, saved/error/pending state and source
scan time. A completed/imported observation without a file is not labeled pending.
Gallery filters cover all / captured / missing-or-error / auth-challenge cards;
keyboard lightbox reuse opens the existing capture dialog. Capture history opens a
viewport-sized viewer with fit/actual-pixel inspection, original-image access and
two recorded observations side by side. History matches exact host, TCP port and
URL across workspace tasks; the automatic baseline uses an older saved capture,
not an inferred identity. Failed/missing images remain explicit. Independent
capture timestamps are unavailable, so scan observation time is labeled
accordingly. Returning from asset inspection preserves its unsaved drafts. The
gallery never revisits the target URL or initiates a capture.

## Pcap scanning speed presets

When scan mode is Pcap, Settings offers a single choice among Low (500 pps),
Normal (2000, default), High (5000) and Very high (10000). The numeric packet
rate is derived from that preset and stored with workspace settings. Socket
mode hides the preset and keeps the concurrency field.

## Multiple workspaces

The data directory holds `workspaces.json` and one subdirectory per workspace
under `workspaces/<slug>/` (JSON, screenshots, lock). The sidebar switcher and
Settings workspaces panel create, select and delete workspaces. API calls send
`X-Cumo-Workspace`; screenshot URLs include `?workspace=`. Each workspace has
independent tasks, findings and settings. NVD mirror and Nuclei template paths
are shared at the data-dir root. Discovery can run in parallel across
workspaces; up to eight discovery scans can run at once inside one workspace.
Nuclei template runs remain one-at-a-time process-wide. Deleting a workspace
requires no queued/running/paused tasks there and keeps at least one workspace.
Legacy single `workspace.json` installs migrate into `workspaces/default/` on
first open.

## Operator speed and focus

Overview **Needs attention** lists live/failed/queued scans, NVD-waiting tasks,
overdue Operations cases and the top critical/high open findings with deep links.
Empty workspaces show a dismissible three-step onboarding panel
(`cumo.onboardingDone`). Findings support checkbox bulk triage, optional group-by
rule rows, severity age cues from first history/observation time, and keyboard
`j`/`k` row focus with `o`/`r`/`a` status shortcuts. Scan review shows estimated
workload bands and a policy warning when Assurance is strict and targets are not
literal IPs. `Ctrl`/`Cmd`+`K` opens a command palette for pages, New scan, Compare,
NVD and first matching assets/findings/tasks. Focus mode (`cumo.focusMode`)
collapses the sidebar rail and prefers a single content column. Named saved views
for Findings and Assets store filter/column snapshots in `cumo.savedViews`.
Typography uses the local UI stack (`Segoe UI` / Helvetica Neue / system-ui);
no CDN webfonts. Reports offer technical, executive and remediation HTML downloads
plus PDF. Task details expose Append scan. Operations certificates can filter
expires-within-30-days and queue targeted verification when a matching case exists.
The PoC workbench can show supported phases only.

## Evidence workflow validation

`tests/evidence_browser.cjs` covers identity context, severity drill-down, dated
verification events, stage rendering, before/after service evidence, stale
comparison clearing, screenshot history, fit/native-pixel modes, missing local
images, inspector draft return, and mobile/Turkish/dark presentation. It asserts
zero API mutations and zero requests to external origins. Its scan-comparison
response is a synthetic rendering fixture; the comparison calculation remains the
existing backend implementation, covered by Rust tests. Source profile ambiguity
and disabled TCP/UDP states remain explicit in optional columns and scan review.

## TCP port profiles and optional AD follow-up

The normal New scan wizard retains All, Minimal, Web, Database and Enterprise. It adds Active Directory, Windows Infrastructure, Remote Management, Storage and RPC, Virtualization, Containers and APIs, Mail and DNS, Data and Queues, Observability, and Extended Web. Each preset has a localized purpose description and a pressed state for assistive technology. Presets fill the editable TCP list; UDP options remain separate, and a familiar port is never service identity evidence.

Checks includes optional Active Directory assessment. Its port additions and liveness change remain visible in the form/review; the backend enforces the 4096-IP scope cap. Read-only follow-up and reports are described in [ACTIVE-DIRECTORY.md](ACTIVE-DIRECTORY.md).

Workspace changes invalidate AD/detection/preview caches and late responses by generation. Certificate inventory keeps both Inspect and explicitly requested certificate-finding verification. Tablet headers wrap within the content width; evidence and image viewers retain their dedicated full-viewport layouts.

AD discovery and explicit assessment forms live under **Scan tasks → Active Directory scan**. The navigation has no separate AD assessment entry. The **Analysis → Active Directory** tab provides report/history, domain/DC, control, status, severity and time filters, evidence/remediation details, collection coverage and filtered CSV/JSON exports. It works independently of network scan task filters and with AD-only workspaces.


## Workspace readability and refresh behavior

Panels, controls, keyboard outlines, evidence cards and remediation blocks share consistent spacing and surface treatments. AD findings have separate context, evidence, impact and remediation sections; their expanded state survives same-page updates. Light/dark and mobile layouts preserve readable wrapping. Reduced-motion preferences disable nonessential transitions and animations.

Scan task history has a status filter and 50-row pagination. The selected status remains visible even when the last task in that status changes state; the resulting empty view explains the active filter. Displayed dates include the year and reuse locale formatters rather than constructing one for each row.

Only the newest concurrent workspace-state request may replace the view. Automatic polling skips an outstanding refresh. AD and safe-scan form drafts survive a rerender of the same page/workspace, including open form sections. They are transient DOM/process state, never browser storage, and are cleared on navigation; credentials are still cleared on assessment submission. Filter focus is restored after rendering. Analysis reuses the already computed port inventory, and the AD tab does not compute the unrelated network model.

### TCP stack fingerprinting

Linux packet-capture scans retain bounded metadata from validated SYN-ACK responses: observed TTL, IPv4 fragmentation flags, TCP window size, and supported TCP options. When enabled, CUMO combines these traits into a cautious OS-family estimate and preserves the supporting evidence. The estimate is labeled low confidence unless multiple replies agree; it describes a network stack and does not claim an exact OS version. Socket-mode scans do not collect raw packet traits and continue to rely on service evidence.
