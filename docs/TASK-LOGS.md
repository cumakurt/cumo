# Live scan logs

Open **Scan tasks → Live logs** beside any task. The monitor polls every two seconds
and stays open as background tasks progress or finish. The existing task-details
log button opens the same monitor. English and Turkish labels are available.

The monitor shows task state, current phase, probe coverage, assets, findings and
Nuclei request/match/template/error counters. Operational events cover task lifecycle,
target resolution, discovery and fallback, service analysis, credential-audit summaries,
web capture and Nuclei. Five-second throttled progress checkpoints supplement stage
events; raw packet transcripts, response bodies and credential values are not logged.

Use the text filter to search retained messages, turn off **Follow latest** to keep
scroll position, or use **Pause live updates** to freeze the monitor while the scan
continues. **Download task log** exports all currently retained entries, independently
of the text filter. Closing the monitor does not stop the task. Monitoring resumes
when the browser tab becomes visible again, using its last received cursor.

The sidebar Scan tasks badge counts tasks whose status is `running`, across the
whole workspace. Queued, paused and finished tasks do not count. Zero hides the badge.
The count also updates while the Settings form stays open.

## Storage and API

Per-task chronological histories are stored in `workspace.json` under `task_logs`,
separately from the existing 300-entry general activity feed. Each task retains the
last 1,000 entries. The monitor reports the number of older discarded entries rather
than presenting the retained window as a complete transcript. Histories persist with
workspace snapshots. On upgrade, existing tasks recover only matching entries still
available in the old general activity feed. Missing earlier history cannot be recovered.

`GET /api/tasks/{id}/logs?after=N&generation=G` returns new sequence-numbered entries
and a compact task summary. A generation mismatch, rerun or expired cursor returns
`reset: true` with the retained window. Unknown tasks and invalid queries are errors.
Rerun clears that task's previous history and increments its generation; deletion
removes it. The routine `/api/state` response does not carry these histories. Task
JSON backup imports/exports do not include histories; use the monitor's log download.

## Validation

Two Rust tests cover exact task identity, retention, incremental reads, stale cursor
reset, persistence, rerun and deletion. UI contracts cover the running badge, direct
entry point, escaped content, incremental updates, scroll preservation, filtering,
monitor pause and English/Turkish labels. `tests/task_log_cli_smoke.py` checks the
compiled stdio API without starting network workers.
