# Report packs

Cumo renders self-contained HTML report packs from the existing workspace
store. Packs add no data collection, perform no network access and read no
clock, so two renders of the same workspace are byte-identical.

The original `GET /api/report.html` and `GET /api/report.pdf` routes and their
`technical`, `executive` and `remediation` templates are unchanged. The packs
below are additive and use separate routes.

## Routes

| Route | Content |
| --- | --- |
| `GET /api/report/executive` | Executive pack for all tasks |
| `GET /api/report/developer` | Developer pack for all tasks |
| `GET /api/report/compliance` | Compliance mapping pack for all tasks |
| `GET /api/report/{scope}/{task_id}` | The same pack restricted to one task |
| `GET /api/report/executive/{task_id}?baseline={task_id}` | Executive pack with a trend |

`{scope}` is one of `executive`, `developer` or `compliance`. Any other value
returns `Unknown report scope`. Unknown task identifiers return `Task not
found`, and baseline identifiers return `Baseline task not found`. These routes
are read-only: they do not start scans and do not mutate the workspace.

The API returns JSON with the rendered document:

```json
{
  "scope": "developer",
  "content_type": "text/html; charset=utf-8",
  "document": "<!doctype html>...",
  "read_only": true
}
```

## Executive pack

- Risk summary by severity, finding family (`finding_type`) and task.
- Verified versus unconfirmed counts. A finding counts as verified only when
  its recorded confidence starts with `verified_`; every other evidence class
  is presented as an unconfirmed observation.
- Coverage: task completion, discovery records, open services and whether
  vulnerability assessment ran.
- Limitations, including that silence is unknown rather than closed.
- Trend against an optional baseline task, delegated to the existing
  `comparison::compare` implementation. Missing observations are reported as
  removals only when the two tasks declare the same scope. When the comparison
  cannot run (for example, an incomplete task), the reason is rendered instead
  of a trend.
- No per-finding payloads, titles, evidence or recommendations.

## Developer pack

Per finding, the pack records:

- task name and identifier, endpoint (`host:port`) and the first HTTP(S)
  location present in the evidence, when there is one;
- severity, status, finding family, rule identifier, CVE, CVSS, EPSS and CISA
  KEV state;
- verification state and the bounded recheck history (timestamp, action,
  status and recorded summary);
- remediation guidance;
- CWE identifiers extracted from the finding's `cwe.mitre.org` references.

Evidence bodies are not reproduced. The pack shows a SHA-256 hash of the
retained evidence instead. A dedicated "Unassessed and inconclusive" section
lists incomplete tasks, task errors, disabled assessment and findings whose
evidence class is an observation rather than an independently confirmed issue.

## Compliance mapping pack

This pack is a mapping aid. It is not a certification or audit result, and it
carries that banner prominently.

Mappings are generated only from metadata already present on the finding:

- CWE identifiers come from `https://cwe.mitre.org/data/definitions/<id>.html`
  entries in finding references.
- OWASP Top 10 (2021) and WSTG family labels are derived from a fixed table for
  the CWEs this codebase records. CWEs outside the table remain unmapped.
- PCI DSS and ISO 27001 controls are not generated. The finding and rule
  metadata does not carry control identifiers, and inferring them would create
  unsupported compliance claims.

The pack shows a per-finding mapping table and an aggregate mapping coverage
table by finding family. Every mapping column is labelled as an aid.

## Escaping and secret hygiene

All operator-controlled and evidence-derived text is HTML-escaped with the
existing report helper. Pack renderers never read password lists, credential
matches or other secret-bearing fields, and evidence bodies are reduced to
hashes. Tests assert that hostile titles and recheck summaries are escaped and
that password and token markers do not appear in any pack.

## Determinism

Pack covers do not embed the generation time. Aggregates use ordered maps, and
findings follow the task order in the workspace. The same workspace therefore
renders the same bytes on every run.
