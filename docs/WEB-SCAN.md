# Web scan launcher v2 and web report template

This document describes the dedicated web scan launcher payload builder and the
dedicated web report template. Both are read-only: the launcher builds a task
body, and the report renders an existing task.

## Payload builder

`POST /api/web-scan/prepare` accepts:

```json
{
  "name": "Quarter close",
  "targets": ["example.com", "https://app.example/x", "192.0.2.10"],
  "scheme": "auto|http|https",
  "port": 443,
  "nuclei": false,
  "profile": "full"
}
```

At least one of `targets` or `target` is required. `targets` is the v2 form and
takes 1 to 1000 entries; `target` is the single-target compatibility form.
Supplying both is an error. `scheme` defaults to `auto`, `nuclei` defaults to
`false`, `profile` defaults to `full`, and `name` defaults to
`Web scan · <first host>`.

The builder has **no operator limits**: page, request, depth, body-byte and
time budgets are not part of the request. Unknown fields, including the old
`limits` object, are rejected so an outdated client gets a clear error rather
than a silently ignored budget. New launcher requests set `full_site: true`:
aggregate page, request, depth, elapsed-time and byte quotas do not stop whole-site
discovery. Legacy numeric fields remain serialized for older clients and explicit
bounded checkpoint continuations; they do not constrain whole-site runs. Per-response,
renderer memory/CPU and transport timeouts remain resource protections. See
[live speed controls](live-scan-speed.md) for execution rate and concurrency.

The endpoint performs no network I/O, no DNS resolution, no task creation and no
workspace mutation. It takes one short read lock to snapshot the assurance policy and
applies the same policy gate as enqueue, so an enforced scope rejects an out-of-scope
target or Nuclei request at preview time instead of only on start. Its response is:

```json
{
  "request": {
    "name": "...",
    "targets": "example.com\nhttps://app.example:443/x\n192.0.2.10",
    "ports": "80,443",
    "assessments": true,
    "nuclei": false,
    "advanced": {}
  },
  "effective": {
    "targets": ["example.com", "https://app.example:443/x", "192.0.2.10"],
    "ports": "80,443",
    "scheme": "mixed",
    "profile": "full",
    "families": ["reflection", "markup", "sql", "..."],
    "crawl": {"paths": true},
    "nuclei": false
  },
  "warnings": ["..."]
}
```

`request` is the exact JSON body accepted by `POST /api/tasks`. The builder runs
the same scope and limit validation as that route before returning, so a request
that would be rejected at enqueue time is rejected here instead. The request
body is limited to 3 MiB, which accommodates 1,000 targets of up to 2,048 bytes.

### Target rules

Accepted forms, applied independently to every target:

- bare IPv4 or IPv6 address, for example `192.0.2.10` or `2001:db8::1`;
- a domain, optionally with a path, for example `example.com` or
  `example.com/app`;
- a full `http` or `https` URL, for example `https://example.com/app`.

Each target is normalised before it is used:

- the host is lowercased and IPv6 addresses use the canonical text form;
- the path always starts with `/`;
- percent-encoded paths are rejected because the native crawler only accepts
  literal ASCII paths; enter the decoded path instead;
- empty path segments (`//`) and `..` segments are rejected;
- the path is limited to 1024 bytes and the whole target to 2048 bytes.

Targets must be unique after normalisation. `example.com` and `EXAMPLE.COM`
collide, and so do a bare host and an equivalent explicit URL
(`example.com` and `http://example.com`) because they identify the same
scheme, host, port and path. A duplicate is an error naming the normalised
target.

Rejected as ambiguous or unsafe:

- an empty target list or an empty target;
- more than 1000 targets;
- control characters, whitespace or backslashes;
- userinfo in a URL (`https://user:password@example.com/`);
- fragments (`https://example.com/#section`);
- wildcard hosts (`*.example.com`);
- any scheme other than `http` or `https`;
- a bare host with a port (`example.com:8080`) - use a URL instead;
- a bare host with a query and no path;
- an IP address combined with a path - use an http(s) URL;
- IP ranges (`192.0.2.1-192.0.2.250`); the launcher scans one explicit host per
  entry and never expands a range behind the 1000-target limit.

### Scheme and port precedence

Scheme and port are resolved per target:

- `scheme: "auto"` follows an explicit URL scheme. For a bare host (IP or
  domain) an explicit `port` of 443 selects `https`; every other bare-host case
  resolves to `http`.
- An explicit `scheme` that conflicts with a target URL scheme is an error. The
  error names the target, and the request never silently rewrites the
  operator's scheme.
- When the operator supplies an explicit `scheme` or `port`, the derived target
  is a scheme-qualified URL such as `https://example.com:443/`, so discovery
  probes only that protocol. A bare host is kept only for `auto` with no port;
  in that case discovery probes both HTTP and HTTPS on the selected port.
- An explicit URL port is used when the URL states one. If the explicit `port`
  field disagrees with it, the request is rejected as a conflict naming the
  target.
- An explicit `port` (1..65535) applies to every target that does not state its
  own port and wins over the scheme default.
- When no port is supplied, the port is 80 for `http` and 443 for `https`.

The task `ports` value is the **union** of the per-target effective ports, for
example `80,443` for a scan that mixes a bare host and an HTTPS URL. Discovery
probes every listed port on a bare host; a target whose URL states a port is
scanned on that port only. `effective.scheme` is the single resolved scheme when
all targets agree, otherwise `mixed`, and a warning states this.

### Name

`name` is optional. It is trimmed, must contain 1 to 120 characters, must not
contain control characters, and must be at most 120 bytes so the enqueue path
accepts it unchanged. When it is omitted the name is `Web scan · <first host>`
truncated to 120 characters.

### Profiles

`profile` selects a policy preset over the first-party Cumo web families. Every
preset sets `enabled = true`, disables every family it does not select, and
raises each selected family's insertion-point cap to the engine maximum (8 for
reflection, 4 for every other family) so a preset does not silently cap at the
conservative default of 2.

| Profile | Enabled families |
| --- | --- |
| `full` | reflection, markup, sql, sql_diff, traversal, template, nosql, ssrf, xss_execution, command, ldap, xpath, crlf |
| `discovery` | none - crawl and bounded path discovery only |
| `headers` | none - passive cookie/header policy checks run during discovery (`effective.families` carries the `passive_policy` marker) |
| `xss` | reflection, markup |
| `sqli` | sql, sql_diff |
| `sql_diff` | sql_diff |
| `sql_timing` | sql_timing (slow, opt-in) |
| `traversal` | traversal |
| `template` | template |
| `nosql` | nosql |
| `ssrf` | ssrf |
| `xss_execution` | xss_execution |
| `command` | command |
| `ldap` | ldap |
| `xpath` | xpath |
| `crlf` | crlf |

`full` deliberately does not enable `sql_timing_checks` (slow, opt-in) and does
not enable the fixture-only `stored_xss_checks` or `xxe_checks` families, which
require operator-declared fixtures. An unknown profile is an error that lists
the valid profiles.

### Internal safety ceilings

Limits are not operator inputs, but the engine, report and checkpoint
validation still enforce hard ceilings. A report that reaches one is explicitly
`limited`; no completeness claim is made.

| Setting | Ceiling |
| --- | --- |
| pages | 10,000 |
| requests | 200,000 |
| depth | 32 |
| body budget | 1 GiB |
| elapsed time | 86,400 seconds (24 h) per origin |

Normal scans keep their existing smaller defaults (`8` pages, `12` requests,
depth `2`, 256 KiB, 10 seconds); only the launcher sets the ceilings. A value
larger than a ceiling is a clear validation error and is never silently coerced.

### Engine-only scope

The derived request is built from the advanced option defaults and enables only
the native web engine:

- `advanced.web_scanner.enabled = true`;
- `advanced.web_scanner.max_pages`, `max_requests`, `max_depth`, `max_bytes`
  and `max_seconds` carry the internal ceilings above;
- the selected profile sets the detection family flags and their caps;
- `advanced.web_scanner.sessions` is an explicit empty list;
- every other advanced option keeps its default value and no additional feature
  flag is enabled.

TCP discovery and the default discovery options remain enabled because the web
engine cannot run without them.

### Discovery precedes the web engine

The web engine does not scan a host on its own. Port discovery and endpoint
identification run first, and the engine only assesses an HTTP(S) service that
discovery observed. Inside the engine, the crawl loop is exhausted before any
`verify_*` detection family starts: detection reads the crawl inventory, and no
family begins while the frontier still holds pages. The engine drains the
frontier, records the remaining queue as a checkpoint instead of starting a
probe, and only then runs the selected detection families in a fixed order.
Directory discovery is seeded under the selected subtree. A seed that names a
single file (for example `/app/index.php`) skips directory discovery, so Cumo
does not probe `/app/index.php/admin` and does not treat the result as a page.
The restricted subtree for such a seed is its containing directory, because a
scope equal to the file itself would reject the page's own sibling links.

The response warnings state the engine-only scope, the port union, the profile
meaning, the crawl-before-detection order, whether a URL path restricts
discovery to a subtree, and that Nuclei results are template observations. A
launcher response therefore does not claim that a URL is reachable.

### Nuclei optionality

`nuclei: true` records the operator choice on the task. Nuclei findings remain
tagged separately as `nuclei_template_match` (or `nuclei-` rules) and are
template matches from the installed templates, not confirmed exploitability.
`nuclei: false` leaves only the first-party Cumo web checks.

## Web report template

`GET /api/report.html?...&template=web` and `GET /api/report.pdf?...&template=web`
render the dedicated web report for the selected tasks (all tasks when `tasks`
is omitted).

The report contains:

1. target and scope per task, plus the effective native web engine configuration
   stored on the task. Authorization/BFLA markers, stored-XSS fixture values and
   session references are transient inputs: only their entry counts are rendered;
2. discovery coverage: checked and total units, phase, status, observed HTTP
   endpoints, retained responses (discovery and engine/session contexts),
   authenticated responses, findings by source, and explicit warnings when the
   task is partial or incomplete;
3. discovered HTTP pages and surfaces, including pages retained by role/session
   engine contexts, with per-family check rows derived from recorded findings;
4. a findings table with an explicit **Source** column: `Cumo` for first-party
   web findings and `Nuclei` for `nuclei_template_match` (or `nuclei-` rules),
   alongside severity, endpoint, title, verification/confidence, the SHA-256 of
   the retained evidence, the bounded recheck summary and remediation.

All values are HTML-escaped. Response bodies, request headers, cookies, passwords
and tokens are never included; evidence is represented by a hash and a bounded
summary. Operator-declared comparison markers, stored-XSS form values and
session references are omitted from the engine configuration block and the
technical template's advanced-options block. Row counts are bounded (200
endpoints, 400 family rows, 500 findings) and the document states when it
truncated.

The web template never reads a clock, so two renders over an unchanged workspace
are byte-identical. The `technical`, `executive` and `remediation` templates are
unchanged.

## Limitations

- Tests exercise payload construction, validation, bounds and report rendering.
  They do not start a live multi-target scan and make no network requests,
  except the loopback fixture that asserts crawl-before-detection ordering.
- The report reflects what discovery and the bounded engine observed. A missing
  endpoint or finding is not proof of absence.
- The safety ceilings are still ceilings: a scan that reaches one is reported as
  `limited`, and the absence of a remaining frontier is not a coverage claim.
- Directory/path discovery is the engine's bounded crawl of advertised links,
  forms and metadata; it is not a wordlist brute force.
- No parity with third-party scanners is claimed. Nuclei rows are template
  observations, and Cumo findings are bounded first-party checks.


## Whole-site discovery and live controls

The launcher now presents targets and Start first. Scheme, port, optional name,
profile, Nuclei and the read-only request preview are inside Advanced options.
Preparation remains an internal read-only step; Start enqueues immediately without
requiring an operator preview round trip.

Whole-site mode starts at both the origin root and any supplied deep path, follows
reachable same-origin links and sitemaps, and retains distinct discovered routes
rather than sampling template/query variants. Encoded canonical paths and large HTML
with inline SVG no longer hide the remaining document. The isolated browser renders
the static frontier and follows discovered client links beyond legacy state limits.
A renderer which cannot advance the frontier reports remaining work as unassessed,
rather than recycling forever. Authentication, mutation guards, origin scope and
explicit fixture requirements still apply; unreachable or unauthorized functionality
cannot be claimed as assessed.

External HTTP(S) links produce passive target suggestions with source and origin.
Subdomains and other linked origins are never automatically added to scan scope.
Selecting a suggestion fills a new draft; the operator starts its separate scan.

Running and paused tasks expose the same live pacing panel in task details and Web
scan. Measured speed, selected ceiling, concurrency and in-flight work are distinct.
Pause, resume, stop and explicit restart remain separate lifecycle operations; speed
changes never invoke those operations or discard findings.
