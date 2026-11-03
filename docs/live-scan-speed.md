# Live scan pacing

Normal scan details and the Web scan live view share a pacing panel. Two keyboard
accessible sliders change the per-task operation-start ceiling and concurrent work.
They apply while running or paused, without replacing the task or restarting workers.
Queued changes are persisted before the worker starts. Lowering concurrency lets
already-started work finish; it does not discard observations or abort valid responses.

The teal trace contains actual native operation-start counts for the last 60 seconds.
The measured number averages starts over up to five seconds. The amber dashed line is
the selected ceiling, never an assertion that the target is responding at that rate.
During Nuclei execution its own request counters supply the measured rate and last
60 samples instead. Sparse work, network delays and sequential protocol dependencies
can keep measured throughput below the ceiling. The chart labels the sample source.

## Runtime architecture

`scan_runtime::live::Controller` belongs to one task. A shared condition variable gates
operation starts by rate, current in-flight work and task status. Updating settings
wakes waiters immediately; permits release on every return path through RAII. Worker
contexts propagate the controller into scoped native threads. Nested HTTP/TCP transport
calls consume one operation permit, avoiding double charging and self-deadlock.

The TCP discovery pool grows or retires workers between operations when concurrency
changes. Whole-site static discovery fetches batches with the current concurrency;
responses remain accounted and consumed through the existing crawl inventory. Raw SYN
scans retain a permit until a correlated response or timeout, including periodic
reaping while waiting for a lower limit. Reset packets remain immediate during stop.
Individual renderer and protocol operations retain their own resource bounds. Sliders
are execution controls, not total-site page, request, depth or duration quotas.

Nuclei receives an ephemeral loopback HTTP control endpoint. Cumo discovers only a
listener owned by that child process, updates template/host concurrency through
`/api/concurrency`, and waits for HTTP 200 before marking concurrency applied. A paused process receives changes on resume.
The installed Nuclei v3.11.1 changes rate-limit options in that API but its running
request limiter deliberately keeps its original setting. A real 2 → 20 requests/s
experiment still produced roughly 2 requests/s. Cumo therefore fixes that engine's
request-rate ceiling at launch, disables its rate slider while Nuclei runs, and
rejects rate changes through the API; concurrency remains adjustable. Native scan
and native Web scan rate controls remain live. See the
[upstream rate limiter implementation](https://github.com/projectdiscovery/nuclei/blob/v3.11.1/pkg/protocols/protocols.go#L165).
A separate real Nuclei process changed concurrency 1 → 4 without restarting: the
controlled HTTP fixture observed peak concurrent requests 1 → 4 and 15 → 57 requests
in successive three-second windows, with the startup rate ceiling kept at 100.

The process ID, task ID and previous findings are retained. Control errors remain
visible; an unacknowledged update is not reported as applied. This integration was
implemented against the installed Nuclei API; Linux process ownership discovery uses
`/proc`. Other operating systems have not been validated.

## API and consistency

`POST /api/tasks/{id}/speed` accepts exactly:

```json
{"operations_per_second":20,"concurrency":4}
```

It is subject to the existing local API token and origin checks. Only queued, running
and paused tasks accept updates. The server validates engine and enforced policy
limits, persists the tuning transactionally, and then notifies the live controller.
A failed save leaves both durable configuration and runtime tuning unchanged.
`GET /api/state` publishes `speed_limits`, saved `scan_tuning`, and ephemeral
`live_scan` measurements. Measurements are not imported as historical scan evidence.

General ceilings are 10000 operation starts/second and 1024 concurrent operations;
Web scan concurrency is at most 64. Tasks using Nuclei cap at 500/50, read-only profiles
at 100/16, with any stricter enforced policy taking precedence. These are execution
resource limits, independent of whole-site discovery coverage. The same function
supplies UI limits, startup clamping and update validation.

The UI serializes changes per task and coalesces newer selections during an in-flight
save. Dragging applies after a short debounce; keyboard changes apply on change.
Polling updates measurements without replacing the focused slider. Backend errors
restore the accepted values and remain visible.

## Verification

Behavioral tests cover concurrency increases, reductions with existing work, native rate
increases waking waiters, pause/stop, nested transports, raw-probe permit reaping,
Nuclei ownership and acknowledgement, API validation, persistence rollback, and
preserving task identity/progress. `tests/live_scan_speed_browser.cjs` exercises both
live screens, keyboard input, concurrency reduction, polling focus and responsive
widths, and rejects accidental stop/restart/create calls during speed changes.
