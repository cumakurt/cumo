# Running the complete Web scanner test suite

The Web scanner tests, including browser execution, login/refresh workflows,
stored XSS and HTTPS fixtures, are enabled by default. Missing prerequisites cause
explicit failures; tests are not silently skipped.

On Linux install Rust/Cargo, Node.js/npm, Chromium, Python 3, OpenSSL, util-linux
(`unshare`, `setpriv`), procps (`sysctl`) and iproute2 (`ip`). Install the pinned test-only JavaScript dependencies:

```sh
npm ci --prefix tests/fixtures/web-browser --ignore-scripts
./tools/test-web-scanner.sh
```

The script uses a disposable user/network namespace with only loopback enabled.
It permits unprivileged fixture ports inside that namespace, then drops inherited,
ambient and bounding capabilities before executing tests. Filesystem permission
failures therefore remain testable. It preserves the current UID and Chromium's
sandbox; it does not change the host's
routes or firewall and does not allow fixture traffic to reach external networks.
The kernel must allow unprivileged user/network namespaces. Tests run sequentially
to avoid competing Chromium instances distorting timing and resource-budget tests.
Additional libtest arguments can be supplied, for example `--nocapture`.

Framework tests build their real React, Vue and Angular bundles once per test
process in `target/web-browser-fixtures`. Node is only a test fixture builder;
Cumo's runtime does not depend on it. An existing bundle directory may instead
be supplied using `CUMO_WEB_FRAMEWORK_FIXTURES`; it must contain all three bundles.
`CUMO_CHROMIUM` remains supported by the browser implementation.

On a host with working loopback connectivity, direct Cargo invocation also works:

```sh
cargo test --offline web_scanner:: -- --test-threads=1
```

On the reviewed workstation the original network namespace accepts client writes
but returns EOF without delivering connections to a loopback listener. This was
reproduced independently with Python and traced with strace. In a fresh namespace
the same Python exchange and the crawl-before-detection test succeed. The original
186 failures therefore share an environment cause; weakening assertions or changing
production HTTP handling would conceal the problem.

## Verified result — 2026-11-02

`./tools/test-web-scanner.sh` completed in 235.21 seconds:

```text
test result: ok. 526 passed; 0 failed; 0 ignored; 0 measured; 2241 filtered out
```

The 2241 filtered tests belong to other modules; they were outside this Web scanner
run, not ignored Web scanner tests. All 56 formerly ignored Web scanner tests ran,
including pinned HTTPS, real framework discovery, role sessions, browser refresh,
execution-backed XSS and stored-XSS restoration. No assertions were weakened and no
production transport fallback or browser security bypass was introduced.

`cargo fmt --check`, `cargo clippy --offline --bin cumo --tests -- -D warnings`,
`shellcheck tools/test-web-scanner.sh`, `sh -n tools/test-web-scanner.sh` and
`git diff --check` also passed. The test log is retained in
`target/native-validation/web-scanner/all.log` (generated, not versioned).


## Follow-up validation with live pacing and whole-site mode

The complete application suite ran with loopback enabled, namespace-local
`net.ipv4.ip_unprivileged_port_start=0`, and all test process capabilities dropped:
**2704 passed, 0 failed, 82 ignored**, 319.24 seconds. The 82 ignored tests are outside
the 56 previously activated Web scanner tests. They include explicit AD/LDAP/NVD lab
inputs and additional system-service/browser integration prerequisites. This result
does not claim those 82 tests executed.

Two subsequent regressions passed separately: whole-site browser execution beyond
legacy page/request/depth/time/state limits, and link extraction after large inline
SVG with 200 anchors. The browser case exposed and corrected a remaining bounded
depth check and a renderer retry loop without frontier progress. The full suite result
above predates those two additions; it is not presented as a new single 2706-test run.

A real running application scanned a controlled 241-page HTTP site. On the same task,
live ceilings changed 5 → 40 → 2 → 20 operations/second and concurrency 1 → 8 → 1 → 4,
including pause and resume. All 241 pages were persisted. A separate browser test
verified both controls, keyboard access, polling focus, rejected-update rollback and
three viewport widths; no speed change called stop, restart or task creation.
