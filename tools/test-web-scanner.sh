#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Run the complete web-engine suite with local fixtures and no external network.
set -eu
cd "$(dirname "$0")/.."
for prerequisite in cargo node openssl unshare ip setpriv sysctl; do
    command -v "$prerequisite" >/dev/null 2>&1 || {
        echo "Missing test prerequisite: $prerequisite" >&2
        exit 1
    }
done
if [ -n "${CUMO_CHROMIUM:-}" ]; then
    [ -x "$CUMO_CHROMIUM" ] || { echo 'CUMO_CHROMIUM must name an executable.' >&2; exit 1; }
else
    cumo_browser_found=false
    for cumo_browser in chromium chromium-browser google-chrome google-chrome-stable; do
        if command -v "$cumo_browser" >/dev/null 2>&1; then
            cumo_browser_found=true
            break
        fi
    done
    if [ "$cumo_browser_found" = false ]; then
        echo 'Install Chromium or set CUMO_CHROMIUM to its executable.' >&2
        exit 1
    fi
fi
if [ ! -d tests/fixtures/web-browser/node_modules/esbuild ]; then
    echo 'Run npm ci --prefix tests/fixtures/web-browser --ignore-scripts first.' >&2
    exit 1
fi
cargo build --offline --bin cumo-dev
# Mapping the current user preserves Chromium's sandbox; capabilities are needed
# only to bring up loopback inside this disposable network namespace. Drop
# inherited and ambient capabilities before tests so permission checks stay real.
exec unshare --user --map-current-user --keep-caps --net sh -c '
    set -eu
    ip link set lo up
    sysctl -q -w net.ipv4.ip_unprivileged_port_start=0
    exec setpriv --inh-caps=-all --ambient-caps=-all --bounding-set=-all cargo test --offline --bin cumo web_scanner:: -- --test-threads=1 "$@"
' sh "$@"
