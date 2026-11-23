#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Thin wrapper: the sweep logic lives in variant_sweep.py so that test-module
# detection does not depend on brittle grep windows.
set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
exec python3 "$ROOT/scripts/audit/variant_sweep.py" "$@"
