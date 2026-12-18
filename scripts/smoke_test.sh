#!/usr/bin/env bash
# Standalone build + unit test + self-hygiene smoke verification for bssan.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-${ROOT}/build/dev/bssan}"

if [[ ! -x "${BIN}" ]]; then
    echo "error: binary not found or not executable: ${BIN}" >&2
    exit 2
fi

echo "==> Checking version provenance"
"${BIN}" version

echo "==> Running self header hygiene audit (bssan scan include)"
"${BIN}" scan "${ROOT}/include" --no-color >/dev/null

echo "==> Checking help & guide"
"${BIN}" --help >/dev/null
"${BIN}" guide >/dev/null

echo "ALL SMOKE CHECKS PASSED (${BIN})"
