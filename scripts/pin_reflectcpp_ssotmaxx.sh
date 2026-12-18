#!/usr/bin/env bash
# Check or refresh reflect-cpp.pin to the latest published
# clockblocker/reflect-cpp `ssotmaxx` branch tip.
#
# Usage:
#   ./scripts/pin_reflectcpp_ssotmaxx.sh [--check | --update]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PIN_FILE="${SCRIPT_DIR}/../reflect-cpp.pin"
REPO_URL="https://github.com/clockblocker/reflect-cpp.git"
BRANCH="ssotmaxx"

MODE="${1:---check}"

CURRENT_SHA="$(grep '^BSSAN_REFLECTCPP_PINNED_SHA=' "${PIN_FILE}" | cut -d= -f2)"
REMOTE_LINE="$(git ls-remote "${REPO_URL}" "refs/heads/${BRANCH}")"
LATEST_SHA="$(printf '%s\n' "${REMOTE_LINE}" | awk '{print $1}')"

if [[ -z "${LATEST_SHA}" ]]; then
    echo "error: failed to resolve ${REPO_URL} refs/heads/${BRANCH}" >&2
    exit 2
fi

echo "Current pin (${PIN_FILE}): ${CURRENT_SHA}"
echo "Latest origin/${BRANCH}:   ${LATEST_SHA}"

if [[ "${MODE}" == "--update" ]]; then
    cat > "${PIN_FILE}" <<EOF
# Pinned clockblocker/reflect-cpp ssotmaxx (PR #375) dependency.
# Do NOT point to main, a release tag, or a system package.
# Refresh via scripts/pin_reflectcpp_ssotmaxx.sh when origin/ssotmaxx advances.
BSSAN_REFLECTCPP_GIT_URL=${REPO_URL}
BSSAN_REFLECTCPP_BRANCH=${BRANCH}
BSSAN_REFLECTCPP_PINNED_SHA=${LATEST_SHA}
EOF
    echo "Updated ${PIN_FILE} -> ${LATEST_SHA}"
elif [[ "${MODE}" == "--check" ]]; then
    if [[ "${CURRENT_SHA}" != "${LATEST_SHA}" ]]; then
        echo "NOTICE: pin differs from latest origin/${BRANCH}; run with --update to refresh." >&2
        exit 1
    fi
    echo "OK: pin matches latest origin/${BRANCH}."
else
    echo "usage: $0 [--check | --update]" >&2
    exit 2
fi
