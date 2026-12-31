#!/usr/bin/env bash
# run-cocci.sh — Read-only Coccinelle silicon invariant checker for core/ and linux/kmod/.
# Never modifies source files; fails non-zero if any rule reports a violation.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if ! command -v spatch >/dev/null 2>&1; then
    if [ "${COCCI_REQUIRED:-0}" = "1" ]; then
        echo "ERROR: spatch (coccinelle) is required but not installed" >&2
        exit 1
    fi
    echo "SKIP: cocci-check (spatch not installed locally; enforced in CI)"
    exit 0
fi

FAIL=0
run_rule() {
    local rule="$1"
    shift
    local out rc=0
    out="$(spatch --very-quiet --no-includes --include-headers \
        -D report --sp-file "$SCRIPT_DIR/$rule" "$@")" || rc=$?
    if [ "$rc" -ne 0 ]; then
        echo "=== Coccinelle execution error in $rule (rc=$rc) ===" >&2
        echo "$out" >&2
        FAIL=1
    elif [ -n "$out" ]; then
        echo "=== Coccinelle violation in $rule ===" >&2
        echo "$out" >&2
        FAIL=1
    else
        echo "PASS: cocci $rule"
    fi
}

run_rule fdo-dma32.cocci "$REPO_ROOT/linux/kmod"
run_rule fdo-iomem-no-raw-memops.cocci "$REPO_ROOT/linux/kmod"
run_rule fdo-lock-balance.cocci "$REPO_ROOT/core/src" "$REPO_ROOT/linux/kmod/fdo_linux_hal.c"

[ "$FAIL" -eq 0 ]
