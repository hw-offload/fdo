#!/usr/bin/env bash
# run-cocci.sh — Read-only Coccinelle silicon invariant checker for core/ and linux/kmod/.
# Never modifies source files; fails non-zero if any rule reports a violation
# or if a rule fails its built-in negative self-test.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

if ! command -v spatch >/dev/null 2>&1; then
    if [[ "${COCCI_REQUIRED:-0}" == "1" ]]; then
        echo "ERROR: spatch (coccinelle) is required but not installed" >&2
        exit 1
    fi
    echo "SKIP: cocci-check (spatch not installed locally; enforced in CI)"
    exit 0
fi

FAIL=0
run_rule_target() {
    local rule="$1"
    local target="$2"
    local out rc=0

    if [[ -d "$target" ]]; then
        out="$(spatch --very-quiet --no-includes --include-headers \
            -D report --sp-file "$SCRIPT_DIR/$rule" --dir "$target")" || rc=$?
    else
        out="$(spatch --very-quiet --no-includes --include-headers \
            -D report --sp-file "$SCRIPT_DIR/$rule" "$target")" || rc=$?
    fi

    if [[ "$rc" -ne 0 ]]; then
        echo "=== Coccinelle execution error in $rule on $target (rc=$rc) ===" >&2
        echo "$out" >&2
        FAIL=1
    elif [[ -n "$out" ]]; then
        echo "=== Coccinelle violation in $rule on $target ===" >&2
        echo "$out" >&2
        FAIL=1
    else
        echo "PASS: cocci $rule ($target)"
    fi
}

self_test_rule() {
    local rule="$1"
    local snippet="$2"
    local tmp out rc=0

    tmp="$(mktemp --suffix=.c)"
    printf '%s\n' "$snippet" > "$tmp"
    out="$(spatch --very-quiet --no-includes \
        -D report --sp-file "$SCRIPT_DIR/$rule" "$tmp")" || rc=$?
    rm -f "$tmp"

    if [[ "$rc" -ne 0 || -z "$out" ]]; then
        echo "=== Coccinelle self-test FAILED for $rule (rc=$rc, expected a detection) ===" >&2
        echo "$out" >&2
        FAIL=1
    else
        echo "PASS: cocci self-test $rule"
    fi
}

# Negative self-tests: prove each rule actually catches its target bug class.
self_test_rule fdo-dma32.cocci \
    'void *f(void *d, int *a) { return dma_alloc_coherent(d, 64, a, GFP_KERNEL); }'
self_test_rule fdo-iomem-no-raw-memops.cocci \
    'void f(struct x *c, void *s) { memcpy(c->muram_base, s, 16); }'
self_test_rule fdo-lock-balance.cocci \
    'int f(void *l) { unsigned long fl; spin_lock_irqsave(l, fl); return -1; }'
self_test_rule fdo-le-mmio.cocci \
    'int f(void *p) { return ioread32(p); }'

# Live repository scans.
run_rule_target fdo-dma32.cocci "$REPO_ROOT/linux/kmod"
run_rule_target fdo-iomem-no-raw-memops.cocci "$REPO_ROOT/linux/kmod"
run_rule_target fdo-le-mmio.cocci "$REPO_ROOT/linux/kmod"
run_rule_target fdo-lock-balance.cocci "$REPO_ROOT/core/src"
run_rule_target fdo-lock-balance.cocci "$REPO_ROOT/linux/kmod"

[[ "$FAIL" -eq 0 ]]
