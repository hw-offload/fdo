#!/usr/bin/env bash
# Gate 1: Verify core/ compiles cleanly as strict freestanding C99 with zero OS headers.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CC="${CC:-cc}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

# 1. Static check: zero <linux/*>, <sys/*>, <stdio.h>, <stdlib.h>, <string.h> in core/
if grep -rnE '#include\s*<(linux/|sys/|stdio\.h|stdlib\.h|string\.h|errno\.h)' "$ROOT/core/"; then
  echo "FAIL: forbidden OS or libc header found in core/" >&2
  exit 1
fi

# 2. Freestanding C99 compile check with -Wall -Wextra -Werror
COUNT=0
for src in "$ROOT"/core/src/common/*.c "$ROOT"/core/src/ucode_210/*.c "$ROOT"/core/src/ucode_106/*.c; do
  obj="$TMP/$(basename "$src" .c).o"
  "$CC" -std=c99 -ffreestanding -O2 -Wall -Wextra -Werror \
        -Wstrict-prototypes -Wmissing-prototypes \
        -I"$ROOT/core/include" -c "$src" -o "$obj"
  COUNT=$((COUNT + 1))
done

echo "PASS: test_freestanding_compile ($COUNT core/ C99 units compiled cleanly with -ffreestanding -Werror)"
