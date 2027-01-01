# Licensing and Provenance (Gate 0 Status)

This repository was extracted from `hw-offload/vyos-ls1046a-build` (see `SYNC_BASELINE`).
All extracted files preserve their original SPDX license identifiers verbatim.

## Current Per-Directory License Posture

| Directory | Current License | Gate 0 Dual-License Status |
|---|---|---|
| `core/` (newly authored freestanding C99 contracts & implementations) | `GPL-2.0-only` (default until Gate 0 copyright-holder sign-off) | Pending Gate 0 review for `BSD-3-Clause OR GPL-2.0-only` or `BSD-2-Clause OR GPL-2.0-only` |
| `linux/kmod/` (extracted from `kernel/fdo/oot-modules/fdo/`) | `GPL-2.0` / `GPL-2.0-only` | Linux kernel glue remains `GPL-2.0-only` |
| `linux/substrate/` (extracted post-fixup DPAA1/FMan/QMan/CAAM diffs) | Inherits upstream target file licenses (`GPL-2.0`, `GPL-2.0-only OR BSD-3-Clause`, `BSD-3-Clause OR GPL-2.0-or-later`) | Preserve upstream file SPDX headers verbatim |
| `uapi/fdo.yaml`, `uapi/include/uapi/linux/fdo/fdo.h` | `GPL-2.0` (preserved verbatim) | Pending Gate 0 review for `Linux-syscall-note` / dual license |
| `freebsd/` | `BSD-2-Clause` (new FreeBSD glue) | Note: linking against `core/` on FreeBSD as an out-of-tree GPL module is permitted prior to Gate 0; BSD-only distribution or FreeBSD upstreaming requires Gate 0 sign-off on `core/` |
| `tools/` | `fdo-ipfix-exporter.py`: `GPL-2.0`; `fdo-check`, `pcd-snapshot`: `GPL-2.0-or-later`; `fdo-ctl`: `GPL-2.0-only`; `fdo-check/frontier_capability.py`: `GPL-2.0` (copied byte-identical from `vyos-ls1046a-build` `data/vyos-1x-files/python/vyos/frontier_capability.py`, same author; `scripts/check-channel-drift.py` keeps it identical) | Pending Gate 0 review for dual BSD/GPL on `fdo-ctl` |
| `docs/` | `GPL-2.0-or-later` | Clean-room technical documentation only |

## Hard Exclusions

- **No binary microcode blobs** (`106.4.18`, `108.4.9`, `210.10.1` QEF files) are stored in this repository.
- **No `decomp/` disassembly listings** or restricted vendor derived outputs are imported from `vyos-ls1046a-build`.
- **No lab addresses, private keys, or secrets** are stored in this repository.

## Gate 0 Checklist (Required Before Relicensing Existing Files)

1. Confirm sole copyright ownership or explicit contributor relicensing consent for every file migrating to a dual `BSD-*-Clause OR GPL-2.0-only` grant.
2. Confirm provenance cleanliness (no GPL-only Linux kernel or vendor ASK code copied into dual-licensed `core/` files).
3. Record the approved SPDX expression for `core/`, `uapi/` (including `Linux-syscall-note`), and `tools/fdo-ctl/`.
