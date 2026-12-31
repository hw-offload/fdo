# OPNsense 26.7 (FreeBSD 15.1-RELEASE-p4) Substrate — Path B (Transition)

Targets `SinceVIC20/opnsense-src` (`mono-gateway-dev`, FreeBSD 15.1) + `SinceVIC20/opnsense-deps` (`26.7.7_*`).

**Mandatory Dual-Ownership Guardrail:** `SinceVIC20/opnsense-src` ships NXP NCSW (`sys/contrib/ncsw/`) and `/dev/fman` (`fman_chardev.c`), which own FMan KeyGen, CC, and MURAM via `FM_PCD`. Before `fdo.ko` attaches on Path B:
1. Disable NCSW `FM_PCD` ownership and do not load `cdx.ko`, `fci.ko`, `cmm`, `dpa_app`, or `fmc`.
2. Export `fdo_get_substrate_info()` + dedicated 64 KiB MURAM arena and CCSR handles cleanly to `fdo_core`.
3. Reuse `pf_notify`'s in-kernel `pf` hook placement directly in `fdo_freebsd_pf.c` without `/dev/pfnotify` or `cmm`.
