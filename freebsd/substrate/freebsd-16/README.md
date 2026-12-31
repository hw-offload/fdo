# FreeBSD 16 (`main`) Non-NCSW DPAA1 Substrate — Path A (Recommended)

Targets Justin Hibbits' BSD-licensed non-NCSW `sys/dev/dpaa` rewrite on FreeBSD `main` (`fman_keygen.c`, `vmem(9)` `fman_muram.c`, `qman_fq_create()` Context A/B).

Required substrate patches for Phase 5:
1. Export `fdo_get_substrate_info()` (`FDO_DPAA1_SUBSTRATE_MAGIC`) + CCSR/MURAM bus handles and `vmem(9)` 64 KiB PCD arena.
2. Enforce 256B RX buffer alignment (`fmbm_rebm = 0x01000000`), uniform `M_LEADINGSPACE` prefix headroom, and `LFQ_HW` on WQ6 with shared frame-mode CGR + `dtsec_stop` BMan drain barrier.
3. Add optional boot-time volatile IRAM override via `firmware_get(9)` (`hw.fman.ucode_override`) with U-Boot `crc32_no_comp` validation accepting `0x0413` and `0x0416`.
4. Add in-kernel `pf` one-shot READY/DELETE state callbacks + `if_bridge` / `ng_pppoe` hooks.
