# FreeBSD 16 (`main`) Non-NCSW DPAA1 Substrate — Path A (Recommended)

Targets Justin Hibbits' BSD-licensed non-NCSW `sys/dev/dpaa` rewrite on FreeBSD `main` (`fman_keygen.c`, the `vmem(9)` MURAM arena in `fman.c`, `qman_fq_create()` Context A/B). `fman_muram.c` is not the allocator: it is incomplete and in no upstream build list.

Status: scaffold. Nothing here has been built or run on hardware.

## Prerequisite: arm64 port of the base driver

Upstream builds `sys/dev/dpaa` for PowerPC only (`sys/conf/files.powerpc`; read at `main`, 2027-01-01). Before any FDO patch applies, the driver needs:
- entries in `sys/conf/files.arm64`, and no unconditional `<powerpc/mpc85xx/mpc85xx.h>` in `fman.c` and `qman_portals.c`
- arm64 versions of the portal cache operations and barrier (`dpaa_flush_line`, `dpaa_zero_line`, `dpaa_touch_line`, `dpaa_lw_barrier`, and `dcbi` in `qman_portals.c`)
- big-endian access to FMan, QMan and BMan registers, portal entries and frame descriptors (`struct qman_fd` is a big-endian bitfield)

Gate: all five LS1046A ports forward in software. Offer the port upstream; carry it here as patches against a pinned commit, not as a copy of the driver.

## FDO patches

Required for Phase 5:
1. Export `fdo_get_substrate_info()` (`FDO_DPAA1_SUBSTRATE_MAGIC`) + CCSR/MURAM bus handles and `vmem(9)` 64 KiB PCD arena.
2. Enforce 256B RX buffer alignment (`fmbm_rebm = 0x01000000`), uniform `M_LEADINGSPACE` prefix headroom, and `LFQ_HW` on WQ6 with shared frame-mode CGR + `dtsec_stop` BMan drain barrier.
3. Add optional boot-time volatile IRAM override via `firmware_get(9)` (`hw.fman.ucode_override`) with U-Boot `crc32_no_comp` validation accepting `0x0413` and `0x0416`.
4. Add in-kernel `pf` one-shot READY/DELETE state callbacks + `if_bridge` / `ng_pppoe` hooks.

## HAL status

`freebsd/kmod/fdo_freebsd_hal.c` binds 6 of the 26 `struct fdo_hal_ops` operations: `get_substrate_info`, `ccsr_read32`, `ccsr_write32`, `dma_wmb`, `dma_rmb` and `udelay`.

Its CCSR accessors swap bytes themselves, so they need a bus tag that does not swap. If the arm64 port uses a byte-swapping tag for the FMan node, remove the swap from the HAL; with both, every register access is swapped twice.
