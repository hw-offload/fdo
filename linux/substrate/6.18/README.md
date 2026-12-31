# Linux 6.18 DPAA1 Substrate Series (Standalone Verified)

Consolidated post-fixup patch stack extracted from `vyos-ls1046a-build` assembled `linux-6.18.68` (`0314f5f` over pristine `be0b1ae`), decoupled from VyOS-only fastpaths (`af_xdp_pool`, `dpaa_wgfp`) and Mono Gateway BSP quirks (`fman_memac.c`).

## Verified Capabilities (`0001`, `0003`–`0009`)

- Applies cleanly via `git apply --3way` onto pristine `kernel.org` `linux-6.18.y`.
- `0002-fman-pcd-post-fixup-subsystem.patch` has been **retired**: the FMan PCD runtime now lives out-of-tree in `linux/kmod/pcd/` (with policer ops delegated to freestanding `core/src/common/fdo_plcr.c`), bound to in-kernel `fman`/`dpaa` callers through the thin `fman_pcd_shim.c` (`struct fdo_pcd_ops`) in `0009`.
- Compiles `fman/`, `dpaa/`, `qbman/`, `caam/`, `net/xfrm/`, `net/netfilter/nf_flow_table*`, and all 26 object files of `linux/kmod/fdo.o` (`KCFLAGS="-Werror"`) with **0 in-kernel `fman_pcd_*` imports** and **0 missing symbols** across all 97 substrate imports.
- `0004`/`0005` use `__weak` no-op stubs for `dpaa_wgfp_*` so vanilla Linux / OpenWrt build cleanly without `dpaa_wgfp.c`, while VyOS Frontier's `dpaa_wgfp.o` overrides them seamlessly at link time.
- `0009-fdo-substrate-abi-and-ucode-override.patch` exports `fdo_get_substrate_info()` (`FDO_DPAA1_SUBSTRATE_MAGIC = 0x46444F31`, `VERSION = 1`, active loaded QEF family/major/minor/source), `fman_pcd_shim.c` (`fdo_pcd_ops_register`/`unregister`), HAL CCSR/MURAM/O/H exports, and opt-in initramfs `fsl_dpaa_fman.ucode_override` with U-Boot `crc32_no_comp` validation (`0x0413` & `0x0416`).
