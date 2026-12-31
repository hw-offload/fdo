# Linux 6.18 Substrate Decoupling Status

This note tracks how `linux/substrate/6.18/` is kept standalone-buildable on pristine `kernel.org` Linux `6.18.68` while remaining compatible with VyOS Frontier's additional dataplane modules (`af_xdp_pool`, `dpaa_wgfp`, and Mono Gateway BSP).

## Decoupled in Stage 1 (Option A — Verified on Pristine `6.18.68`)

1. **Mono Gateway BSP removed from `0001`**: Dropped `drivers/net/ethernet/freescale/fman/fman_memac.c` (`lynx_pcs_*` SerDes quirk) so `0001` carries only FMan/KeyGen/PCD substrate changes.
2. **`dpaa/Kconfig` and `dpaa/Makefile` cleaned in `0004`**: Removed build references to `af_xdp_pool/Kconfig`, `af_xdp_pool/`, and `dpaa_wgfp.o`.
3. **WireGuard fastpath hooks made optional (`__weak`) in `0004` / `0005`**:
   - `dpaa_wgfp_egress_deactivate()`, `dpaa_wgfp_has_tx_slots()`, and `dpaa_wgfp_tx_error_claim()` are provided as `__weak` no-op stubs in `dpaa_eth.c` with matching prototypes so standalone vanilla/OpenWrt kernels link cleanly while VyOS's `dpaa_wgfp.o` overrides them at link time.
   - `linux/kmod/include/fdo_wgfp_compat.h` uses `__has_include(<linux/fsl/dpaa_wgfp.h>)` so `fdo.ko` compiles cleanly with or without VyOS's WGFP header.
4. **Netdevice / flowtable / XFRM prerequisites completed in `0007`**: Included `include/linux/netdevice.h`, `net/core/dev.c`, `nf_flow_table_path.c`, `nft_flow_offload.c`, and tunnel headers/drivers so `0008-nf-flow-offload-xfrm-interface.patch` applies cleanly on pristine `6.18.68`.
5. **Substrate ABI handshake & volatile IRAM override added in `0009`**: Exports `fdo_get_substrate_info()` (`include/linux/fsl/fdo_substrate.h`) and `fsl_dpaa_fman.ucode_override` (`request_firmware_direct()` + `crc32_no_comp`).

## Intentionally Retained Optional Coexistence Hooks

`0004` and `0005` retain nullable `dpaa_qmgmt_ops` function pointers (`xsk_pool_attach`, `xsk_pool_detach`, `xsk_wakeup`) and `priv->xsk_pool[]` RCU slots with `NULL` checks (`ops && ops->xsk_wakeup`). When no AF_XDP flavor module is loaded (vanilla / OpenWrt), those hooks are zero-overhead no-ops; when VyOS Frontier loads `af_xdp_pool.ko`, both dataplanes share the per-port ownership mutex without patching `dpaa_eth.c` again.

## Remaining Shrink Target (Stage 2 / Option B)

Once `fman_pcd*.c` silicon logic is migrated from `0002-fman-pcd-post-fixup-subsystem.patch` into freestanding `core/src/` and wired through `linux/kmod/fdo_linux_hal.c`, `0002` will be retired from the kernel substrate stack.
