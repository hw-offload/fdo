# Linux 7.4 DPAA1 Offload Substrate (`VyOS Frontier trixie`)

Standalone, decoupled DPAA1 hardware offload kernel substrate for Linux `7.4.x`, applying with zero fuzz onto pristine `kernel.org` Linux `7.4` without requiring Mono Gateway BSP (`fman_memac.c`) or VyOS fastpath modules (`af_xdp_pool`, `dpaa_wgfp`).

## Patch Series (`series`)

| Patch | Subsystem | Key Changes |
|---|---|---|
| `0001` | FMan Core, Port & KeyGen | 64 KiB PCD MURAM arena, KeyGen scheme/GEC hooks, O/H ports, HC `INV0` SYNC, `7.4` `kzalloc_obj` port |
| `0003` | QBMan (QMan / BMan) | `F-338` arm64 PFDR cache-clean, `F-333` `WQ_HIGHPRI | WQ_MEM_RECLAIM` portal wq, QMan CEETM |
| `0004` | DPAA CEETM / Flavor / Caps | Decoupled `dpaa/{Kconfig,Makefile}`, CEETM, flavor ops, FMan capability probe headers |
| `0005` | DPAA Ethernet | Order-0 RX pools, 256B align, `LFQ_HW` WQ6 + CGR + drain barrier, optional `__weak` WGFP stubs, `7.4` alloc/ethtool port |
| `0006` | CAAM QI ESP SA | Shared CAAM QI inline IPsec SA creation/teardown exports |
| `0007` | Net / XFRM / Flowtable | `4034`+`4036` XFRM offload, `nf_flow_table` offload/route/tunnel/7.x VLAN PCP (`181`), `F-348` `dev_get_stats` |
| `0008` | XFRM Interface Offload | `4100-nf-flow-offload-xfrm-interface.patch` for `xfrm*` L3 tunnel offload |
| `0009` | FDO Substrate ABI, PCD Shim & Override | `include/linux/fsl/{fdo_substrate,fman_pcd,fman_pcd_mc}.h`, `fdo_get_substrate_info()`, `fman_pcd_shim.c` (`struct fdo_pcd_ops`), CCSR/MURAM/O/H exports, opt-in `fsl_dpaa_fman.ucode_override` |

## Verification

Verified on pristine `kernel.org` Linux `7.4` (ARM64) with `git apply --check`, full subsystem build (`fman`, `dpaa`, `qbman`, `caam`, `net/core/dev.o`, `nf_flow_table_*`, `net/xfrm`), and out-of-tree `linux/kmod/fdo.o` compile + symbol resolution audit (`0` in-kernel `fman_pcd_*` imports, `0` missing symbols). `0002-fman-pcd-post-fixup-subsystem.patch` is retired; the PCD runtime builds directly into `fdo.ko` (`linux/kmod/pcd/`).
