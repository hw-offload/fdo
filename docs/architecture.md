# FDO Extraction, Dual-Microcode Architecture, and Cross-OS Integration Specification

**Document ID:** `SPEC-FDO-DETACH-V1`
**Status:** Design Specification & Execution Blueprint
**Source Repository:** `hw-offload/vyos-ls1046a-build` (VyOS Frontier)
**Target Repository:** `hw-offload/fdo` (Standalone Cross-OS DPAA1 Offload Stack)
**Downstream Consumers:**
- **VyOS Frontier** (`rolling`: Debian 12 / Linux `6.18.x` via `versions.lock`; `trixie`: Debian 13 / Linux `7.4.x`+ resolved via `bin/ci-resolve-trixie-inputs.py`)
- **OpenWrt** (`layerscape/armv8_64b`, Linux LTS `6.12`)
- **FreeBSD / OPNsense** (Path A recommended: FreeBSD `main`/16 non-NCSW `sys/dev/dpaa`; Path B transition: `SinceVIC20/opnsense-src` + `SinceVIC20/opnsense-deps`, FreeBSD 15.1 / OPNsense 26.7)

Related repository contracts:
- [`specs/frontier-board-layering-plan.md`](frontier-board-layering-plan.md) (`T-FR-P1`)
- [`specs/frontier-backend-capability-schema.md`](frontier-backend-capability-schema.md) (`T-FR-P2`)
- [`specs/fman-keygen-flow-key-spec.md`](fman-keygen-flow-key-spec.md)
- [`specs/x7-slow-path-l4cv-hash-spec.md`](x7-slow-path-l4cv-hash-spec.md)
- [`arch/fman-microcode-210-programming-reference.md`](../arch/fman-microcode-210-programming-reference.md)
- [`arch/fman-fe-ehash.md`](../arch/fman-fe-ehash.md)
- [`arch/muram.md`](../arch/muram.md)
- [`plans/BSD-PORT-ANALYSIS.md`](../plans/BSD-PORT-ANALYSIS.md)
- [`LICENSING.md`](../LICENSING.md)

---

## 1. Mission & Non-Negotiable Architectural Invariants

Extract FDO (FMan DPAA1 Offload — both the in-kernel `fman_pcd` silicon engine and the `fdo.ko` offload core) and its tightly coupled DPAA1 dataplane substrate hooks out of `hw-offload/vyos-ls1046a-build` into a standalone repository (`hw-offload/fdo`), refactor its internal boundaries for multi-OS and dual-microcode reuse, and wire `hw-offload/vyos-ls1046a-build` to consume `hw-offload/fdo` deterministically across both `rolling` and `trixie` channels.

```mermaid
flowchart TB
    subgraph FDO["hw-offload/fdo (Standalone Repository)"]
        CORE["core/ — Freestanding C99<br/>fman_pcd silicon engine + KeyGen + CRC-64 +<br/>MURAM planner + Policer + Soft Parser +<br/>ucode_210 (DDR ehash / FE-VM) + ucode_106 (assisted)"]
        UAPI["uapi/ — fdo.yaml (YNL), fdo_ioctl.h,<br/>T-FR-P2 capability schema extension"]
        TOOLS["tools/ — fdo-ctl (C99), fdo-check,<br/>pcd-snapshot, fdo-ipfix-exporter"]
        LSUB["linux/substrate/{6.12,6.18,7.4}/<br/>Minimal DPAA1/FMan/QMan/CAAM hooks"]
        LKMOD["linux/kmod/ — Linux HAL, nf_flowtable,<br/>switchdev, XFRM, Genl -> fdo.ko"]
        FSUB["freebsd/substrate/{freebsd-16,opnsense-26.7}/<br/>DPAA1 + pf + if_bridge + ng_pppoe hooks"]
        FKMOD["freebsd/kmod/ — FreeBSD HAL, pf,<br/>fib/lltable, netlink/ioctl -> fdo.ko"]
    end

    CORE --> LKMOD
    CORE --> FKMOD
    UAPI --> LKMOD
    UAPI --> FKMOD
    UAPI --> TOOLS
    LSUB -. "FDO_DPAA1_SUBSTRATE_MAGIC / VERSION" .-> LKMOD
    FSUB -. "FDO_DPAA1_SUBSTRATE_MAGIC / VERSION" .-> FKMOD

    LKMOD --> VYOS["VyOS Frontier (rolling 6.18 / trixie 7.4)<br/>boards/ls1046a/ + vyos-1x + VyView"]
    LKMOD --> OWRT["OpenWrt (layerscape/armv8_64b, 6.12 LTS)<br/>fw4 + netifd hotplug"]
    FKMOD --> FBSD["FreeBSD 16 / OPNsense 26.7<br/>pf + opnsense-deps"]
```

### 1.1 Hard Invariants

1. **Freestanding Silicon Core (`fdo_core`)**: All silicon mechanics — KeyGen 32-scheme allocation, 50-byte dual-lane GEC routed key serialization (`F-259`), 16-byte L2 bridge key serialization (`B7a`), reflected ECMA-182 CRC-64 (polynomial `0xC96C5795D7870F42`, seed `~0ULL`, no final XOR, bucket `(crc64 >> 48) & mask`), DDR ehash table management (with Bucket 0 untouched, `F-263`), FE-VM opcode emission, 384 KiB MURAM budget accounting and 64 KiB PCD arena fragmentation tracking (Risk #13), Coarse Classification (CC) trees, FMPL Policer (dedicated 16 KiB PRAM), Soft Parser (dedicated 2 KiB SRAM), Host Command (`INV0`) SYNC quiescence barriers, and S0 register snapshot/atomic rollback — MUST live in freestanding C99 (`<stdint.h>`, `<stdbool.h>`, `<stddef.h>`, `<stdarg.h>`). Zero `<linux/*>` or `<sys/*>` headers are permitted inside `core/`.
2. **In-Kernel `fman_pcd` Moves Into `core/`**: Today, ~12,000+ LOC of FMan PCD silicon logic lives in-kernel (`kernel/common/files/drivers/net/ethernet/freescale/fman/fman_pcd*.c`, mutated by board patches and 149 count-gated fixups in `bin/kernel-fixups/`). Extracting that silicon logic out of the kernel patch stack and into `core/` (compiled into `fdo.ko`) is mandatory so the per-kernel OS substrate (`linux/substrate/<kver>/`) stays small, auditable, and portable across Linux `6.12`, `6.18`, `7.4`, and FreeBSD.
3. **Co-Owned DPAA1 Morphing Substrate (Not Forked NIC Copies)**: FDO relies on specific DPAA1 dataplane invariants that the base OS NIC driver MUST enforce and export through a compile-time and load-time `FDO_DPAA1_SUBSTRATE_MAGIC` / `FDO_DPAA1_SUBSTRATE_VERSION` handshake:
   - Built-in DPAA1 stack on Linux (`CONFIG_FSL_DPAA_ETH=y`; `=m` is a failure mode).
   - 384 KiB MURAM budget enforcement with `FMAN_PCD_MURAM_RESERVED_BYTES = 64 * 1024` (`gen_pool` order-8 / 256 B granule) plus largest-contiguous-run accounting.
   - Order-0 / 4 KiB RX BMan pools (`F-222`), 256-byte RX buffer start alignment (`A6-LOSS`, `fmbm_rebm = 0x01000000`), uniform RX buffer prefix headroom (`FM_PR` + KeyGen hash + worst-case `+22 B` VLAN+PPPoE / tunnel encap headroom).
   - Offload TX FQs (`LFQ_HW`) with `context_a = 0x9a000000c0000000` (`EBD=1` BMan hardware auto-recycle), **QMan Work Queue 6** parity (`F-199`, preventing TC0/control-plane starvation), **shared per-port frame-mode QMan CGR** (`F-316`, capped at <= half the RX BMan pool accounting for S/G buffers), and BMan hardware-recycle drain barriers on port stop/MTU change/unload.
   - Arm64 QMan `PFDR` cache-clean maintenance (`F-338`) and HC `INV0` SYNC quiescence (`F-284`/`F-352`) on O/H port `0x02` (channel `0x809`) before freeing unlinked ehash nodes or releasing schemes/profiles.
   - O/H ports (including O/H `0x05` for inline IPsec / post-SEC fragmentation `F-342` with `FMQM_PnC[EN]`), QMan CEETM (`dpaa_ceetm` / `qman_ceetm`), CAAM QI SA sharing (`esp_sa.c`), and KeyGen S0 RSS scheme handoff/shadowing.
   - Boot-time volatile FMan IRAM microcode reload + optional override hook, recording the **actually loaded** QEF `(family, major, minor)` and load source in `struct fdo_substrate_info`.
   - Do NOT copy entire `drivers/net/ethernet/freescale/` or `sys/dev/dpaa/` trees out of tree.
4. **Single Kernel Flow Authority (No Split-Brain Daemons)**: Never introduce userspace flow-sync daemons (`cmm`), `/dev/fman` XML initializers (`dpa_app`, `fmc`, `libxml2`), or secondary kernel timer wheels (`cdx`). The OS kernel firewall and networking tables (Linux `nf_flowtable` / `tc` / `switchdev` / `xfrm` / `neigh`; FreeBSD `pf` + `fib`/`lltable`/`if_bridge`/`ng_pppoe`) remain the sole lifecycle authority; hardware tables are fail-closed derived caches.
5. **Licensing & Provenance Gate (Mandatory Before Dual-Licensing)**: Per [`LICENSING.md`](../LICENSING.md), existing `fman_pcd*.c`, `fman_pcd*.h`, `kernel/fdo/oot-modules/fdo/*.c`, and `fdo.yaml` files are currently `GPL-2.0` / `GPL-2.0+` (only `dpaa_ceetm.c`, `dpaa_flavor.c`, and `dpaa_fman_caps.c` currently carry dual `BSD-3-Clause OR GPL-2.0*` headers). **No automated refactoring step may relicense existing files to `BSD-2-Clause OR GPL-2.0-only` without an explicit Gate 0 copyright-holder and provenance sign-off** confirming ownership, clean-room provenance (no GPL-only kernel/ASK code contamination), UAPI `Linux-syscall-note` posture, and choice of BSD variant (`BSD-2-Clause` vs `BSD-3-Clause` to match existing DPAA dual-licensed files). Until Gate 0 completes, extracted files preserve their existing SPDX headers (note: FreeBSD can load an out-of-tree GPL `fdo.ko` just like `cdx.ko`; dual BSD/GPL is required for BSD-only distribution or FreeBSD upstreaming).
6. **Dual-Microcode Runtime Adaptability (`106.4.18` / `108.4.9` AND `210.10.1`)**: A single compiled `fdo.ko` binary probes the active microcode reported by the substrate at attach time and dispatches via `struct fdo_ucode_ops` to either `FDO_TIER_210_AUTONOMOUS` (`210.x`) or `FDO_TIER_106_ASSISTED` (`106.x` / `108.x`). Unknown microcode revisions keep all ports in S0 and fail closed.
7. **Zero Clean-Room Contamination on IRAM**: Never commit NXP binary microcode blobs (`106`, `108`, `210.10.1`) or restricted derived disassembly listings (`decomp/`) into `hw-offload/fdo`. Never write custom FM_CTL RISC patches derived from `210.10.1` disassembly to mutate `106`/`108` IRAM. All `106`/`108` capabilities must use documented FMan hardware blocks (Hard/Soft Parser, KeyGen, CC, HM, FMPL Policer, QMan CEETM, BMan).

---

## 2. Source Audit: `hw-offload/vyos-ls1046a-build` Classification Matrix

Unlike a simple out-of-tree module layout, FDO on `hw-offload/vyos-ls1046a-build` is currently assembled from **five** distinct locations:
1. `kernel/common/files/` — unpatched new kernel C/H files (including `fman_pcd*.c`, `dpaa_ceetm.c`, `qman_ceetm.c`, `dpaa_fman_caps.c`, `dpaa_flavor.c`, `esp_sa.c`, `af_xdp_pool/`, `dpaa_wgfp.c`, `mlkem.c`).
2. `kernel/common/patches/board/series` — 120 board/DPAA1/PCD/AF_XDP/CAAM/WireGuard patches.
3. `bin/kernel-fixups/F_*.py` (`bin/kernel-fixups/manifest.json`) — **149 active count-gated Python mutations** applied on top of (1) and (2) during kernel assembly (`bin/ci-setup-kernel.sh`), containing much of the current shipping FE-VM, KeyGen, ehash, WQ6, CGR, IPsec NAT-T, QinQ, and tunnel silicon code (`F_199`–`F_359`).
4. `kernel/fdo/oot-modules/fdo/` — ~27,500 LOC out-of-tree Linux `fdo.ko` (`fdo_flow_offload.c`, `fdo_hw.c`, `fdo_xfrm.c`, `fdo_bridge.c`, `fdo_mc*.c`, `fdo_tunnel.c`, `fdo_flow.c`, `fdo_genl.c`, `fdo_neigh.c`, KUnit tests) + `kernel/fdo/uapi/fdo.yaml`.
5. `board/scripts/`, `board/dtb/`, `data/vyos-1x-*.patch`, `data/vyos-1x-files/` — userspace diagnostics, device tree, and VyOS CLI/op-mode integration.

**Prerequisite (Phase 0):** Audit and fold the 149 active fixups into the canonical kernel branch (`bin/kernel-roundtrip.sh`) BEFORE partitioning files. Never extract directly from raw pre-fixup `kernel/common/files/`.

| Current Location in `vyos-ls1046a-build` | Artifact / Concern | Action | Destination |
|---|---|---|---|
| Assembled `drivers/net/ethernet/freescale/fman/fman_pcd*.c`, `fman_keygen_internal.h`, `include/linux/fsl/fman_pcd*.h`, `fman-pcd-fe-static-asserts.h` (post-fixup) | FMan PCD silicon engine: KeyGen, CRC-64, 50B/16B keys, DDR ehash, FE-VM opcode emitter, CC, HM, FMPL, DCSR, HC `INV0` SYNC | Refactor to freestanding C99 & Extract | `hw-offload/fdo/core/` (moves OUT of kernel patch stack) |
| `kernel/fdo/oot-modules/fdo/*` (`fdo_hw.c`, `fdo_flow.c`, `fdo_bridge.c`, `fdo_mc_core.c`, `fdo_align.c`, `fdo_tunnel.c`) | Portable flow-record/table/state-machine logic vs Linux glue (`fdo_flow_offload.c`, `fdo_genl*.c`, `fdo_neigh.c`, `fdo_xfrm.c`, `fdo_mc.c`, `fdo_main.c`) | Split & Extract | Portable logic -> `hw-offload/fdo/core/`; Linux glue -> `hw-offload/fdo/linux/kmod/` |
| `kernel/fdo/uapi/fdo.yaml` + `include/uapi/linux/fdo/fdo.h` | YNL Generic Netlink control & telemetry spec | Extract & Extend | `hw-offload/fdo/uapi/fdo.yaml` |
| `board/dtb/mono-gateway-dk.dts`, `kernel/common/files/drivers/phy/freescale/phy-fsl-lynx-10g-cdr.*`, `lp5812/`, board patches (Category A: Board BSP) | Mono Gateway DTS, SerDes CDR, SFP+ GPIO/LEDs, EMC2305 thermal, INA2xx, GPY115C/PHY quirks, eMMC | Keep in Frontier | `boards/ls1046a/` (`boot/`, `kernel/patches/bsp/`) |
| Post-fixup DPAA1 substrate deltas in `fman.c`, `fman_port.c`, `fman_keygen.c`, `dpaa_eth.c`, `dpaa_fman_caps.*`, `dpaa_flavor.*`, `dpaa_ceetm.*`, `qman_ceetm.c`, `caam/esp_sa.c`, `xfrm` offload hooks (Category B: DPAA1 Offload Substrate) | 64 KiB MURAM reservation, 256B RX align / order-0 pools, `LFQ_HW` (`context_a`, WQ6, shared frame-mode CGR, BMan drain barrier), `F-338` PFDR cache-clean, O/H port enable, CEETM, CAAM QI, `ndo_setup_tc`, volatile IRAM ucode loader (`0117` + override), `fdo_get_substrate_info()` | Extract & Version | `hw-offload/fdo/linux/substrate/{6.12,6.18,7.4}/` |
| `kernel/common/files/drivers/net/ethernet/freescale/dpaa/af_xdp_pool/`, `dpaa_wgfp.c`, `drivers/net/wireguard/fastpath.*`, `lib/crypto/mlkem.c`, AF_XDP / WireGuard PQ patches (Category C: VyOS Fastpaths & PQ) | AF_XDP zero-copy (`ndo_xsk_wakeup` for VPP), standalone WGFP, hybrid ML-KEM-768 WireGuard | Keep in Frontier | `boards/ls1046a/kernel/patches/vyos-fastpath/` + Frontier Core PQ |
| `board/scripts/{fdo-check,pcd-snapshot,fdo-ipfix-exporter.py}` | Hardware diagnostics (`--capability-json`), PCD register/MURAM snapshot/diff, RFC 7011 IPFIX v10 exporter | Extract (keep VyOS wrapper/probe path compatible) | `hw-offload/fdo/tools/` (plus new C99 `fdo-ctl`) |
| `board/scripts/vyos-offload-fdo`, `data/vyos-1x-{031,033,035,036,037,039,043,044,051..059,061,062,064,070,091,094,096..099}-*.patch`, `data/vyos-1x-files/` (`show_system_acceleration.py`, `show_fdo_offload.py`, `fdo_inspection_guard.py`) | VyOS CLI XML definitions, Python config lowering, op-mode wrappers, Suricata/NetFlow guards, VyView integration | Keep in Frontier | `boards/ls1046a/vyos-1x/` + Frontier Core op-mode |
| `arch/fman-*.md`, `arch/muram.md`, `arch/dpaa1-architecture.md`, `arch/bman.md`, `specs/fman-*.md`, `specs/fdo-*.md` | Silicon register specs, 50B/16B KeyGen layouts, MURAM map, FE-VM reference | Copy/Extract clean-room silicon docs (leave index redirects in Frontier; **never** move `decomp/`) | `hw-offload/fdo/docs/silicon/` |

---

## 3. Target Repository Layout: `hw-offload/fdo`

```text
hw-offload/fdo/
├── LICENSE-GPL-2.0
├── LICENSE-BSD-3-Clause               # Or LICENSE-BSD-2-Clause per Gate 0 sign-off
├── LICENSING.md                       # Per-directory provenance & SPDX rules
├── Makefile                           # Host tests, check-freestanding, emulator bridge, packaging
├── core/                              # STRICT FREESTANDING C99 (zero <linux/*> or <sys/*>)
│   ├── include/fdo_core/
│   │   ├── fdo_abi.h                  # FDO_DPAA1_SUBSTRATE_MAGIC/VERSION, active ucode info & caps
│   │   ├── fdo_types.h                # Endianness helpers, fixed-width types, portable errno values
│   │   ├── fdo_flow_ir.h              # OS-neutral flow tuple, encap/NAT/IPsec/tunnel/QoS IR & stats
│   │   ├── fdo_hal.h                  # OS HAL vtable (MMIO, MURAM, DMA32, barriers, locks, HC SYNC, ports)
│   │   ├── fdo_ucode.h                # Microcode tier detector & struct fdo_ucode_ops vtable
│   │   ├── fdo_muram.h                # 384 KiB MURAM budget planner, 64 KiB arena & Risk #13 frag metrics
│   │   ├── fdo_keygen.h               # 32-scheme allocator, 50B dual-lane GEC key, 16B L2 key, RSS handoff
│   │   ├── fdo_crc64.h                # Reflected ECMA-182 CRC-64 (0xC96C5795D7870F42, seed ~0ULL, no xor)
│   │   ├── fdo_soft_parser.h          # 2 KiB Soft Parser SRAM loader & LCV bit contracts (net-new)
│   │   ├── fdo_plcr_ceetm.h           # 256-profile FMPL PRAM (16 KiB) & QMan CEETM LFQ_SW/LFQ_HW contracts
│   │   └── fdo_210_ehash.h            # QEF 210.10.1 t_ExtHashResult, FE-VM opcodes & static asserts
│   └── src/
│       ├── common/
│       │   ├── fdo_core_init.c        # Lifecycle, S0 snapshot capture, S0 atomic rollback, port recovery
│       │   ├── fdo_ucode_detect.c     # Evaluates substrate-reported active QEF (family,major,minor) -> ops
│       │   ├── fdo_muram_budget.c     # Dynamic MURAM accounting & contiguous-run fragmentation guard
│       │   ├── fdo_keygen.c           # KeyGen registers, EKFC/GEC serialization, per-port scheme graft
│       │   ├── fdo_crc64.c            # Table-driven bit-exact ECMA-182 CRC-64 (F-314) & bucket selector
│       │   ├── fdo_cc_tree.c          # Coarse Classification root/node graph builder
│       │   ├── fdo_hc_sync.c          # O/H 0x02 HC INV0 SYNC quiescence barrier (F-284/F-352)
│       │   ├── fdo_soft_parser.c      # Clean-room Soft Parser bytecode uploader (Phase 2B)
│       │   └── fdo_plcr.c             # RFC 2698/4115 two-rate 3-color policer engine (FMPL_GCR EN/STEN)
│       ├── ucode_210/
│       │   ├── fdo_210_backend.c      # struct fdo_ucode_ops for QEF 210.10.1
│       │   ├── fdo_210_ehash_tbl.c    # DDR bucket chains (<4 GiB DMA32), Bucket 0 guard, atomic unlink+SYNC
│       │   ├── fdo_210_fe_emit.c      # fdo_flow_spec -> FE-VM opcodes (0x01..0x52) + static size asserts
│       │   └── fdo_210_ipsec_oh.c     # O/H 0x05 inbound/outbound ESP, NAT-T (0x06+0x17+0x03), post-SEC frag
│       └── ucode_106/
│           ├── fdo_106_backend.c      # struct fdo_ucode_ops for QEF 106.x / 108.x
│           ├── fdo_106_rx_assist.c    # X7-aligned FM_PR / L4CV / KeyGen hash validation & RSS steering
│           ├── fdo_106_cc_acl.c       # Masked/prefix MURAM CC hardware drop & steering ACLs (Tier 106-B)
│           └── fdo_106_hm_cache.c     # Opt-in bounded MURAM CC+HM cache gated on DUT proof (Tier 106-C)
├── uapi/
│   ├── fdo.yaml                       # Linux YNL Generic Netlink schema (additive ucode-tier/source attrs)
│   ├── fdo_ioctl.h                    # Portable ioctl / nvlist mirror for FreeBSD (alongside FreeBSD Genl)
│   └── fdo_cap_schema_v1.json         # T-FR-P2 JSON v1 schema (additive ucode_tier/ucode_source fields)
├── linux/                             # GPL-2.0-only
│   ├── substrate/
│   │   ├── 6.12/                      # git-apply series for OpenWrt 25.x LTS
│   │   ├── 6.18/                      # git-apply series for VyOS Frontier rolling
│   │   └── 7.4/                       # git-apply series for VyOS Frontier trixie (tracked with stable)
│   └── kmod/
│       ├── Kbuild                     # Compiles Linux glue + ../../core/src/**/*.c into fdo.ko
│       ├── fdo_linux_main.c           # Module init, substrate ABI check, HAL binding
│       ├── fdo_linux_hal.c            # struct fdo_hal_ops (ioread32be, GFP_DMA32, dma_sync, locks, HC)
│       ├── fdo_linux_flowtable.c      # nf_flowtable FLOW_CLS_REPLACE/DESTROY/STATS + bridge/bond/tunnel
│       ├── fdo_linux_neigh.c          # Neighbour, FIB, VLAN, PPPoE, netdev event invalidation
│       ├── fdo_linux_xfrm_caam.c      # XFRM packet offload + CAAM QI SA glue
│       ├── fdo_linux_mc.c             # Multicast MDB/group replication glue
│       └── fdo_linux_genl.c           # YNL Generic Netlink handlers (production control surface)
├── freebsd/                           # BSD-compatible (or GPL OOT until Gate 0)
│   ├── substrate/
│   │   ├── freebsd-16/                # Path A (Recommended): patches on FreeBSD main non-NCSW sys/dev/dpaa
│   │   └── opnsense-26.7/             # Path B (Transition): patches on SinceVIC20/opnsense-src (15.1 + NCSW handoff)
│   └── kmod/
│       ├── Makefile                   # BSD kmod.mk building fdo.ko against /usr/src/sys
│       ├── fdo_freebsd_main.c         # newbus/module load, substrate ABI check, sysctl tree
│       ├── fdo_freebsd_hal.c          # struct fdo_hal_ops (bus_space, bus_dma <4G, mtx, vmem)
│       ├── fdo_freebsd_pf.c           # In-kernel pf state hooks + fib/lltable/if_bridge/ng_pppoe
│       ├── fdo_freebsd_rx_assist.c    # 106/108 mode: FM_PR + KeyGen hash -> mbuf hash & csum flags
│       └── fdo_freebsd_ctl.c          # FreeBSD NETLINK_GENERIC (fdo.yaml parity) + /dev/fdo ioctl fallback
├── tools/
│   ├── fdo-ctl/                       # Minimal C99 CLI (libmnl/libnl-tiny on Linux; netlink/ioctl on FreeBSD)
│   ├── fdo-check/                     # Emits T-FR-P2 --capability-json & verifies S0/S1 invariants
│   ├── pcd-snapshot/                  # Register & MURAM snapshot / diff verifier (/dev/mem)
│   └── fdo-ipfix-exporter/            # RFC 7011 IPFIX v10 hardware flow counter exporter
├── packaging/
│   ├── debian/                        # fdo-tools_<ver>_arm64.deb + vyos-fdo-modules integration
│   ├── openwrt/                       # package/kernel/fdo/Makefile + fw4/netifd hotplug
│   └── opnsense/                      # opnsense-deps Makefile & rc.d integration
├── tests/
│   ├── test_freestanding_compile.sh   # Compiles core/ with -std=c99 -ffreestanding -Wall -Wextra -Werror
│   ├── test_keygen_crc64.c            # Golden byte-exact tests (50B/16B keys, RM self-test & F-307 CRC-64)
│   ├── test_fe_opcodes.c              # Golden tests for NAT, VLAN/QinQ, PPPoE, IPsec NAT-T, 6in4/4in6, TTL
│   ├── test_qef_crc32.c               # Golden tests for U-Boot crc32_no_comp QEF validation (0x0413 & 0x0416)
│   └── emulator/                      # Python ctypes/cffi bridge -> fman_emu.soc.Ls1046a (mock + --qef-blob)
└── docs/
    ├── architecture.md
    ├── dual-microcode-matrix.md
    ├── substrate-contract.md
    └── silicon/                       # Migrated clean-room silicon reference docs (never decomp/)
```

---

## 4. Core C Contracts (`hw-offload/fdo/core/include/fdo_core/`)

### 4.1 Substrate Handshake (`fdo_abi.h`)

Prevents loading `fdo.ko` against an unpatched or mismatched DPAA1 base driver, and passes the **actually loaded** active IRAM microcode version from `load_fman_ctrl_code()` so `fdo_core` never reads stale U-Boot FDT metadata after a volatile IRAM override.

```c
#ifndef FDO_CORE_ABI_H
#define FDO_CORE_ABI_H

#include <stdint.h>

#define FDO_DPAA1_SUBSTRATE_MAGIC    0x46444F31U /* "FDO1" */
#define FDO_DPAA1_SUBSTRATE_VERSION  1U

/* Capability bits exported by the morphed OS DPAA1 driver */
#define FDO_SUB_CAP_BMAN_HW_RECYCLE_BARRIER  (1U << 0)
#define FDO_SUB_CAP_RX_PARSE_RESULT_PREFIX   (1U << 1)
#define FDO_SUB_CAP_VOLATILE_IRAM_OVERRIDE   (1U << 2)
#define FDO_SUB_CAP_OH_PORTS                 (1U << 3)
#define FDO_SUB_CAP_QMAN_CEETM               (1U << 4)
#define FDO_SUB_CAP_CAAM_QI_SHARE            (1U << 5)
#define FDO_SUB_CAP_OFFLOAD_TX_WQ6_CGR       (1U << 6) /* F-199 WQ6 + F-316 shared frame-mode CGR */
#define FDO_SUB_CAP_HC_INV0_SYNC             (1U << 7) /* F-284/F-352 O/H 0x02 HC SYNC barrier */
#define FDO_SUB_CAP_ARM64_PFDR_CACHE_CLEAN   (1U << 8) /* F-338 QMan PFDR cache maintenance */
#define FDO_SUB_CAP_RX_ALIGN_256_ORDER0      (1U << 9) /* A6-LOSS 256B align + F-222 order-0 pool */
#define FDO_SUB_CAP_KG_SCHEME_HANDOFF        (1U << 10)/* S0 RSS scheme graft/restore hook */

enum fdo_ucode_source {
    FDO_UCODE_SRC_NONE     = 0,
    FDO_UCODE_SRC_DT       = 1, /* U-Boot injected /soc/fman@.../fman-firmware */
    FDO_UCODE_SRC_OVERRIDE = 2, /* Boot-time volatile IRAM override */
};

struct fdo_substrate_info {
    uint32_t magic;
    uint32_t version;

    /* Active microcode actually uploaded into FMan IRAM by load_fman_ctrl_code() */
    uint16_t ucode_family;           /* e.g. 210, 106, 108; 0 if none */
    uint8_t  ucode_major;            /* e.g. 10 in 210.10.1, 4 in 106.4.18 */
    uint8_t  ucode_minor;            /* e.g. 1 in 210.10.1, 18 in 106.4.18 */
    uint8_t  ucode_source;           /* enum fdo_ucode_source */
    uint8_t  hc_oh_hw_port_id;       /* O/H port used for HC INV0 SYNC (0x02 on LS1046A) */
    uint8_t  sec_oh_hw_port_id;      /* O/H port used for inline IPsec / post-SEC frag (0x05) */
    uint8_t  reserved0;

    /* RX buffer geometry */
    uint16_t rx_priv_data_size;      /* Accommodates FM_PR + hash + worst-case encap growth */
    uint16_t parse_result_offset;    /* Offset of 32-byte FM_PR in buffer prefix */
    uint16_t hash_result_offset;     /* Offset of 8-byte KeyGen hash in buffer prefix */
    uint16_t rx_buf_start_align;     /* Must be 256 (fmbm_rebm = 0x01000000) */

    /* MURAM geometry */
    uint32_t muram_total_bytes;      /* 393216 (384 KiB) on LS1046A */
    uint32_t muram_pcd_reserved;     /* 65536 (64 KiB gen_pool / vmem reservation) */
    uint32_t muram_pcd_free_bytes;   /* Current free bytes in PCD arena */
    uint32_t muram_pcd_largest_free; /* Largest contiguous free run (Risk #13 guard) */
    uint32_t flags;                  /* FDO_SUB_CAP_* bitmask */
};

#endif /* FDO_CORE_ABI_H */
```

### 4.2 OS-Neutral Flow Intermediate Representation (`fdo_flow_ir.h`)

Covers all **currently shipped** and **in-progress** FDO packet classes on LS1046A (including simultaneous SNAT+DNAT, QinQ 2-tag push, PPPoE MTU-shrink fragmentation, inline IPsec ESP / NAT-T, 6in4/4in6 tunnel encap, mixed-profile IRB, multicast replication, DSCP/PCP remarking, and VRF scoping) so extraction causes zero feature regression.

```c
#ifndef FDO_CORE_FLOW_IR_H
#define FDO_CORE_FLOW_IR_H

#include <stdint.h>
#include <stdbool.h>

enum fdo_flow_class {
    FDO_FLOW_IPV4_ROUTED    = 1,
    FDO_FLOW_IPV6_ROUTED    = 2,
    FDO_FLOW_L2_BRIDGED     = 3,
    FDO_FLOW_IPSEC_OUTBOUND = 4, /* Plain -> CAAM SEC FQID (never port TX FQ) */
    FDO_FLOW_IPSEC_INBOUND  = 5, /* O/H 0x05 post-SEC flow keyed by in_xfrm_tag */
    FDO_FLOW_IPSEC_NATT_IN  = 6, /* WAN UDP/4500 -> 0x06+0x17+0x03 -> CAAM SEC */
    FDO_FLOW_MCAST_REPL     = 7, /* Multicast group replication (W3-5) */
};

/* Action bitmask in deterministic silicon execution order */
#define FDO_ACT_PREEMPT_MTU_FRAG (1U << 0)  /* 0x05 PREEMPTIVE_CHECKS + F-262 frag context */
#define FDO_ACT_SEC_POLICER      (1U << 1)  /* 0x05 SEC policer guard (F-344) */
#define FDO_ACT_STRIP_ALL_VLAN   (1U << 2)  /* 0x12 STRIP_ALL_VLAN_HDRS (requires ingress_vid) */
#define FDO_ACT_STRIP_PPPOE      (1U << 3)  /* 0x13 STRIP_PPPoE_HDR */
#define FDO_ACT_STRIP_ETH        (1U << 4)  /* 0x11 STRIP_ETH_HDR (NEVER first opcode) */
#define FDO_ACT_SNAT             (1U << 5)  /* Rewrite src IP and/or src L4 port */
#define FDO_ACT_DNAT             (1U << 6)  /* Rewrite dst IP and/or dst L4 port */
#define FDO_ACT_DEC_TTL_HLIM     (1U << 7)  /* 0x21 UPDATE_TTL / HLIM */
#define FDO_ACT_REMARK_DSCP      (1U << 8)  /* W3-1 DSCP remark */
#define FDO_ACT_INSERT_L3_TNL    (1U << 9)  /* 0x44 INSERT_L3_HDR (W3-3 6in4 / 4in6) */
#define FDO_ACT_REWRITE_L2_MAC   (1U << 10) /* 0x41 INSERT_L2_HDR */
#define FDO_ACT_PUSH_VLAN        (1U << 11) /* 0x42 INSERT_VLAN_HDR (inner/single tag) */
#define FDO_ACT_PUSH_VLAN_OUTER  (1U << 12) /* W3-2a QinQ 2-tag push (outer S-tag) */
#define FDO_ACT_PUSH_PPPOE       (1U << 13) /* 0x43 INSERT_PPPoE_HDR */
#define FDO_ACT_SET_QOS_FQID     (1U << 14) /* Target CEETM class LFQ_HW */
#define FDO_ACT_POLICER_PROFILE  (1U << 15) /* Bind FMPL policer profile */
#define FDO_ACT_TIMESTAMP_AGING  (1U << 16) /* X16 UPDATE_STATS_AND_TS */
#define FDO_ACT_DROP             (1U << 17) /* Exact-match or masked CC drop ACL */

union fdo_ip_addr {
    uint32_t v4;                     /* Network byte order (big-endian) */
    uint8_t  v6[16];
};

struct fdo_flow_tuple {
    uint8_t  ingress_hw_port_id;     /* FMan physical RX or O/H port ID */
    uint8_t  table_idx;              /* Multi-table dispatch: 0 = primary routed, 1..3 = bridge/class */
    uint8_t  ip_proto;               /* IPPROTO_TCP (6), IPPROTO_UDP (17), 0 for L2 bridge */
    uint8_t  addr_family;            /* 4, 6, or 0 for L2 */
    uint8_t  vlan_present   : 1,
             pppoe_present  : 1,
             is_elephant    : 1,     /* Admission hint for 106/108 Tier-C MURAM cache */
             reserved_bits  : 5;
    uint16_t ingress_vlan_vid;       /* Host-order 1..4094 (50B key [46..47] & 0x12 validate); 0 = untagged */
    uint16_t pppoe_session_id;       /* Host-order session ID (50B key [48..49]); 0 = not PPPoE */
    uint16_t in_xfrm_tag;            /* Inbound IPsec O/H 0x05 disambiguation tag; 0 = none */
    uint32_t vrf_scope_id;           /* X10 VRF / netns scope tag; 0 = default */
    uint8_t  src_mac[6];             /* Used for FDO_FLOW_L2_BRIDGED 16B key */
    uint8_t  dst_mac[6];
    union fdo_ip_addr src_ip;
    union fdo_ip_addr dst_ip;
    uint16_t src_port;               /* Network byte order */
    uint16_t dst_port;               /* Network byte order */
};

struct fdo_flow_actions {
    uint32_t action_mask;
    uint8_t  egress_hw_port_id;
    uint8_t  egress_bpid;            /* BMan pool ID for EBD=1 auto-recycle */
    uint16_t policer_profile_id;
    uint32_t target_tx_fqid;         /* LFQ_HW FQID, CEETM class FQID, or CAAM SEC SA FQID */
    uint8_t  new_src_mac[6];
    uint8_t  new_dst_mac[6];
    uint16_t push_vlan_tpid;         /* Network byte order (0x8100 or 0x88A8) */
    uint16_t push_vlan_tci;          /* Network byte order */
    uint16_t push_vlan_tpid2;        /* W3-2a outer S-tag TPID (0 = single tag) */
    uint16_t push_vlan_tci2;         /* W3-2a outer S-tag TCI */
    uint16_t push_pppoe_session_id;  /* Host-order egress PPPoE SID */
    uint16_t egress_mtu;             /* Non-zero when egress MTU < ingress MTU (F-262 frag); 0 = no shrink */
    uint8_t  remark_dscp;            /* 6-bit DSCP when FDO_ACT_REMARK_DSCP is set */
    uint8_t  tnl_type;               /* 0 = none, 1 = 4o6, 2 = 6o4 (F-358 0x44) */
    uint8_t  tnl_hdr_len;            /* 20 (IPv4) or 40 (IPv6) */
    uint8_t  reserved0;
    uint8_t  tnl_hdr[40];            /* Pre-built outer L3 header for 0x44 INSERT_L3_HDR */
    /* Independent SNAT and DNAT fields so simultaneous twice-NAT / hairpin works */
    union fdo_ip_addr nat_src_ip;
    union fdo_ip_addr nat_dst_ip;
    uint16_t nat_src_port;           /* Network byte order */
    uint16_t nat_dst_port;           /* Network byte order */
};

struct fdo_flow_stats {
    uint64_t packets;
    uint64_t bytes;
    uint32_t hw_timestamp;           /* Big-endian MURAM/DDR timestamp counter (X16) */
    uint32_t reserved0;
    uint64_t last_seen_ns;
};

struct fdo_flow_spec {
    enum fdo_flow_class     flow_class;
    uint64_t                os_cookie; /* Opaque handle to nf_flowtable entry or pf_state */
    struct fdo_flow_tuple   match;
    struct fdo_flow_actions actions;
};

#endif /* FDO_CORE_FLOW_IR_H */
```

### 4.3 Hardware Abstraction Layer (`fdo_hal.h`)

All OS MMIO, MURAM, 32-bit DMA, memory ordering/cache maintenance, locking, Host Command SYNC, and port quiescing operations go through `struct fdo_hal_ops`:

```c
#ifndef FDO_CORE_HAL_H
#define FDO_CORE_HAL_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "fdo_abi.h"

struct fdo_dma_buf {
    void     *cpu_addr;
    uint64_t  dma_addr;              /* MUST satisfy dma_addr + size <= 0x100000000ULL (<4 GiB FMan ceiling) */
    size_t    size;
    void     *os_priv;               /* bus_dmamap_t on FreeBSD, struct device* on Linux */
};

struct fdo_port_hw_info {
    uint8_t  hw_port_id;             /* RX: 0x08..0x11, TX: 0x28..0x31, O/H: 0x02..0x07 */
    uint8_t  bpid;                   /* Associated BMan buffer pool ID */
    uint8_t  is_10g     : 1,
             is_oh_port : 1,
             reserved   : 6;
    uint8_t  default_kg_scheme;      /* S0 mainline/FreeBSD RSS scheme ID for clean graft & restore */
    uint32_t default_rx_fqid;        /* OS slow-path / miss FQID */
    uint32_t lfq_hw_tx_fqid;         /* Autonomous HW forwarding TX FQID (WQ6, EBD=1, shared CGR) */
    uint32_t port_ccsr_offset;       /* BMI/QMI port register offset from FMan CCSR base */
};

struct fdo_hal_ops {
    void *os_ctx;

    /* Substrate probe */
    int (*get_substrate_info)(void *os_ctx, struct fdo_substrate_info *out);

    /* Big-endian FMan CCSR & MURAM MMIO accessors (never dereference raw pointers) */
    uint32_t (*ccsr_read32)(void *os_ctx, uint32_t offset);
    void     (*ccsr_write32)(void *os_ctx, uint32_t offset, uint32_t val);
    void     (*muram_memcpy_to)(void *os_ctx, uint32_t muram_off, const void *src, size_t len);
    void     (*muram_memcpy_from)(void *os_ctx, void *dst, uint32_t muram_off, size_t len);
    void     (*muram_memset)(void *os_ctx, uint32_t muram_off, uint8_t val, size_t len);

    /* MURAM sub-allocator (offset relative to MURAM base, or < 0 on -ENOMEM) */
    int32_t  (*muram_alloc)(void *os_ctx, size_t size, size_t align);
    void     (*muram_free)(void *os_ctx, int32_t muram_off, size_t size);
    size_t   (*muram_largest_free)(void *os_ctx); /* Risk #13 fragmentation guard */

    /* 32-bit DMA allocator (<4 GiB ceiling) + arm64 memory/cache barriers */
    int      (*dma32_alloc)(void *os_ctx, size_t size, size_t align, struct fdo_dma_buf *out);
    void     (*dma32_free)(void *os_ctx, struct fdo_dma_buf *buf);
    void     (*dma_wmb)(void *os_ctx);            /* Before publishing live ehash pointers */
    void     (*dma_rmb)(void *os_ctx);            /* Before reading HW-updated stats */
    void     (*dma_sync_for_device)(void *os_ctx, const struct fdo_dma_buf *buf,
                                    size_t off, size_t len);

    /* Port lifecycle, HC INV0 SYNC barrier, and BMan drain */
    int      (*port_get_info)(void *os_ctx, uint8_t hw_port_id, struct fdo_port_hw_info *out);
    int      (*port_quiesce_rx)(void *os_ctx, uint8_t hw_port_id);
    int      (*port_resume_rx)(void *os_ctx, uint8_t hw_port_id);
    int      (*hc_inv0_sync)(void *os_ctx);       /* F-284/F-352 synchronous HC SYNC on O/H 0x02 */
    int      (*bman_drain_hw_fq)(void *os_ctx, uint32_t lfq_hw_fqid);

    /* Synchronization, timing & logging (OS-provided locks for core tables/registers) */
    void     (*lock_irqsave)(void *os_ctx, uint32_t lock_id, uint64_t *flags);
    void     (*unlock_irqrestore)(void *os_ctx, uint32_t lock_id, uint64_t flags);
    uint64_t (*monotonic_ns)(void *os_ctx);
    void     (*udelay)(void *os_ctx, uint32_t usec);
    void     (*log)(void *os_ctx, int level, const char *fmt, ...);
};

#endif /* FDO_CORE_HAL_H */
```

### 4.4 Dual-Microcode Backend Dispatch (`fdo_ucode.h`)

```c
#ifndef FDO_CORE_UCODE_H
#define FDO_CORE_UCODE_H

#include "fdo_flow_ir.h"

enum fdo_ucode_tier {
    FDO_TIER_UNKNOWN        = 0,
    FDO_TIER_106_ASSISTED   = 1, /* Public QEF 106.x / 108.x */
    FDO_TIER_210_AUTONOMOUS = 2, /* Proprietary QEF 210.10.1 */
};

#define FDO_CAP_DDR_EHASH_AUTONOMOUS   (1U << 0)
#define FDO_CAP_FE_VM_PACKET_EDIT      (1U << 1)
#define FDO_CAP_HW_PARSER_KEYGEN_RSS   (1U << 2)
#define FDO_CAP_SOFT_PARSER_CUSTOM     (1U << 3)
#define FDO_CAP_MURAM_MASKED_CC_ACL    (1U << 4)
#define FDO_CAP_MURAM_ELEPHANT_CACHE   (1U << 5)
#define FDO_CAP_HW_POLICER_FMPL        (1U << 6)
#define FDO_CAP_HW_QOS_CEETM           (1U << 7)
#define FDO_CAP_RX_PARSE_HASH_ASSIST   (1U << 8)
#define FDO_CAP_INLINE_IPSEC_OH        (1U << 9)
#define FDO_CAP_HW_TIMESTAMP_AGING     (1U << 10)

struct fdo_instance;
struct fdo_flow_handle;

struct fdo_ucode_ops {
    const char          *name;
    enum fdo_ucode_tier  tier;
    uint32_t             cap_mask;

    int  (*init_global)(struct fdo_instance *fdo);
    void (*teardown_global)(struct fdo_instance *fdo);

    int  (*port_engage)(struct fdo_instance *fdo, uint8_t hw_port_id, uint32_t family_mask);
    int  (*port_disengage_s0)(struct fdo_instance *fdo, uint8_t hw_port_id);
    int  (*port_recover)(struct fdo_instance *fdo, uint8_t hw_port_id); /* W4-2/W4-3 */

    int  (*flow_add)(struct fdo_instance *fdo, const struct fdo_flow_spec *spec,
                     struct fdo_flow_handle **out_handle);
    int  (*flow_del)(struct fdo_instance *fdo, struct fdo_flow_handle *handle);
    int  (*flow_stats)(struct fdo_instance *fdo, struct fdo_flow_handle *handle,
                       struct fdo_flow_stats *out_stats);
};

#endif /* FDO_CORE_UCODE_H */
```

---

## 5. Dual-Microcode Engine Design (`106.4.18` / `108.4.9` vs `210.10.1`)

### 5.1 Boot-Time Volatile IRAM Reload & Optional Override (Substrate Feature)

Mainline Linux `fman_init()` calls `clear_iram()`, which wipes the U-Boot-uploaded FM_CTL microcode. VyOS Frontier patch `0117-fman-load-ctrl-microcode.patch` already reloads the DT blob (`/soc/fman@1a00000/fman-firmware/fsl,firmware`) via `IRAM_IADD_AIE` with full verify readback and `IRAM_READY`.

Extend `load_fman_ctrl_code()` in both `linux/substrate/<kver>/` and `freebsd/substrate/` to support an optional volatile IRAM override **before** falling back to the U-Boot DT blob:

1. **Linux early-boot timing requirement**: Because DPAA1 is built-in (`CONFIG_FSL_FMAN=y`), `fman_probe()` executes **before rootfs `/lib/firmware` is mounted**. Any override file requested via `request_firmware_direct(&fw, name, dev)` MUST be packaged inside the **initramfs** (or `CONFIG_EXTRA_FIRMWARE`) when `fman.ucode_override=<name>` is set (default disabled / empty, preserving VyOS Frontier's existing design rule of never silently requesting a `106` blob over a `210` DT blob unless explicitly opted in).
2. **FreeBSD**: Check tunable `hw.fman.ucode_override` and fetch via `firmware_get()` (preloaded via `loader.conf` / kernel module so it is present at `fman_attach()`).
3. **Exact QEF Validation Rules** (verified in [`arch/fman-microcode-210-programming-reference.md`](../arch/fman-microcode-210-programming-reference.md) §3):
   - Magic bytes `0x04..0x06 == "QEF"` and `layout_version` byte `0x07 == 1` (`0x51454601`).
   - `be32(length) == fw->size`, `count == 1`, `code_offset == 244`, `244 + wcount * 4 + 4 == length`.
   - `be16(soc_model)` MUST accept **both `0x0413` (LS1043) and `0x0416` (LS1046)** because `210.10.1` carries `soc_model = 0x0413` while `106.4.18`/`108.4.9` carry `0x0416` (LS1043A and LS1046A share identical FMan v3H silicon).
   - **Trailer CRC-32 (`blob[length-4..length]`)**: MUST use **U-Boot `crc32_no_comp(0, blob, length - 4)`** — reflected polynomial `0xEDB88320`, init `0`, **no final complement**. Standard zlib/IEEE CRC-32 (`crc32(~0, ...) ^ ~0`) fails on all FMan QEF blobs.
   - Verify IRAM readback word-by-word before asserting `IRAM_READY`.
4. **Active Metadata Publication**: Record the **actually uploaded** `(family, major, minor)` and `ucode_source` (`FDO_UCODE_SRC_OVERRIDE` vs `FDO_UCODE_SRC_DT`) in the FMan driver state returned by `fdo_get_substrate_info()`. Never let `fdo_core` trust `/proc/device-tree/.../fsl,firmware` alone when an override is active.

### 5.2 Runtime Probe & Dispatch (`fdo_ucode_detect.c`)

At `fdo_core_init()`:
1. Call `hal->get_substrate_info()` and verify `magic == FDO_DPAA1_SUBSTRATE_MAGIC`, `version == FDO_DPAA1_SUBSTRATE_VERSION`, and required `FDO_SUB_CAP_*` bits.
2. Read `(ucode_family, ucode_major, ucode_minor)` from `fdo_substrate_info` (optionally cross-checking IRAM slot 0 word 1, e.g., `0x00d20a01` = `210.10.1`, where readback is exposed).
3. Dispatch:
   - `ucode_family == 210`: bind `fdo_ucode_210_ops` (`FDO_TIER_210_AUTONOMOUS`).
   - `ucode_family == 106 || ucode_family == 108`: bind `fdo_ucode_106_ops` (`FDO_TIER_106_ASSISTED`).
   - Any other value (including `0`): refuse hardware PCD engagement, keep all ports in S0, and report `state: "degraded"` / unsupported firmware in `fdo-check --capability-json`.

### 5.3 Shared Hardware Blocks (`core/src/common/`)

Shared across `106`/`108` and `210`:
- **KeyGen (`fdo_keygen.c`)**: Atomic management of the 32 hardware KeyGen schemes, 50-byte dual-lane GEC routed key (`F-259`), 16-byte L2 bridge key (`B7a`), symmetric/asymmetric RSS hashing, and clean S0 scheme graft/restore.
- **Policer (`fdo_plcr.c`) & QMan CEETM**: Programs FMan's separate 16 KiB PRAM (256 RFC 2698/4115 profiles, ensuring `FMPL_GCR` `EN`/`STEN` are set) and binds egress flows to QMan CEETM Class Queues (`LFQ_SW` / `LFQ_HW`).
- **Host Command SYNC (`fdo_hc_sync.c`)**: Issues synchronous `INV0` SYNC frames via O/H `0x02` (`F-284`/`F-352`) before freeing unlinked tables or tearing down port state.
- **S0 Snapshot & Atomic Rollback (`fdo_core_init.c`)**: Captures S0 BMI/KeyGen/Parser register vectors before touching `FMBM_RCFG`/`FMBM_RFNE`/`FMBM_RCCB` so `port_disengage_s0()` restores byte-identical S0 operation (`pcd-snapshot diff` = 0 delta).
- **Soft Parser (`fdo_soft_parser.c` — Net-New)**: Clean-room uploader for FMan's separate 2 KiB Soft Parser instruction SRAM (only an LCV-injection PoC `F-246` exists today; full PPPoE-over-VLAN / CoPP `X8` / inner-header `X14` bytecode is Phase 2B work, not pre-existing code).

### 5.4 `ucode_210` Backend (`core/src/ucode_210/`)

Preserves 100% byte-identical silicon behavior with validated `vyos-ls1046a-build`:
- Allocates DDR ehash tables in `< 4 GiB` DMA32 memory with **zero per-flow MURAM usage**.
- Enforces **Bucket 0 guard (`F-263`)**: never copies `en_exthash_node` into `table_base[0]` (walker reads node from MURAM `IC.CCBASE`; DDR bucket array stays zero-initialized).
- Serializes the 50B routed / 16B L2 key, computes table-driven reflected ECMA-182 CRC-64 (`F-314`), selects bucket `(crc64 >> 48) & mask`, builds `t_ExtHashResult` + FE-VM opcode chain (`0x04`/`0x05` leading — never `0x11` first — `0x06`, `0x11`, `0x12` with real ingress VID, `0x13`, `0x17`, `0x21`, NAT opcodes, `0x41`–`0x44`, `0x51`/`0x52`, `0x01`/`0x03`), executes `hal->dma_sync_for_device()` + `hal->dma_wmb()`, links into the DDR chain targeting `LFQ_HW` (WQ6, `context_a = 0x9a000000c0000000`, shared frame-mode CGR) or CAAM SEC FQID, and brackets unlinks with `hal->hc_inv0_sync()`.

### 5.5 `ucode_106` Backend (`core/src/ucode_106/`) — Phased Risk Tiers

**Strict Guardrail:** Never emit `210`-only DDR ehash external-table NIA bits, Slot 19 aging descriptors, or FE-VM opcodes when running `106.x` or `108.x`.

Because `106.4.18` (8,089 words) and `108.4.9` (9,328 words, adds CAPWAP) lack `210.10.1`'s FE-VM core and extended epilogue, and because `CONT_LOOKUP` MURAM CC+HM forwarding has **never** been silicon-verified to forward packets in this project (and previously triggered Risk #13 `-ENOMEM` fragmentation 327x), `ucode_106` is staged into three sub-tiers so high-value, low-risk capabilities ship immediately without blocking on unproven MURAM forwarding:

- **Tier 106-A (Immediate, Low Risk — Phase 2A)**:
  - Hardware KeyGen RSS & multi-queue steering (including symmetric-hash verification per [`specs/x7-slow-path-l4cv-hash-spec.md`](x7-slow-path-l4cv-hash-spec.md)).
  - RX Parse-Result + `FM_FD_STAT_L4CV` + KeyGen hash software fastpath acceleration (reusing and completing mainline `dpaa_eth.c`'s existing `rx_csum_offload()` / `skb_set_hash()` per `T-FR-X7`, plus FreeBSD `mbuf` equivalent `M_HASHTYPE_OPAQUE_HASH` / `CSUM_DATA_VALID`).
  - Hardware FMPL ingress policing (256 profiles in dedicated 16 KiB PRAM) and QMan CEETM egress QoS (`LFQ_SW`).
  - All routed/NAT/L2 flows cleanly report fallback reason `unsupported_feature` (or tier metadata) and remain accelerated in OS software `nf_flowtable` / `pf`.
- **Tier 106-B (Medium Risk — Phase 2B, Cold-Boot DUT Gated)**:
  - Clean-room Soft Parser bytecode uploader (`fdo_soft_parser.c`) for LCV-driven queue steering (e.g., WireGuard / CoPP `X8` / inner-header `X14`).
  - Standard RM §5.12 MURAM masked CC hardware drop ACLs and policy steering (`fdo_106_cc_acl.c`).
- **Tier 106-C (Experimental / Opt-In — Deferred Until Silicon-Proven)**:
  - Bounded MURAM CC exact-match + standard HM elephant-flow cache (`fdo_106_hm_cache.c`) within the 64 KiB PCD `gen_pool` (guarded by `hal->muram_largest_free()` against Risk #13).
  - Disabled by default (`experimental_hm_cache=0`); L2 bridge / VLAN / MAC+TTL routing and NAT HMCT checksum rewrites must each pass independent cold-boot DUT verification on `106.4.18` before opt-in enablement.

---

## 6. OS DPAA1 Substrate & Downstream Integration Blueprints

### 6.1 Shared Substrate Invariants (Linux & FreeBSD)

Every substrate patch stack MUST export `fdo_get_substrate_info()` and enforce:
1. **384 KiB MURAM Budget & 64 KiB PCD Arena**: Cap port RX/TX/OH BMI FIFOs (respecting `IFSZ >= roundup(max_frame, 256) + 3 * 256`) so the dedicated 64 KiB PCD sub-allocator (`gen_pool` order-8 on Linux; `vmem(9)` on FreeBSD) stays intact and exposes largest-contiguous-free telemetry.
2. **RX Buffer Geometry**: Order-0 / 4 KiB RX pools (`F-222`), 256-byte start alignment (`fmbm_rebm = 0x01000000`), uniform prefix headroom carrying 32-byte `FM_PR` + 8-byte KeyGen hash + worst-case `+22 B` VLAN+PPPoE / `+40 B` L3 tunnel encap growth, with clean prefix advance on software miss frames.
3. **Offload TX FQ (`LFQ_HW`) + WQ6 + CGR + Drain Barrier**: Per-egress-port (and per-CEETM CQ) no-confirm TX FQs with `context_a = 0x9a000000c0000000` (`EBD=1`), **WQ6** (`F-199`), shared per-port frame-mode CGR (`F-316`), arm64 `PFDR` cache-clean (`F-338`), and synchronous quiesce + `INV0` SYNC + FQ drain on interface stop / MTU change / unload before shrinking or freeing ingress BMan pools.
4. **Volatile IRAM Reload & Optional Override**: Reload DT QEF after `clear_iram()` (`0117`), optionally accept validated override QEF (U-Boot `crc32_no_comp`, `soc_model` `0x0413`/`0x0416`), and publish the active version in `fdo_substrate_info`.
5. **KeyGen Scheme Handoff, O/H Ports & CAAM QI**: Expose S0 RSS scheme ID/graft hooks (and clean coexistence with AF_XDP / netmap via per-port single-owner exclusion), O/H ports `0x02` (HC SYNC) and `0x05` (IPsec/post-SEC frag with `FMQM_PnC[EN]`), CEETM, and CAAM QI ESP SA helpers.

### 6.2 Downstream Target 1: VyOS Frontier (`hw-offload/vyos-ls1046a-build`)

#### Channel-Common Pinning (Handles Both `rolling` AND `trixie`)
Because `rolling` uses `versions.lock` while `trixie` resolves moving upstream inputs via `bin/ci-resolve-trixie-inputs.py` (and does not carry `versions.lock`), store the FDO source pin in a channel-common file **`boards/ls1046a/fdo.lock`** (or include it alongside `boards/ls1046a/board.env`) present on both `rolling` and `trixie` (no git submodules):

```sh
# boards/ls1046a/fdo.lock — deterministic hw-offload/fdo pin (both rolling and trixie)
: "${FDO_REPO:=https://github.com/hw-offload/fdo.git}"
: "${FDO_COMMIT:=<40-char-git-sha>}"
: "${FDO_VERSION:=1.0.0}"
export FDO_REPO FDO_COMMIT FDO_VERSION
```

#### Build Pipeline Integration (`bin/ci-*.sh` & `boards/ls1046a/board.env`)
- **`bin/fetch-fdo.sh`**: Invoked by `bin/ci-setup-kernel.sh` and `bin/ci-build-oot-kmods.sh` when `OFFLOAD_BACKEND=fdo-dpaa1`; fetches `${FDO_REPO}` at exact `${FDO_COMMIT}` into `work/src/fdo` and verifies SHA + clean worktree.
- **Three-Layer Kernel Patch Application (`git apply --3way`, never raw `quilt` or `patch -p1`)**:
  - Layer 1: `kernel/common/vyos-base/` (Frontier Core arch-neutral patches)
  - Layer 2: `boards/ls1046a/kernel/patches/bsp/` + `boards/ls1046a/kernel/patches/vyos-fastpath/` (Mono Gateway DTS, SerDes/SFP+/thermal, AF_XDP ZC, WGFP, ML-KEM-768)
  - Layer 3: `work/src/fdo/linux/substrate/${KERNEL_SERIES}/series` (`6.18` on `rolling`, `7.4` on `trixie`; note `trixie` tracks newest kernel.org stable, so `ci-setup-kernel.sh` must fail loudly if `KERNEL_SERIES` has no matching validated substrate directory)
- **Out-of-Tree `fdo.ko` Build & Signing (`bin/ci-build-oot-kmods.sh`)**:
  - Build `M=${PWD}/work/src/fdo/linux/kmod` against the staged VyOS kernel tree (`LOCALVERSION` ending in `-<rev>-vyos`).
  - Sign `fdo.ko` with the channel's signing key (`MOK.key` / ML-DSA on `trixie`, satisfying `CONFIG_MODULE_SIG_FORCE=y`) and package as `vyos-fdo-modules-<kver>.deb` (preserving `REQUIRED_INSTALLED_PREFIXES="linux-image- vyos-fdo-modules-"` in `boards/ls1046a/board.env`).
- **Userspace Packaging (`fdo-tools`)**:
  - Build `fdo-tools_${FDO_VERSION}_arm64.deb` from `work/src/fdo/tools/` (`fdo-ctl`, `fdo-check`, `pcd-snapshot`, `fdo-ipfix-exporter`) and `uapi/fdo.yaml` (installed at `/usr/share/ynl/specs/fdo.yaml` and `/usr/local/bin/` or `/usr/bin/` symlinks preserving `REQUIRED_ROOTFS_FILES` and `show_system_acceleration.py` fixed root-owned probe paths).
- **VyOS Control Plane Stays in Frontier**:
  - `vyos-offload-fdo`, `data/vyos-1x-*-offload-*.patch`, `show_system_acceleration.py`, and VyView remain in `vyos-ls1046a-build`, consuming only YNL (`fdo.yaml`) and `fdo-check --capability-json` (`T-FR-P2`, with additive `backend.ucode_tier` and `backend.ucode_source` fields that stay backwards-compatible with `schema_version: 1` and `test_op-mode_show_system_acceleration.py`).

### 6.3 Downstream Target 2: OpenWrt (`layerscape/armv8_64b`)

Provide `hw-offload/fdo/packaging/openwrt/`:
- **Kernel Substrate**: `linux/substrate/6.12/` drops into `target/linux/layerscape/patches-6.12/` (excludes VyOS-only AF_XDP ZC, WGFP, ML-KEM, and Mono-Gateway-specific fan/LED drivers so FRWY-LS1046A, LS1046ARDB, and Mono Gateway DK all boot cleanly with `CONFIG_FSL_DPAA_ETH=y`).
- **`package/kernel/fdo/Makefile`**: Builds `KernelPackage/fdo` (`fdo.ko`) and `Package/fdo-ctl` (pure C99 linked against `libnl-tiny`/`libmnl` — zero Python dependency on embedded flash).
- **`fw4` / `netifd` Hotplug**: `/etc/hotplug.d/iface/95-fdo` + `ucode` helper reading UCI `firewall.@defaults[0].flow_offloading_hw='1'` to invoke `fdo-ctl engage <ifname>`.

### 6.4 Downstream Target 3: FreeBSD / OPNsense

Per [`plans/BSD-PORT-ANALYSIS.md`](../plans/BSD-PORT-ANALYSIS.md), FreeBSD has **two fundamentally different DPAA1 driver bases** that MUST NOT be conflated:

| Aspect | Path A (Recommended): FreeBSD `main` / 16 | Path B (Transition): `SinceVIC20/opnsense-src` (FreeBSD 15.1 / OPNsense 26.7) |
|---|---|---|
| Base driver | Justin Hibbits' 2026 BSD-licensed non-NCSW `sys/dev/dpaa` (`fman_keygen`, `vmem(9)` MURAM, `qman_fq_create()` Context A/B) | NXP NCSW (`sys/contrib/ncsw/`, 110K+ LOC) + `if_dtsec` + `fman_chardev.c` (`/dev/fman`) + Mono DK BSP + `pf_notify` + `ng_pppoe` |
| Silicon ownership | Clean single owner: `fdo_core` extends `fman_keygen` & `vmem(9)` directly, matching Linux's architecture | **Dual-ownership hazard**: NCSW's `FM_PCD` and `/dev/fman` already own KeyGen, CC, and MURAM. Must disable/bypass NCSW PCD + `/dev/fman` (`dpa_app`/`fmc` not loaded) and hand MURAM + CCSR cleanly to `fdo_core` |
| Long-term posture | Upstreamable, maintainable | Fork-bound (NCSW was removed from FreeBSD `main` in April 2026) |

For **both** FreeBSD paths:
- **DPAA1 Substrate (`freebsd/substrate/{freebsd-16,opnsense-26.7}/`)**: Enforce the 5 substrate invariants from §6.1 (`M_LEADINGSPACE` headroom for `FM_PR` + `+22 B` encap growth, 256B RX align, `LFQ_HW` on WQ6 + CGR + BMan drain barrier on `dtsec_stop`, volatile IRAM override via `firmware_get(9)`, and `fdo_get_substrate_info()`).
- **In-Kernel Firewall & Stack Hooks**:
  - `sys/netpfil/pf/`: In-kernel one-shot READY callback on `struct pf_kstate` (warmed up past packet threshold, re-armable on backpressure, zero polling) + synchronous delete callback in `pf_unlink_state()` (building on `SinceVIC20`'s `pf_notify` hook placement without the userspace `/dev/pfnotify` ring or `cmm` daemon).
  - `if_bridge` L2 offload hook + `ng_pppoe` session info (`NGM_PPPOE_GET_SESSION_INFO`) + `fib4_lookup`/`fib6_lookup` + `lltable` (`lle_event`, `ifnet_departure_event`, `rib_subscribe`) for immediate invalidation on ARP/ND/route/link change.
- **Out-of-Tree `fdo.ko` (`freebsd/kmod/` & `packaging/opnsense/`)**:
  - Built against `/usr/src/sys` via BSD `kmod.mk` (matching `opnsense-deps/drivers/caam`), keeping board drivers (`caam`, `emc2302`, `ina2xx`, `lp5812`, `sfp-led`, `fand`) intact while completely retiring `opnsense-deps/fastpath/{cdx,fci,cmm,dpa_app,fmc,fmlib}` and `libxml2`.
  - Allocates DDR ehash memory via `bus_dma_tag_create(..., BUS_SPACE_MAXADDR_32BIT, ...)` enforcing the `< 4 GiB` FMan DMA ceiling.
  - Exposes FreeBSD `NETLINK_GENERIC` (`sys/netlink/netlink_generic.c`) mirroring `uapi/fdo.yaml` (with `/dev/fdo` ioctl fallback).

---

## 7. Phased Execution Plan & Verification Gates

Execute strictly in sequence. Refactor and prove in-place inside `hw-offload/vyos-ls1046a-build` (Phases 0–3) before cutting over to the standalone repository (Phase 4). Every silicon-facing step requires the qdrant gate (`>= 3` focused queries + silicon reference cross-check) and cold-boot DUT verification where hardware behavior changes.

```mermaid
flowchart LR
    P0["Phase 0<br/>Fold 149 fixups +<br/>Gate 0 Licensing"] --> P1["Phase 1<br/>In-place core/ vs<br/>linux/ split"]
    P1 --> P2["Phase 2<br/>Dual-ucode 210+106<br/>+ IRAM override"]
    P2 --> P3["Phase 3<br/>Untangle BSP /<br/>Fastpath / Substrate"]
    P3 --> P4["Phase 4<br/>Extract hw-offload/fdo<br/>+ Re-wire Frontier"]
    P4 --> P5["Phase 5<br/>OpenWrt 6.12 +<br/>FreeBSD/OPNsense"]
```

### Phase 0: Fixup Consolidation & Licensing/Provenance Clearance (Prerequisites)
- Fold the 149 active `bin/kernel-fixups/F_*.py` fixups into clean canonical kernel source via `bin/kernel-roundtrip.sh` on both `rolling` (`6.18`) and `trixie` (`7.4`), keeping `bin/test-fixups.sh` and `bin/kernel-roundtrip.sh verify` green.
- Complete a human copyright-holder and provenance audit per [`LICENSING.md`](../LICENSING.md) for every file entering `core/`, `uapi/`, and `tools/`: decide per-file SPDX status (preserve `GPL-2.0*` vs authorized dual `BSD-3-Clause OR GPL-2.0-only` / `BSD-2-Clause OR GPL-2.0-only`), confirm `uapi/fdo.yaml` / `fdo.h` exception posture, and confirm zero `decomp/` or binary blob inclusion.
- **Gate 0**: `bin/kernel-roundtrip.sh verify` passes; zero un-folded PCD/DPAA1 fixups remain in `bin/kernel-fixups/manifest.json`; written licensing/provenance sign-off recorded in `hw-offload/fdo/LICENSING.md`.

### Phase 1: In-Place `core/` vs `linux/` Split & Freestanding Enforcement
- Inside `vyos-ls1046a-build`, extract the silicon/PCD logic from assembled `fman_pcd*.c` + portable `kernel/fdo/oot-modules/fdo/` helpers into freestanding `core/include/fdo_core/` and `core/src/{common,ucode_210}/`, linked into `fdo.ko` via `Kbuild`.
- Replace all direct `<linux/*>` calls inside `core/` (`ioread32be`, `iowrite32be`, `dma_alloc_coherent`, `gen_pool_alloc`, `wmb`, `spin_lock`, `pr_info`) with `struct fdo_hal_ops` and `struct fdo_flow_spec`.
- Add `fdo_get_substrate_info()` (`FDO_DPAA1_SUBSTRATE_MAGIC`/`VERSION`) to the Linux DPAA1 driver and verify load-time handshake + fail-closed refusal on version mismatch.
- Add `tests/test_freestanding_compile.sh`:
  `cc -std=c99 -ffreestanding -Wall -Wextra -Werror -Icore/include -c core/src/common/*.c core/src/ucode_210/*.c`
- **Gate 1**:
  - `test_freestanding_compile.sh` passes with zero warnings.
  - Host golden tests pass: 50B routed & 16B L2 key serialization, ECMA-182 CRC-64 (RM self-test `"123456789"` = `0x66A2364420E6C605` + `F-307` silicon vector + Bucket 0 guard), FE-VM opcode emission (NAT44/NAT66/twice-NAT, VLAN/QinQ, PPPoE, IPsec NAT-T `0x06+0x17+0x03`, `0x44` 6in4/4in6, `F-262` frag).
  - `fdo.ko` builds with zero new warnings (`-vyos` vermagic) on both `rolling` (`6.18`) and `trixie` (`7.4`), and passes cold-boot DUT `offload-quick` + `pcd-snapshot diff` = 0 delta.

### Phase 2: Dual-Microcode (`106.4.18` / `108.4.9` + `210.10.1`) & Volatile IRAM Override
- Implement `fdo_ucode_detect.c` reading active microcode from `fdo_substrate_info` (never trusting U-Boot DT after override) and `core/src/ucode_106/` starting with **Tier 106-A** (KeyGen RSS/steering, `T-FR-X7` L4CV/hash RX assist, FMPL policer, CEETM). Stage **Tier 106-B** (Soft Parser + masked CC ACLs) and **Tier 106-C** (opt-in MURAM CC+HM cache) behind explicit feature flags and independent DUT proofs.
- Extend patch `0117` (`load_fman_ctrl_code()`) with opt-in `fman.ucode_override` (`request_firmware_direct()` from initramfs), U-Boot `crc32_no_comp` validation, `0x0413`/`0x0416` `soc_model` acceptance, and active version publication.
- Add additive `ucode-tier` / `ucode-source` fields to `uapi/fdo.yaml`, `uapi/fdo_cap_schema_v1.json`, and `fdo-check --capability-json` without breaking `schema_version: 1` or `test_op-mode_show_system_acceleration.py`.
- Build `tests/emulator/` Python `ctypes`/`cffi` HAL bridge into `fman-emulator` (`fman_emu.soc.Ls1046a`):
  - **CI-safe mode**: synthetic HAL + QEF header/CRC-32 tests (zero binary blobs in CI).
  - **Lab conformance mode**: `--qef-blob <path>` accepting externally supplied `106.4.18`, `108.4.9`, and `210.10.1` blobs.
- **Gate 2**:
  - `test_qef_crc32` passes on valid/corrupted headers and both `0x0413`/`0x0416` models.
  - Emulator tests prove `ucode_106` never writes `210`-only ehash NIA descriptors, Slot 19 aging descriptors, or FE-VM opcodes, and S0 engage -> disengage register diff is 0 delta in both modes.
  - Cold-boot DUT test confirms volatile IRAM override (e.g., booting a `106`-flashed or overridden image) reports the actual loaded IRAM version and engages the matching tier cleanly.

### Phase 3: Untangle the Kernel Patch Series (BSP vs VyOS Fastpath vs FDO Substrate)
- Partition the post-Phase-0 kernel series cleanly into three ordered layers applied via `git apply --3way`:
  1. `boards/ls1046a/kernel/patches/bsp/`
  2. `boards/ls1046a/kernel/patches/vyos-fastpath/`
  3. `linux/substrate/{6.18,7.4}/` (now dramatically smaller with `fman_pcd` moved into `core/`).
- Verify applying `linux/substrate/6.18/` directly onto a vanilla `kernel.org` `6.18` tree (without `vyos-base`, `bsp`, or `vyos-fastpath`) to prove OpenWrt portability.
- **Gate 3**: Both `vanilla 6.18 + linux/substrate/6.18` and `VyOS (vyos-base + bsp + vyos-fastpath + linux/substrate)` apply cleanly with `git apply --3way` (zero fuzz/conflicts) and compile `Image` + `fdo.ko` with zero missing symbols or new warnings.

### Phase 4: Extract `hw-offload/fdo` & Re-Wire VyOS Frontier
- Populate `hw-offload/fdo` with `core/`, `uapi/`, `linux/`, `tools/` (including C99 `fdo-ctl`), `packaging/debian/`, `tests/`, and clean-room `docs/`.
- In `hw-offload/vyos-ls1046a-build` (both `rolling` and `trixie`): remove in-tree FDO copies, add `boards/ls1046a/fdo.lock` + `bin/fetch-fdo.sh`, update `bin/ci-setup-kernel.sh`, `bin/ci-build-oot-kmods.sh`, `bin/ci-build-iso.sh`, and `boards/ls1046a/board.env`.
- **Gate 4**: Full CI ISO builds and `bin/ci-verify-iso-manifest.py` pass on both `rolling` and `trixie`; `fdo.ko` is MOK/ML-DSA signed with `-vyos` vermagic; `vyos-fdo-modules` and `fdo-tools` are installed; exact-ISO release qualification gates (`bin/qualify-iso.py`: `fdo-check`, `G1`, `offload-quick`, `A5`, `D1`/`D5`, `D2`, `D3`, plus `pcd-snapshot diff` = 0) pass on cold-booted DUT with zero regressions.

### Phase 5: OpenWrt Packaging & FreeBSD / OPNsense Port
- **OpenWrt**: Backport `linux/substrate/` to Linux `6.12` LTS (`linux/substrate/6.12/`) and add `packaging/openwrt/package/kernel/fdo/Makefile` + `fw4`/`netifd` hotplug.
- **FreeBSD / OPNsense**:
  - Implement `freebsd/kmod/` (`fdo_freebsd_hal.c`, `fdo_freebsd_pf.c`, `fdo_freebsd_rx_assist.c`, `fdo_freebsd_ctl.c`) shared across both FreeBSD substrate variants.
  - Implement `freebsd/substrate/freebsd-16/` (Path A, clean non-NCSW `sys/dev/dpaa`, recommended long-term target) and/or `freebsd/substrate/opnsense-26.7/` (Path B, `SinceVIC20/opnsense-src` FreeBSD 15.1 with explicit NCSW PCD deactivation/handoff + `packaging/opnsense/` for `opnsense-deps`).
- **Gate 5**:
  - OpenWrt `layerscape/armv8_64b` SDK builds `kmod-fdo` and `fdo-ctl` (pure C, zero Python) cleanly and engages/disengages cleanly on hardware.
  - FreeBSD (`16-CURRENT` Path A and/or FreeBSD 15.1 / OPNsense 26.7 Path B) compiles `freebsd/kmod/fdo.ko` with `-Werror`, enforces 32-bit `bus_dma` bounds (`BUS_SPACE_MAXADDR_32BIT`), passes cold-boot S0 attach -> engage -> `pf` NAT/VLAN offload -> S0 disengage (`pcd-snapshot diff` = 0) with zero `cdx`, `fci`, `cmm`, `dpa_app`, or `fmc` loaded.
