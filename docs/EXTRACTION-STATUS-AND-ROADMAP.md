# FDO Extraction Status and Roadmap for VyOS Frontier

**Target Repository:** `hw-offload/fdo`
**Source Repository:** `hw-offload/vyos-ls1046a-build`
**Channel Sync and Substrate Provenance:** [`SYNC_BASELINE`](../SYNC_BASELINE)

This document records:
1. The exact ownership split between `hw-offload/fdo` (DPAA1 hardware offload) and `hw-offload/vyos-ls1046a-build` (all other VyOS Frontier enhancements).
2. Everything completed and verified in **Stage 1 (Option A)** of `hw-offload/fdo`.
3. The remaining workstreams required to complete **Stage 2 (Option B — retire `0002`)** and switch VyOS Frontier (`rolling` and `trixie`) over to consuming `hw-offload/fdo` with zero disruption to existing builds or non-FDO features.

---

## 1. Repository Ownership Boundary

Extracting FDO detaches **only** the LS1046A DPAA1 hardware offload engine, its minimal kernel substrate hooks, UAPI, and hardware diagnostics. Every other VyOS Frontier enhancement remains in `hw-offload/vyos-ls1046a-build`.

```mermaid
flowchart LR
    subgraph FDO["hw-offload/fdo (Hardware Offload Stack)"]
        CORE["core/ (Freestanding C99)<br/>KeyGen, CRC-64, MURAM, DDR ehash,<br/>FE-VM, FMPL, HC SYNC, 210 + 106/108"]
        SUB["linux/substrate/{6.12,6.18,7.4}/<br/>Minimal DPAA1/FMan/QMan/CAAM hooks"]
        KMOD["linux/kmod/ -> fdo.ko"]
        UAPI["uapi/fdo.yaml + fdo_cap_schema_v1.json"]
        TOOLS["tools/: fdo-ctl, fdo-check,<br/>pcd-snapshot, fdo-ipfix-exporter"]
        OTHER["OpenWrt 6.12 & FreeBSD/OPNsense"]
    end

    subgraph FRONTIER["hw-offload/vyos-ls1046a-build (VyOS Frontier Product)"]
        PIPE["CI & Release Pipeline<br/>rolling (6.18 / Deb 12) + trixie (7.4+ / Deb 13)<br/>Minisign, SARIF, qualify-iso.py"]
        CLI["VyOS Control Plane<br/>vyos-1x patches, vyos-offload-fdo,<br/>show system acceleration, VyView"]
        FAST["VyOS Fastpaths & PQ<br/>VPP 26.10 AF_XDP ZC, WGFP,<br/>Tailscale/Headscale, ML-KEM-768,<br/>PQ OpenSSH/strongSwan, Suricata, DNS"]
        BSP["LS1046A Board BSP<br/>mono-gateway-dk.dts, SerDes CDR,<br/>SFP+ DOM, EMC2305, INA2xx, LP5812,<br/>GPY115C, U-Boot vyos.env"]
    end

    SUB -->|"FDO_DPAA1_SUBSTRATE_MAGIC / VERSION"| KMOD
    CORE --> KMOD
    KMOD -->|"boards/ls1046a/fdo.lock (FDO_COMMIT)"| PIPE
    UAPI -->|"YNL + T-FR-P2 --capability-json"| CLI
    TOOLS -->|"fdo-tools_<ver>_arm64.deb"| PIPE
```

| Subsystem / Feature | Owner After Cutover | Why |
|---|---|---|
| FMan PCD silicon engine (`KeyGen`, `CRC-64`, DDR ehash, FE-VM opcodes, MURAM planner, FMPL policer, HC `INV0` SYNC, Soft Parser, dual-ucode `210` + `106`/`108`) | **`hw-offload/fdo`** (`core/`) | OS-independent silicon contract shared by VyOS, OpenWrt, and FreeBSD |
| Minimal DPAA1 offload kernel substrate (64 KiB MURAM arena, 256B RX align, order-0 pools, `LFQ_HW` WQ6 + CGR + BMan drain, `F-338` PFDR cache-clean, O/H ports, CEETM, CAAM QI SA, volatile IRAM override, `fdo_get_substrate_info()`) | **`hw-offload/fdo`** (`linux/substrate/{6.12,6.18,7.4}/`) | Tightly coupled to `fdo_core` via compile/load-time ABI version |
| Linux `fdo.ko` (`nf_flowtable`, switchdev bridge, neigh/FIB, XFRM/CAAM, multicast, Genl) | **`hw-offload/fdo`** (`linux/kmod/`) | Co-versioned with `core/` and `uapi/fdo.yaml` |
| Hardware CLI & diagnostics (`fdo-ctl`, `fdo-check`, `pcd-snapshot`, `fdo-ipfix-exporter`) + `uapi/fdo.yaml` | **`hw-offload/fdo`** (`tools/`, `uapi/`, `packaging/debian/`) | Consumed by VyOS as `fdo-tools_<ver>_arm64.deb` |
| VyOS CLI & op-mode (`data/vyos-1x-*-offload-*.patch`, `vyos-offload-fdo`, `show_system_acceleration.py`, `show_fdo_offload.py`, `fdo_inspection_guard.py`, VyView) | **`vyos-ls1046a-build`** | VyOS-specific config grammar & UI; binds only to `fdo.yaml` and `fdo-check --capability-json` |
| VPP `26.10` + AF_XDP zero-copy (`af_xdp_pool`, `ndo_xsk_wakeup`, VPP patches) | **`vyos-ls1046a-build`** | VyOS userspace dataplane (`S2`); coexists with FDO via per-port single-owner mutex (`DUAL-DATAPLANE.md`) |
| WireGuard fastpath (`dpaa_wgfp.c`, `drivers/net/wireguard/fastpath.*`), Tailscale/Headscale, hybrid ML-KEM-768 (`mlkem.c`) | **`vyos-ls1046a-build`** | VyOS VPN & post-quantum features independent of FMan PCD offload |
| Post-quantum userland & signing (`strongSwan 6.1.0`, `OpenSSH 10.6p2`, OpenSSL 3.5+, ML-DSA kernel module signing, Minisign) | **`vyos-ls1046a-build`** | Frontier distribution security posture |
| Networking services & OOT modules (Suricata IPS, PowerDNS Recursor blocklists, FRR 10.8, HAProxy, `jool`, `ipt_netflow`, `ipoe`, `nf_conntrack_rtsp`) | **`vyos-ls1046a-build`** | Frontier router software stack |
| Mono Gateway LS1046A BSP (`mono-gateway-dk.dts`, Lynx 10G CDR, SFP+ GPIO/DOM, EMC2305 fan PID, INA2xx, LP5812 `monoledd`, GPY115C PHY, U-Boot `vyos.env`) | **`vyos-ls1046a-build`** (`boards/ls1046a/`) | Board-specific hardware support (`T-FR-P1`) |
| Paired `rolling`/`trixie` ISO builds, `qualify-iso.py` gates, `bin/testrig-*`, `bin/trex/`, `perf/`, `benchmarks.md`, `decomp/` | **`vyos-ls1046a-build`** | Distribution QA, lab harnesses, and historical research (never exported into `fdo`) |

---

## 2. Completed in Stage 1 (Option A — Standalone Verified Baseline)

All Stage 1 extraction, decoupling, and verification work was executed cleanly inside `hw-offload/fdo` with zero disruption to `hw-offload/vyos-ls1046a-build`.

### 2.1 Repository Bootstrap, Provenance & CI

- Created `hw-offload/fdo` with `README.md`, `Makefile`, `.gitignore`, `LICENSE-GPL-2.0`, `LICENSE-BSD-3-Clause`, `LICENSING.md` (recording Gate 0 provenance status and preserving all original SPDX headers verbatim), `SYNC_BASELINE` (pinning exact source SHAs), and `.github/workflows/ci.yml`.
- Excluded all NXP binary microcode blobs (`*.bin`), `decomp/` disassembly listings, and lab bench secrets/addresses.

### 2.2 Freestanding C99 Silicon Core (`core/`)

- Authored 12 OS-independent headers (`core/include/fdo_core/*.h`) and 18 freestanding C99 source files (`core/src/{common,ucode_210,ucode_106}/`) with zero `<linux/*>`, `<sys/*>`, or libc headers.
- Solved Linux/FreeBSD `-nostdinc` Kbuild compatibility cleanly via `FDO_NO_STDINC_TYPES` in `fdo_types.h`, allowing the exact same `core/` files to compile under both `cc -std=c99 -ffreestanding -Werror` and Linux kernel Kbuild (`-include linux/types.h`).
- Audited every silicon constant against the live assembled `linux-6.18.68` kernel tree and fixed 6 silicon defects prior to hardware exposure:
  1. **QEF header layout (`fdo_qef.c`)**: parsed `iram_offset` (`124+100`), `wcount` (`124+104`), `code_offset` (`124+108`), and `family/major/minor` at `blob[236..238]` (`124+112`) with U-Boot `crc32_no_comp` (`0xEDB88320`, init `0`, no final complement) accepting both `0x0413` (`210.10.1`) and `0x0416` (`106.4.18`/`108.4.9`).
  2. **BMI register offset (`fdo_core_init.c`, `fdo_210_backend.c`)**: corrected `FDO_BMI_RCCB_REL` from `0x2C` (`fmbm_rpso`) to `0x34` (`fmbm_rccb`) and preserved `FMBM_RFNE` (`0x20`) for Parser/KeyGen dispatch.
  3. **Policer global enable (`fdo_plcr_ceetm.h`)**: corrected `FDO_FMPL_GCR_STEN` to `0x40000000U` (`0xC0500002` with `DEFNIA`).
  4. **DDR ehash bucket stride (`fdo_210_ehash_tbl.c`)**: corrected bucket stride to 16 bytes (`{u64 head; u64 pad}`), enforcing Bucket 0 clean (`F-263`) and `< 4 GiB` DMA32 bounds, plus compile-time asserted `struct fdo_ehash_stats_ext` (`32 B` at `+0x100`).
  5. **RX assist error mask (`fdo_106_rx_assist.c`)**: corrected `FDO_FM_FD_STAT_RX_ERRORS` to `0x010EC0E0U` matching `dpaa_eth.c` + `fman.h`.
  6. **210.10.1 FE-VM wire payloads (`fdo_210_fe_emit.c`)**: matched `fman_pcd.c:3635-3910` byte-for-byte (`0x04` 4B, `0x05` 8B, `0x11` never leading, `0x12` 12B, `0x14` `STRIP_PPPoE_HDR` 4B, ports-first NAT `0x31|0x32` `{dport,sport}` + fused L3 `0x21..0x2f`, `0x44` 6in4/4in6, `0x43` 8B PPPoE, `0x42` 8B/16B single & QinQ VLAN, `0x41` 20B L2, `0x01` 16B ENQ, `0x06+0x17+0x03` 144B NAT-T).

### 2.3 Standalone Linux `6.18` Substrate (`0001`–`0009`), ABI Handshake & `fdo.ko`

- **Decoupled `linux/substrate/6.18/` (`0001`–`0009`)**:
  - Dropped Mono Gateway `fman_memac.c` (`lynx_pcs_*`) BSP quirk from `0001`.
  - Decoupled VyOS `af_xdp_pool`/`dpaa_wgfp.o` build targets from `0004` (`dpaa/{Kconfig,Makefile}`) and added `__weak` no-op stubs (with prototypes) for `dpaa_wgfp_*` hooks in `0004`/`0005`.
  - Completed netdevice/flowtable/tunnel prerequisites in `0007` so `0008-nf-flow-offload-xfrm-interface.patch` applies cleanly to pristine `kernel.org` `6.18.68`.
  - Added **`0009-fdo-substrate-abi-and-ucode-override.patch`**: introduces `include/linux/fsl/fdo_substrate.h`, exports `fdo_get_substrate_info()` (`FDO_DPAA1_SUBSTRATE_MAGIC = 0x46444F31`, `VERSION = 1`, active loaded QEF version/source), and adds opt-in `fsl_dpaa_fman.ucode_override=<name>` (`request_firmware_direct()` + `crc32_no_comp` validation accepting `0x0413`/`0x0416` with DT fallback).
- **Linux `fdo.ko` (`linux/kmod/`)**:
  - Extracted the complete `fdo.ko` source + KUnit suite, wired `fdo_linux_hal.c` + `fdo_core_link.c` into `Kbuild`, added `include/fdo_wgfp_compat.h` (`__has_include`), and wired `fdo_main.c` to verify `fdo_get_substrate_info()` at module load (`fdo_init()`).
- **UAPI, Tools & Packaging**:
  - Extracted `uapi/fdo.yaml`, `uapi/include/uapi/linux/fdo/fdo.h`, OS-neutral `tools/fdo-check`, `tools/pcd-snapshot`, and `tools/fdo-ipfix-exporter`; authored `uapi/fdo_ioctl.h`, `uapi/fdo_cap_schema_v1.json`, and pure-C99 `tools/fdo-ctl/` (`libmnl`).
  - Added Debian (`packaging/debian/build-fdo-tools-deb.sh`), OpenWrt (`packaging/openwrt/`), OPNsense (`packaging/opnsense/`), FreeBSD Path A (`freebsd-16`) & Path B (`opnsense-26.7`) scaffolds, and clean-room silicon documentation in `docs/`.

### 2.4 Passing Stage 1 Verification Evidence

| Check | Result |
|---|---|
| `tests/test_freestanding_compile.sh` | **PASS** — 18 `core/` C99 units compiled with `-std=c99 -ffreestanding -O2 -Wall -Wextra -Werror -Wstrict-prototypes -Wmissing-prototypes`, zero OS/libc headers |
| `tests/test_keygen_crc64` | **PASS** — RM self-test `0x66A2364420E6C605`, `F-307` silicon bucket `0x507f`, 50B/16B keys, 9,000 randomized CRC-64 checks, 32-scheme S0 protection |
| `tests/test_fe_opcodes` | **PASS** — exact 210 wire structs, `0x14` PPPoE, 16B ehash stride, Bucket 0 guard, `< 4 GiB` DMA32 bounds |
| `tests/test_qef_crc32` | **PASS** — `blob[236..238]` version, `wcount`/`code_off`, `crc32_no_comp`, `0x0413` & `0x0416` accepted, corruption rejected |
| `tests/test_dual_ucode` | **PASS** — `FMPL_GCR = 0xC0500002`, `RCCB 0x34` / `RPSO 0x2C` sentinel intact, `X7 0x010EC0E0`, `106` zero-210-write guardrails, Risk #13 guard |
| `tests/emulator/test_dual_ucode_emulator.py` | **PASS** — `libfdo_core.so` FFI verified against live `fman_emu.soc.Ls1046a("mono-gateway-dk")` (`CRC-64` cross-check + `FMPL_GCR = 0xC0500002`) |
| `tools/fdo-ctl` + `build-fdo-tools-deb.sh` | **PASS** — pure-C99 `-Werror` binary + valid `fdo-tools_1.0.0_arm64.deb` |
| Pristine `linux-6.18.68` + `0001`–`0009` + `linux/kmod/fdo.ko` | **PASS** — all 9 patches apply cleanly via `git apply --3way`; `fman`, `dpaa`, `qbman`, `caam`, `net/core`, `nf_flow_table`, `net/xfrm`, and all 19 objects of `fdo.ko` compile and link with **0 missing symbols** across all 71 DPAA/FMan/CAAM/substrate imports |

---

## 3. Next Stages for VyOS Frontier Cutover

The remaining work is structured into **five VyOS cutover workstreams (W1–W5)** plus **one post-cutover multi-OS expansion workstream (W6)** so VyOS Frontier does not wait on OpenWrt or FreeBSD.

```mermaid
flowchart LR
    W1["W1 (Stage 2 / Option B):<br/>Migrate 0002 into core/ +<br/>wire linux/kmod to core/"] --> W2["W2: Add linux/substrate/7.4/<br/>(VyOS trixie)"]
    W2 --> W3["W3: Add FDO_SOURCE=in-tree|external<br/>seam in vyos-ls1046a-build"]
    W3 --> W4["W4: Shadow-build &<br/>cold-boot qualify both channels"]
    W4 --> W5["W5: Flip default, soak 1 release,<br/>delete in-tree FDO copies"]
    W5 -. "post-cutover" .-> W6["W6: 106/108 tier, OpenWrt 6.12,<br/>FreeBSD/OPNsense, Gate 0 BSD"]
```

### W1 (Stage 2 / Option B) — Migrate `fman_pcd*.c` into `core/` & Retire `0002`

- [x] **Implement all 23 `struct fdo_hal_ops` callbacks in `linux/kmod/fdo_linux_hal.c`** (`muram_alloc`/`muram_free`/`muram_largest_free`, `dma_sync_for_device`, `port_get_info`/`port_quiesce_rx`/`port_resume_rx`, `hc_inv0_sync`, `bman_drain_hw_fq`, `lock_irqsave`/`unlock_irqrestore`, plus substrate CCSR/MURAM exports in `0009`) and instantiate `struct fdo_linux_core` in `fdo_hw_pcd_bringup()`.
- [x] **Slice 1 — Policer (`FMPL`) migrated to freestanding `core/src/common/fdo_plcr.c` and wired live in `linux/kmod/fdo_hw.c`:**
  - Full RM §8.7 indirect 16-word profile window + `FMPL_PAR` GO/verify + 16.16 fixed-point rate math + `FMPL_PMR` window + live selective NIA update + counter reads.
  - `fdo_hw_sec_plcr_*` now runs 100% through `fdo_core` (**zero `fman_pcd_plcr_*` imports remain in `fdo.o`**; verified on pristine `6.18.68` with 84/84 imports resolving).
  - Verified by `tests/test_plcr_hw.c` and expanded `tests/emulator/test_dual_ucode_emulator.py` (`Ls1046a` FMPL PAR/PMR lifecycle).
- [x] **Expand `tools/fdo-ctl`**: added `flows` (`FDO_CMD_DUMP_FLOWS`) and `port-stats` (`FDO_CMD_GET_PORT_STATS`) subcommands in pure C99 (`libmnl`).
- [x] **Slice 2 — KeyGen (`FMKG_AR`) indirect register engine migrated to freestanding `core/src/common/fdo_keygen.c`:**
  - Implemented `FMKG_AR` indirect access (`SEL=0` 23-word scheme read/write/verify/SPC/`F-323` cold-boot reset, `SEL=1` `F-214` cls-plan0 pass-all, `SEL=2` MSB-first port partition bind/unbind), `F-259` 50B dual-lane GEC builder, and `B7a`/`F-255` L2 scheme builder.
  - Verified by `tests/test_keygen_hw.c` AND live packet execution in `tests/emulator/test_dual_ucode_emulator.py` (`fman_emu.soc.Ls1046a` Hard Parser + KeyGen extracts bit-exact 50/50-byte keys & 64-bit CRC-64 digests on real IPv4/TCP and VLAN+IPv6/UDP frames, `SPC=2`, clean `F-323` teardown).
- [x] **Slice 3 — FE-VM MURAM pool, per-port FM_CTL params page, and DDR ehash slab engine migrated to freestanding `core/src/ucode_210/fdo_210_ehash_tbl.c`:**
  - Implemented per-PCD internal buffer pool (`32 KiB + 256B global_mem + 256B stats scratch + 288B F-262 frag/F-328 DSCP->FQID`), `F-354` DSCP->PCP 8-byte compile & SEC-counter-safe MURAM publish, `en_exthash_node` 4-word root AD / `FE_ENTER` AD / FE descriptor encoders, and per-port FM_CTL workspace (`+0x54`/`+0x58`) with `F-310` fail-closed `INV0` SYNC teardown.
  - Implemented freestanding DDR ehash slab (512B flow blocks + 256B `F-269` cumulative collision node chains + `F-219` duplicate key eviction + `F-254`/`F-256`/`F-271` `INV0` SYNC retry & quarantine recovery + `F-314`/`X16` lock-free stats/timestamp reader + full drain).
  - Fixed `F-262`/`F-344`/`F-358` `ENQUEUE_PKT` word2 (`+12`) and `PREEMPTIVE_CHECKS` (`mtu_offset`/`op_mask`) wire offsets in `fdo_210_fe_emit.c` to match proven silicon (`fman_pcd.c:3912-3924`).
  - Verified by `tests/test_ehash_lifecycle.c` and live emulated `soc.fman.muram` lifecycle tests in `tests/emulator/test_dual_ucode_emulator.py`.
- [x] **Automated CI verification hardened:**
  - Live `kernel.org/releases.json` daily + PR ARM64 cross-compile matrix (`lts-6.18`, `lts-6.12`, `latest-stable`, auto-deduplicated `mainline-rc` canary) via `scripts/resolve-kernel.py` and `scripts/verify-substrate.sh`.
  - Read-only Coccinelle (`spatch`) silicon invariant checker (`scripts/cocci/`, `make cocci-check`) with built-in negative self-tests enforcing `GFP_DMA32`, MMIO `memcpy_toio`/`memset_io` discipline, and lock/unlock return balance.
- [x] **Slice 4A — Remaining freestanding silicon blocks migrated into `core/` (`48f14ebec318`):**
  - HC `INV0` SYNC (`core/include/fdo_core/fdo_hc.h`, `core/src/common/fdo_hc_sync.c`: `F-285` 140B `t_HcFrame` encoder/verifier + `F-293` permanent `inv0_faulted` latch).
  - Inline IPsec O/H `0x05` (`core/include/fdo_core/fdo_210_ipsec_oh.h`, `core/src/ucode_210/fdo_210_ipsec_oh.c`: `W1-1..W1-7`, `F-343` 16-SPI NAT-T slot table with barrier-before-SPI-clear, `F-342` post-SEC frag context).
  - Multicast replication (`core/include/fdo_core/fdo_210_mc.h`, `core/src/ucode_210/fdo_210_mc.c`: `F-355` member/root encoders + atomic 64-bit pointer swap).
  - Live `210` backend (`core/src/ucode_210/fdo_210_backend.c`: MURAM `int_buf`, per-port DDR ehash slab, `FMKG_AR` schemes, S0 capture/restore, `F-293` retention, `W4-2`/`W4-3` `fdo_core_port_recover()`).
  - Verified by `tests/test_ipsec_mc_hc.c` (19 freestanding C99 units, 9/9 unit + ASan/UBSan tests) and extended `tests/emulator/test_dual_ucode_emulator.py` (HC/MC/port-`0x10` S0-diff == 0 on live `fman_emu.soc.Ls1046a`).
- [x] **Slice 4B — `0002-fman-pcd-post-fixup-subsystem.patch` retired from both `6.18` and `7.4`:**
  - Moved the PCD runtime out of the kernel patch stack into out-of-tree `linux/kmod/pcd/` (with `fman_pcd_plcr_core.c` delegating all policer ops to freestanding `core/src/common/fdo_plcr.c` and `fdo_pcd_shim_provider.c` registering `struct fdo_pcd_ops` with the thin in-kernel `fman_pcd_shim.c` in `0009`).
  - Deleted `linux/substrate/{6.18,7.4}/0002-fman-pcd-post-fixup-subsystem.patch` (~26K LOC removed across both kernel series), dropped `CONFIG_FSL_FMAN_PCD`, and removed the obsolete `reference-pcd-snapshot/` directory.
  - Hardened `scripts/verify-substrate.sh` to enforce **0 in-kernel `fman_pcd_*` imports** in `fdo.o` and 100% `__export_symbol_*` resolution across all substrate imports (verified on both `6.18` and `7.4`).
- [x] **`vmlinux` link gap left by Slice 4B fixed:**
  - Built-in `dpaa_fman_caps.c` still called `fman_pcd_hm_install`, `fman_pcd_hm_destroy`, `fman_pcd_kg_port_attach_cc` and `fman_pcd_kg_port_detach_cc`, which only `fdo.ko` defines, so a kernel with substrate `0009` did not link. The old check built archives and `fdo.o` only, so it missed this.
  - The four calls now go through `struct fdo_pcd_ops` (21 ops) and the `fman_pcd_shim.c` wrappers in `0009` for `6.18` and `7.4`.
  - `scripts/verify-substrate.sh --full-module` links `vmlinux` plus all modules, builds `fdo.ko` through modpost and checks its vermagic. CI runs it on push, schedule and manual runs. Verified on Linux `6.18.71` and `7.4`; the pre-fix `6.18` substrate fails with the four undefined references.
- [x] **Unified OS-Neutral Observability & Instrumentation API (`docs/telemetry-api.md`):**
  - Freestanding `core/include/fdo_core/fdo_telemetry.h` + `core/src/common/fdo_telemetry.c` (`fdo_health_collect_core()`, deterministic `fdo_health_eval()` with 11 reason bits, port/QoS/QBMan telemetry structs, 100% `gcov` line coverage in `tests/test_telemetry.c`).
  - Additive UAPI (`uapi/fdo.yaml`, canonical `uapi/include/uapi/linux/fdo/fdo.h`, FreeBSD `uapi/fdo_ioctl.h`) exposing `GET_HEALTH`, `GET_HW_PORTS`, `GET_QOS_STATS`, `GET_QBMAN_STATS`, `DUMP_SAS`/`FLUSH_SAS`, runtime `FDO_CAP_*`, and `FDO_MCGRP_EVENTS` broadcasts (`READY`, `GOING_DOWN`, `PORT_ENGAGED`/`DISENGAGED`, `SA_ADDED`/`REMOVED`).
  - Pure-C99 `tools/fdo-ctl` (`--json`, `summary`, `watch [--count N]`, `health`, `hw-ports`, `qos`, `qbman`, `sas`, `flows`, `port-stats`) with zero Python dependencies.

**Exit gate W1: build gate passed; runtime wiring incomplete.** `0002` is deleted from `6.18` and `7.4`, `fdo.o` has 0 in-kernel `fman_pcd_*` imports, 97/97 substrate imports resolve with `KCFLAGS="-Werror"`, `vmlinux` and `fdo.ko` link on both series, and `make check` + `make test-asan` + `make test-emulator` pass. Linux still programs PCD through the legacy provider in `linux/kmod/pcd/`, and bring-up continues if the portable core fails; moving the runtime onto `core/` is still open. Nothing here has run on hardware yet.

### W2 — Add `linux/substrate/7.4/` (VyOS Frontier `trixie`)

- [x] Generated and verified `linux/substrate/7.4/` (`0001`–`0009` + `series` + `README.md`) against pristine `kernel.org` Linux `7.4` (zero-fuzz `git apply`, `fdo_get_substrate_info()` ABI handshake, CCSR/MURAM HAL exports, `fsl_dpaa_fman.ucode_override`, `<linux/hex.h>`, `4034`+`4036` XFRM, `181` 7.x VLAN PCP, `4100` XFRM interface).
- [x] Merged `trixie` Linux `7.4` compatibility layer (`linux/kmod/include/fdo_neigh_compat.h` + `LINUX_VERSION_CODE`-guarded `dev_fill_forward_path` / `out.ifidx` / `arp_table` / `nd_table` helpers) into single-source `linux/kmod/`.
- [x] Verified single-source `linux/kmod/fdo.o` compiles with zero warnings and **0 missing symbols** (84/84 imports, 0 `fman_pcd_plcr_*` imports) on **both** pristine Linux `7.4` (`trixie`) and Linux `6.18.68` (`rolling`).

### W3 — Wire Zero-Disruption Seams into `vyos-ls1046a-build` (Both `rolling` & `trixie`)

All non-FDO VyOS enhancements (VPP AF_XDP, WGFP, Tailscale/ML-KEM, PQ crypto, Suricata, DNS blocklists, VyView, Mono Gateway BSP) remain untouched in `vyos-ls1046a-build`.

- [ ] Fold settled `bin/kernel-fixups/F_*.py` fixups via `bin/kernel-roundtrip.sh` (verify byte-identical assembled tree).
- [ ] Partition `kernel/common/patches/board/series` into `boards/ls1046a/kernel/patches/bsp/` and `boards/ls1046a/kernel/patches/vyos-fastpath/`.
- [ ] Add channel-common **`boards/ls1046a/fdo.lock`** (`FDO_REPO`, `FDO_COMMIT`, `FDO_VERSION`) and **`bin/fetch-fdo.sh`** on both `rolling` and `trixie` (no git submodules).
- [ ] Add opt-in **`FDO_SOURCE=in-tree|external`** (defaulting to **`in-tree`**) in `bin/ci-setup-kernel.sh`, `bin/ci-build-oot-kmods.sh`, `bin/ci-build-iso.sh`, and `bin/dev-build.sh`:
  - `FDO_SOURCE=in-tree` (default): executes the existing shipping pipeline verbatim.
  - `FDO_SOURCE=external`: fetches `hw-offload/fdo` at `FDO_COMMIT`, applies `work/src/fdo/linux/substrate/${KERNEL_SERIES}/series` on top of `bsp + vyos-fastpath`, builds & MOK/ML-DSA signs `fdo.ko` into `vyos-fdo-modules-<kver>.deb`, and builds/installs `fdo-tools_<ver>_arm64.deb` (preserving `/usr/local/bin/{fdo-check,pcd-snapshot,fdo-ipfix-exporter}` and `/usr/share/ynl/specs/fdo.yaml`).

### W4 — Shadow-Build & Cold-Boot DUT Qualification (Both Channels)

- [ ] Before each shadow build, sync any FDO-owned fixes landed after the channel tips in `SYNC_BASELINE`.
  - `scripts/check-channel-drift.py` lists FDO-owned Frontier commits after `SYNC_BASELINE` on each channel and checks that vendored files (`tools/fdo-check/frontier_capability.py`) still match both channels byte for byte. It exits 0 when in sync, 1 on drift, 2 on error; the `channel-drift` CI job runs it.
  - The current sync includes the IPv6 multicast routing table and administratively down port fixes from `rolling` `7a3a1bad` and `trixie` `d10be786`. The `rolling` Linux 6.18 software multicast timestamp fix stays in Frontier and must still be applied in its external build path.
- [ ] Iterate in the lab with `FDO_SOURCE=external bin/dev-build.sh kernel` on cold-booted DUTs, confirming `pcd-snapshot diff` == 0 across S0 <-> S1 and coexistence with VPP AF_XDP (`S2`) and WGFP.
- [ ] Run manual CI ISO builds with `FDO_SOURCE=external` on both `rolling` (`6.18.x`) and `trixie` (`7.4.x`), passing `bin/ci-verify-iso-manifest.py` and all 7 mandatory exact-ISO release gates (`bin/qualify-iso.py`) A/B against `FDO_SOURCE=in-tree`.

### W5 — Atomic Cutover, Paired Release Soak & Cleanup

- [ ] Flip `FDO_SOURCE` default from `in-tree` to `external` in `boards/ls1046a/board.env` on both `rolling` and `trixie`.
- [ ] Ship and soak one full paired release (`rolling` -> `main` + `trixie`) on hardware.
- [ ] Delete retired in-tree FDO duplicates in `vyos-ls1046a-build` (`kernel/fdo/`, in-kernel `fman_pcd*.c`, retired FDO fixups, migrated `board/scripts/{fdo-check,pcd-snapshot,fdo-ipfix-exporter.py}`, and the `FDO_SOURCE=in-tree` branch in `bin/ci-*.sh`).

### W6 — Post-Cutover Expansion (Does Not Block VyOS Cutover)

- [ ] **Gate 0 Licensing & Provenance Sign-Off (`LICENSING.md`)**: complete copyright-holder and clean-room audit before applying dual BSD/GPL SPDX headers to `core/`, `uapi/`, and `tools/fdo-ctl/`.
- [ ] **Dual-Microcode `106.4.18` / `108.4.9` Hardware Validation**: cold-boot DUT verification of Tier 106-A (RSS + `T-FR-X7` L4CV/hash + FMPL + CEETM), Tier 106-B (Soft Parser + masked CC ACLs), and opt-in Tier 106-C (MURAM CC+HM cache), plus boot-time volatile IRAM override.
- [x] **OpenWrt `6.12` LTS substrate**: `linux/substrate/6.18/` backported to `linux/substrate/6.12/` (same patch split, verified on `6.12.124` with `--full-module`; `lts-6.12` CI hard gate).
- [ ] **OpenWrt `6.12` packaging**: validate `packaging/openwrt/` in the OpenWrt `layerscape/armv8_64b` SDK and on hardware.
- [ ] **FreeBSD / OPNsense**: implement `freebsd/kmod/{fdo_freebsd_main,fdo_freebsd_pf,fdo_freebsd_rx_assist,fdo_freebsd_ctl}.c` and substrates for Path A (`freebsd-16` non-NCSW `sys/dev/dpaa`, recommended) and/or Path B (`opnsense-26.7` FreeBSD 15.1 with NCSW PCD handoff).

---

## 4. Day-to-Day Workflow After Cutover

| Type of Change | Where You Work | How VyOS Frontier Consumes It |
|---|---|---|
| Hardware offload bug fix or new FE-VM / PCD feature (NAT, VLAN, PPPoE, IPsec, CEETM, IPFIX, `fdo.ko`) | `hw-offload/fdo` (PR + `make check` + `make test-emulator`) | Bump `FDO_COMMIT` in `vyos-ls1046a-build/boards/ls1046a/fdo.lock` on `rolling` and `trixie`, then qualify ISO |
| VyOS CLI syntax, op-mode, VyView, VPP AF_XDP, WGFP, Tailscale/ML-KEM, PQ crypto, Suricata, DNS blocklists, Mono Gateway DTS/thermal/LEDs | `hw-offload/vyos-ls1046a-build` directly | Zero changes to `hw-offload/fdo` |
| Kernel major upgrade on `trixie` (e.g., `7.4` -> `7.5`) | Add `linux/substrate/7.5/` in `hw-offload/fdo` (small hook stack once `0002` is retired) | Bump `FDO_COMMIT` in `trixie`'s `boards/ls1046a/fdo.lock` |
