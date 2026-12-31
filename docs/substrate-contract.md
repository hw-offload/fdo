# DPAA1 OS Substrate Contract & Zero-Disruption Strangler Rollout

## 1. Substrate Invariants (`FDO_DPAA1_SUBSTRATE_MAGIC = 0x46444F31`)

Every OS DPAA1 substrate (`linux/substrate/<kver>/`, `freebsd/substrate/<target>/`) MUST export `fdo_get_substrate_info()` and enforce:

1. **384 KiB MURAM Budget & 64 KiB PCD Reservation**: Reserve `65536` bytes (`gen_pool` order-8 on Linux, `vmem(9)` on FreeBSD) for PCD and report both `muram_pcd_free_bytes` and `muram_pcd_largest_free` (Risk #13 guard).
2. **RX Buffer Geometry**: Order-0 / 4 KiB RX pools (`F-222`), 256-byte start alignment (`A6-LOSS`, `fmbm_rebm = 0x01000000`), uniform prefix headroom covering 32-byte `FM_PR` + 8-byte KeyGen hash + worst-case `+22 B` VLAN+PPPoE / `+40 B` L3 tunnel growth.
3. **Offload TX FQ (`LFQ_HW`)**: No-confirm TX FQs with `context_a = 0x9a000000c0000000` (`EBD=1`), **QMan WQ6** (`F-199`), **shared per-port frame-mode CGR** (`F-316`), arm64 `PFDR` cache-clean (`F-338`), and synchronous port quiesce + `INV0` SYNC + FQ drain on stop / MTU change / unload.
4. **Volatile IRAM Reload & Optional Override**: Reload U-Boot DT QEF after `clear_iram()` (`0117`), optionally accept validated override QEF (initramfs on Linux via `fsl_dpaa_fman.ucode_override=<name>` in `0009-fdo-substrate-abi-and-ucode-override.patch`; `firmware_get(9)` on FreeBSD), validate with U-Boot `crc32_no_comp` accepting `soc_model` `0x0413`/`0x0416`, and publish the **actually loaded** version and source in `fdo_substrate_info` (`include/linux/fsl/fdo_substrate.h`).
5. **KeyGen Scheme Handoff & O/H Ports**: Expose S0 RSS scheme ID for clean graft/restore, O/H `0x02` (HC `INV0` SYNC) and O/H `0x05` (inline IPsec / post-SEC frag with `FMQM_PnC[EN]`), CEETM, and CAAM QI SA helpers.

## 2. Zero-Disruption Strangler-Fig Rollout for VyOS Frontier

To adopt `hw-offload/fdo` in `hw-offload/vyos-ls1046a-build` without disrupting `rolling`, `trixie`, or `main`:

1. **Develop & verify offline in `hw-offload/fdo`**: Pass `make check` (`-ffreestanding -Werror`, golden CRC-64/KeyGen/FE-VM/QEF tests, `fdo-ctl`), `make test-emulator`, and out-of-tree `fdo.ko` compile against assembled kernel trees. Track upstream fixes via `SYNC_BASELINE`.
2. **Land purely additive seams in `vyos-ls1046a-build`**:
   - Fold settled `bin/kernel-fixups/F_*.py` via `bin/kernel-roundtrip.sh` (byte-identical assembled tree).
   - Export `fdo_get_substrate_info()` from the DPAA1 driver.
   - Add `boards/ls1046a/fdo.lock` + `bin/fetch-fdo.sh` behind an opt-in switch `FDO_SOURCE=in-tree` (default) vs `FDO_SOURCE=external`.
3. **Shadow-build & cold-boot qualify `FDO_SOURCE=external`**: Run `FDO_SOURCE=external bin/dev-build.sh kernel` and manual CI dispatches on both `rolling` (`6.18`) and `trixie` (`7.4`), passing full `bin/qualify-iso.py` A/B against `FDO_SOURCE=in-tree`.
4. **Flip default & soak**: Change `boards/ls1046a/board.env` default to `external`, ship one paired release (`rolling` -> `main` + `trixie`), then remove retired in-tree FDO copies in a single cleanup commit.
