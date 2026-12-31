# hw-offload/fdo — Standalone Cross-OS DPAA1 Hardware Offload Stack

FDO (FMan DPAA1 Offload) is a kernel-authoritative hardware offload stack for NXP QorIQ LS1046A / FMan v3 DPAA1 silicon, extracted from `hw-offload/vyos-ls1046a-build` (VyOS Frontier) for multi-OS reuse across:

- **VyOS Frontier** (`rolling` Linux 6.18.x, `trixie` Linux 7.4.x)
- **OpenWrt** (`layerscape/armv8_64b`, Linux 6.12 LTS)
- **FreeBSD / OPNsense** (Path A: FreeBSD 16 non-NCSW `sys/dev/dpaa`; Path B: FreeBSD 15.1 / OPNsense 26.7 with NCSW PCD handoff)

## Architecture

- **`core/`** — Freestanding C99 silicon engine (`-ffreestanding`, zero `<linux/*>` or `<sys/*>` headers): KeyGen 32-scheme & 50B/16B key serialization, reflected ECMA-182 CRC-64, 384 KiB MURAM / 64 KiB PCD budget & Risk #13 fragmentation guard, QEF container `crc32_no_comp` validator, dual-microcode dispatch (`210.10.1` DDR ehash + FE-VM vs `106.4.18`/`108.4.9` assisted tiers), FMPL policer, HC `INV0` SYNC, and S0 atomic rollback.
- **`uapi/`** — Generic Netlink YNL schema (`fdo.yaml`), Linux UAPI header, FreeBSD `fdo_ioctl.h`, and `T-FR-P2` JSON v1 capability schema.
- **`linux/`** — Versioned DPAA1 substrate patch series (`linux/substrate/{6.12,6.18,7.4}/`) and out-of-tree `fdo.ko` (`linux/kmod/`).
- **`freebsd/`** — FreeBSD DPAA1 + `pf` substrate scaffolds (`freebsd/substrate/{freebsd-16,opnsense-26.7}/`) and `freebsd/kmod/`.
- **`tools/`** — Pure C99 `fdo-ctl` (`libmnl`), `fdo-check`, `pcd-snapshot`, and `fdo-ipfix-exporter`.
- **`tests/`** — Freestanding compile gate, golden CRC-64 / KeyGen / FE-VM / QEF CRC-32 tests, and `fman-emulator` Python `ctypes` bridge.
- **`packaging/`** — Debian (`fdo-tools`), OpenWrt (`kmod-fdo` + `fdo-ctl` + `fw4`), and OPNsense (`opnsense-deps`) build overlays.

## Quick Verification

```bash
make check          # freestanding compile + golden unit tests + fdo-ctl C99 build
make test-emulator  # run Python ctypes bridge against fman-emulator (if installed)
```

See [`docs/EXTRACTION-STATUS-AND-ROADMAP.md`](docs/EXTRACTION-STATUS-AND-ROADMAP.md) for what has been completed and the remaining VyOS cutover roadmap, [`docs/architecture.md`](docs/architecture.md) for the full design spec, and [`LICENSING.md`](LICENSING.md) for Gate 0 provenance status.
