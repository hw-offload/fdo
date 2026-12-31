# FDO — Out-of-Tree Linux Kernel Module (`fdo.ko`)

`linux/kmod/` builds the Linux `fdo.ko` kernel module against any LS1046A kernel carrying the matching `linux/substrate/<kver>/` patch series (e.g., `linux/substrate/6.18/`).

## Key Components

| File | Role |
|---|---|
| `Kbuild` | Compiles Linux glue + freestanding `../../core/src/**/*.c` (via `fdo_core_link.c` with `-DFDO_NO_STDINC_TYPES -include linux/types.h`) into `fdo.ko` |
| `Makefile` | Out-of-tree wrapper (`make`, `make sign`, `make install`, `make clean`) |
| `fdo_main.c` | Module init/exit, load-time `fdo_get_substrate_info()` ABI handshake (`FDO_DPAA1_SUBSTRATE_MAGIC`/`VERSION`), reverse-order subsystem unwind |
| `fdo_linux_hal.c` | `struct fdo_hal_ops` adapter over Linux MMIO, DMA32, MURAM, and port quiesce hooks |
| `fdo_flow_offload.c`, `fdo_hw.c`, `fdo_bridge.c`, `fdo_neigh.c`, `fdo_xfrm.c`, `fdo_caam.c`, `fdo_mcast.c` | Linux `nf_flowtable`, switchdev bridge, neighbor/FIB, IPsec XFRM/CAAM QI, and multicast offload hooks |
| `fdo_genl.c`, `fdo_genl_attr.c` | Generic Netlink (`fdo` family) control and telemetry interface matching `uapi/fdo.yaml` |
| `include/fdo_wgfp_compat.h` | Optional WireGuard fastpath compatibility header (`__has_include(<linux/fsl/dpaa_wgfp.h>)`) so `fdo.ko` builds on both vanilla/OpenWrt and VyOS kernels |
| `tests/` | KUnit test suite (`fdo_kunit.ko`) |

## Build

```bash
make KDIR=/path/to/linux-6.18 \
     ARCH=arm64 CROSS_COMPILE=aarch64-linux-gnu-
```

When building natively on ARM64, omit `CROSS_COMPILE`:

```bash
make KDIR=/path/to/linux-6.18 ARCH=arm64
```

## Module Signing

On kernels built with `CONFIG_MODULE_SIG_FORCE=y` (such as VyOS Frontier), `fdo.ko` must be signed by a key trusted by the kernel's `.builtin_trusted_keys` ring:

```bash
make KDIR=/path/to/linux-6.18 ARCH=arm64 sign
```

Or explicitly via `$KDIR/scripts/sign-file`:

```bash
"$KDIR/scripts/sign-file" sha512 \
    /path/to/signing_key.pem /path/to/signing_key.x509 \
    fdo.ko
```

## Runtime Smoke Check

```bash
sudo insmod fdo.ko
sudo dmesg | grep 'fdo:'
fdo-ctl info
sudo rmmod fdo
```
