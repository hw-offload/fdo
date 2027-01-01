# Linux 6.12 LTS DPAA1 Substrate (OpenWrt `layerscape/armv8_64b`)

Backport of `linux/substrate/6.18/` onto pristine kernel.org Linux `6.12` LTS for
OpenWrt. The patch split, names, and order match the 6.18 series, plus one 6.12-only
upstream backport (0002), so
`linux/kmod/fdo.ko` stays single-source across 6.12, 6.18 and 7.4.

Verified on `6.12.124`:

```bash
./scripts/verify-substrate.sh --version 6.12.124 --substrate 6.12 \
    --source-url https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.124.tar.xz \
    --full-module
```

The series applies with `git apply --3way`, every patched subsystem builds
without warnings, `fdo.o` resolves all of its DPAA/FMan/QMan/BMan/CAAM/
substrate/nf_flow imports (0 missing), and vmlinux plus `fdo.ko` link and pass
modpost. CI tracks the newest 6.12 longterm release as the `lts-6.12` hard gate.

## Differences from the 6.18 series

| Area | 6.18 | 6.12 |
|------|------|------|
| Platform driver remove hook | `.remove` | `.remove_new` (unchanged upstream member) |
| Hardware timestamping | `ndo_hwtstamp_get/set` | upstream `ndo_eth_ioctl` kept |
| RSS hash fields | `get/set_rxfh_fields` | `ETHTOOL_GRXFH`/`ETHTOOL_SRXFH` in `get/set_rxnfc` |
| Flow path lookup, IPsec policy and XFRM interface hunks | `net/netfilter/nf_flow_table_path.c` | `net/netfilter/nft_flow_offload.c` |
| `flowi4_dscp` | present | `flowi4_tos = inet_dscp_to_dsfield(...)` |
| `flow_cls_common_offload.skip_sw` | upstream (6.13) | backported in 0004 (`include/net/flow_offload.h`, `tc_cls_common_offload_init()`), required by the CEETM DSCP filter |
| `NF_FLOW_CLOSING` TCP state | upstream (6.14) | backported in 0002 |
| `nf_flow_snat_policy_free()` | same module as its caller (`nf_flow_table_path.c`) | exported for `nft_flow_offload.ko` |
| NEIGH/XFRM tuple output ifindex (`tuple->ifidx`) | present (stable backport) | backported in 0007 (`nf_flow_table.h`, `flow_offload_fill_route()`, `nft_dev_forward_path()`) |

### TCP close handling

Linux 6.12.y has no `NF_FLOW_CLOSING`: a FIN or RST tears the flow down at
once. The 6.18 series builds its hardware-record close handling (early delete
at the first FIN/RST, the reused-tuple SYN guard, the LAST_ACK close fixup, and
the deferred delete after an add/stats job) on that state. Rather than emulate
it, `0002-nf-flowtable-closing-state-backport.patch` carries the upstream
commits, so the 0007 close path is the 6.18 code unchanged:

- `d9d7b489416d` netfilter: nft_flow_offload: clear tcp MAXACK flag before moving to slowpath
- `fdbaf5163331` netfilter: flowtable: add CLOSING state

Their prerequisites `03428ca5cee9` and follow-up `d2d31ea8cd80` are already in
6.12.y. 0002 is 6.12-only; Linux 6.14 and later carry both commits natively.

## Module compatibility

`fdo.ko` needs two compile-time shims on 6.12, both in `linux/kmod/`:

- `list_last_entry_or_null()` fallback in `pcd/fdo_fman_compat.h` (added to
  `<linux/list.h>` in 6.18).
- `xfrmdev_ops` state add/delete wrappers for kernels before 6.16, whose
  callbacks take no `struct net_device *` (`fdo_xfrm.c`).

## Not yet validated

- OpenWrt SDK build of `packaging/openwrt/` against this series.
- Hardware: no 6.12 image has been booted on an LS1046A board.
