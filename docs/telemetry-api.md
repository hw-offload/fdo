# FDO Unified Observability & Telemetry API

FDO exposes a complete, OS-neutral introspection API so any downstream OS (VyOS / VyView, OpenWrt `ubus`/LuCI, FreeBSD / OPNsense `sysctl`/GUI, Prometheus/SNMP/IPFIX exporters) can inspect every hardware block without scraping `debugfs` or kernel module parameters.

## Transport Surfaces

| OS | Transport | Schema / Header |
|---|---|---|
| **Linux / VyOS / OpenWrt** | Generic Netlink family `"fdo"` (`v1`) + `fdo-ctl` (`libmnl`) | `uapi/fdo.yaml`, `uapi/include/uapi/linux/fdo/fdo.h` |
| **FreeBSD / OPNsense** | `/dev/fdo` ioctl (and FreeBSD `NETLINK_GENERIC`) | `uapi/fdo_ioctl.h`, `core/include/fdo_core/fdo_telemetry.h` |
| **In-Kernel / Freestanding Core** | C99 structs + deterministic verdict engine | `core/include/fdo_core/fdo_telemetry.h`, `core/src/common/fdo_telemetry.c` |

## Complete Command Matrix

| YNL Command | FreeBSD ioctl | `fdo-ctl` CLI | Subsystems Covered |
|---|---|---|---|
| `get-info` | `FDO_IOC_GET_INFO` | `fdo-ctl info` | Driver/ucode rev, truthful runtime capability bitmask (`IPV4`, `IPV6`, `NAT`, `PAT`, `VLAN`, `BRIDGE`, `PPPOE`, `ESP_OFFLOAD`, `POLICER`, `MULTICAST`, `TUNNEL`, `CEETM`, `UCODE_210`/`106`), flow counts, policy epoch, 8 SW-fallback reason counters |
| `get-muram` | `FDO_IOC_GET_MURAM` | `fdo-ctl muram` | 384 KiB MURAM / 64 KiB PCD arena total, free, and flow-table bytes |
| `get-health` | `FDO_IOC_GET_HEALTH` | `fdo-ctl health` | Unified silicon verdict (`OK` / `DEGRADED` / `FAULTED` + 11-bit reason mask), FMan FPM port/task status, HC `INV0` SYNC counters & `F-293` latch, `ehash_sync_*`, `fe_disengage_retained`, `F-256`/`F-269`/`F-355` quarantine counts, BMan probe/depletion/timeouts/BPIDs, QMan congested CGRs & ERN, IPsec SA summary + steer errors + relabelled + O/H `0x05` discards, multicast & tunnel counters |
| `get-hw-ports` | `FDO_IOC_GET_HW_PORT` | `fdo-ctl hw-ports` | Per-port FMan RX/TX BMI stats (`rx_frames`, `rx_bad`, `rx_large`, `rx_filtered`, `rx_discard`, `rx_dma_err`, `rx_out_of_buffers`, `tx_frames`, `tx_discard`, `tx_len_err`, `tx_unsupp_fmt`, `stats_en`), active tnums, engage/family/retained state, `LFQ_HW` FQID + live queued frames/bytes, and O/H `0x05` discards |
| `get-qos-stats` | `FDO_IOC_GET_QOS` | `fdo-ctl qos` | FMPL hardware policers (profile ID, green/yellow/red packets, red drops) and per-port QMan CEETM status (`active`, `dscp_map`, CQ dequeue / CCG reject counters). RED offload status is optional; an absent attribute means unknown, not disabled. |
| `get-qbman-stats` | `FDO_IOC_GET_QBMAN` | `fdo-ctl qbman` | BMan pools (`ipsec-steer-pool`, `fman-frag-pool`, BPID, seeded count, release timeouts), every congested QMan CGR across `0..255`, and FDO QMan FQs (`fman-hc-tx`, per-port `lfq-hw-*`, `ceetm-*`) with live `qman_query_fq_np()` state, frame count, byte count, and ERN errors |
| `get-port-stats` | — | `fdo-ctl port-stats` | Per-interface disjoint HW vs CPU RX/TX packet & byte split |
| `dump-flows` / `get-flow` / `flush-flows` | `FDO_IOC_FLUSH_FLOWS` | `fdo-ctl flows` / `flush-flows` | Full offloaded flow table (5-tuple, NAT/PAT, HW flow ID, packets, bytes, timestamps) |
| `dump-sas` / `flush-sas` | `FDO_IOC_FLUSH_SAS` | `fdo-ctl sas` / `flush-sas` | Live CAAM/XFRM offloaded IPsec SAs (`hw_sa_id`, `spi`, `family`, `dst`, `reqid`, `dir`, `packets`, `bytes`) |
| `engage` / `disengage` | `FDO_IOC_ENGAGE` / `DISENGAGE` | `fdo-ctl engage` / `disengage` | Per-port S0 <-> S1 dataplane transitions |
| *(composite)* | — | `fdo-ctl [--json] summary` | One-shot full-system snapshot (`info`, `muram`, `health`, `hw-ports`, `qos`, `qbman`, `sas`) |
| `FDO_MCGRP_EVENTS` | — | `fdo-ctl [--json] watch [--count N]` | Live multicast event stream (`READY`, `GOING_DOWN`, `PORT_ENGAGED`/`DISENGAGED`, `SA_ADDED`/`REMOVED`, health alarms) |

Every read subcommand in `fdo-ctl` supports `--json` (strict RFC 8259 JSON, or NDJSON for `watch`) with zero Python dependencies so OpenWrt `ubus`/LuCI, VyView, Prometheus collectors, and OPNsense scripts can consume hardware telemetry directly.

## Asynchronous Multicast Events (`FDO_MCGRP_EVENTS`)

`fdo.ko` broadcasts `FDO_ATTR_EVENT` messages to the `events` multicast group with nanosecond timestamp, reason code, and message string on:
- `FDO_EVENT_READY` / `FDO_EVENT_GOING_DOWN` (module lifecycle)
- `FDO_EVENT_PORT_ENGAGED` / `FDO_EVENT_PORT_DISENGAGED` (port transitions)
- `FDO_EVENT_SA_ADDED` / `FDO_EVENT_SA_REMOVED` (IPsec SA hardware add/delete)
- `FDO_EVENT_UCODE_ERROR`, `FDO_EVENT_HEALTH_DEGRADED`, `FDO_EVENT_HEALTH_FAULTED` (silicon alarms)

## Deterministic Health Verdict (`fdo_health_eval()`)

All OS targets share the freestanding `core/src/common/fdo_telemetry.c` evaluator:
- **`FAULTED`** (`verdict = 2`): any of `FDO_HLTH_F_HC_FAULTED` (`F-293`), `FDO_HLTH_F_SYNC_WEDGED`, `FDO_HLTH_F_INSERT_TIMEOUT` (`F-288`), or `FDO_HLTH_F_FE_RETAINED` (`F-289`).
- **`DEGRADED`** (`verdict = 1`): free PCD MURAM `< 4 KiB`, BMan release timeout or pool depletion, any QMan CGR congested, IPsec SEC steer errors, non-empty quarantine lists, or HC error/timeout/bad-seq frames.
- **`OK`** (`verdict = 0`): all flags clear.
