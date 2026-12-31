# Dual-Microcode Capability Matrix (`106.4.18` / `108.4.9` vs `210.10.1`)

| Capability | `210.10.1` (`FDO_TIER_210_AUTONOMOUS`) | `106.4.18` / `108.4.9` (`FDO_TIER_106_ASSISTED`) | Notes |
|---|---|---|---|
| QEF container size / code words | 51,652 B / 12,851 words | 32,604 B (8,089w) / 37,560 B (9,328w) | `soc_model`: `0x0413` (`210`) vs `0x0416` (`106`/`108`); both valid on LS1046A |
| Trailer CRC-32 | `crc32_no_comp(0, blob, len-4)` | `crc32_no_comp(0, blob, len-4)` | Reflected poly `0xEDB88320`, init `0`, **no** final complement |
| DDR ehash autonomous forwarding | Supported (default 262,144 flows) | **Never emitted** (hard guardrail) | Zero per-flow MURAM on `210` |
| FE-VM packet edits (NAT/VLAN/QinQ/PPPoE/6in4/4in6) | Supported (`0x01`..`0x52`) | **Never emitted** | `0x11` never leads; `0x12` validates real ingress VID |
| Inline IPsec ESP + NAT-T (`O/H 0x05` + CAAM QI) | Supported | Tier-1 kernel CAAM crypto only | Post-SEC frag (`F-342`) + SEC policer (`F-344`) |
| KeyGen RSS & multi-queue steering | Supported | Tier 106-A (immediate) | 32 hardware KeyGen schemes |
| RX Parse-Result + `L4CV` + KeyGen hash SW assist | Supported (`T-FR-X7`) | Tier 106-A (immediate) | Reuses mainline `dpaa_eth` RX prefix & FreeBSD `mbuf` flags |
| FMPL 256-profile ingress policer (16 KiB PRAM) | Supported | Tier 106-A (immediate) | Separate 16 KiB SRAM; does not reduce 384 KiB MURAM |
| QMan CEETM hierarchical QoS (`LFQ_SW` / `LFQ_HW`) | Supported (`LFQ_HW` + `LFQ_SW`) | Tier 106-A (`LFQ_SW`) | Egress shaping on OS-transmitted queues |
| Soft Parser custom LCV steering (2 KiB SRAM) | Net-new (Phase 2B) | Tier 106-B (Phase 2B) | Separate 2 KiB SRAM; clean-room bytecode only |
| MURAM masked CC drop/steer ACLs | Exact-match via ehash | Tier 106-B (cold-boot DUT gated) | Standard RM §5.12 CC masked tables |
| Bounded MURAM CC+HM elephant cache | Unused (DDR ehash superior) | Tier 106-C (opt-in, off by default) | Gated behind cold-boot DUT proof & Risk #13 fragmentation guard |
| Hardware timestamp flow aging (Slot 19) | Supported (`X16`) | Unavailable (20/24 active slots) | Slot 19 is `210`-unique |
