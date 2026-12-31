/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * OS-neutral hardware observability and telemetry contracts for FDO.
 *
 * Strictly freestanding C99 (zero Linux or BSD OS headers) so Linux,
 * OpenWrt, and FreeBSD/OPNsense expose one consistent schema for FMan,
 * MURAM, HC INV0 SYNC, BMan, QMan, CEETM, Policer, CAAM/IPsec, multicast,
 * and tunnel subsystems.
 */
#ifndef FDO_CORE_TELEMETRY_H
#define FDO_CORE_TELEMETRY_H

#include "fdo_types.h"
#include "fdo_abi.h"

struct fdo_instance;

/* Wire-stable microcode tier values (matching enum fdo_ucode_tier) */
#define FDO_TELEM_TIER_UNKNOWN        0U
#define FDO_TELEM_TIER_106_ASSISTED   1U
#define FDO_TELEM_TIER_210_AUTONOMOUS 2U

enum fdo_health_verdict {
	FDO_HEALTH_OK       = 0,
	FDO_HEALTH_DEGRADED = 1,
	FDO_HEALTH_FAULTED  = 2,
};

/* Deterministic reason flags populated by fdo_health_eval() */
#define FDO_HLTH_F_HC_FAULTED          (1U << 0)  /* F-293 permanent INV0 fault latch */
#define FDO_HLTH_F_SYNC_WEDGED         (1U << 1)  /* ehash INV0 SYNC exhausted retries */
#define FDO_HLTH_F_INSERT_TIMEOUT      (1U << 2)  /* F-288 post-insert SYNC timeout */
#define FDO_HLTH_F_FE_RETAINED         (1U << 3)  /* F-289 disengage left FE state retained */
#define FDO_HLTH_F_MURAM_LOW           (1U << 4)  /* free PCD MURAM < 4 KiB */
#define FDO_HLTH_F_BMAN_TIMEOUT        (1U << 5)  /* bman_release retry exhaustion */
#define FDO_HLTH_F_BMAN_DEPLETED       (1U << 6)  /* one or more BMan pools depleted */
#define FDO_HLTH_F_QMAN_CONGESTED      (1U << 7)  /* one or more QMan CGRs congested */
#define FDO_HLTH_F_IPSEC_ERRORS        (1U << 8)  /* SEC steer error frames observed */
#define FDO_HLTH_F_QUARANTINE_NONEMPTY (1U << 9)  /* F-256/F-269/F-355 quarantined nodes */
#define FDO_HLTH_F_HC_ERR_FRAMES       (1U << 10) /* F-285 HC error/bad_seq/timeout frames */

/* Faulted mask: requires cold boot or port recovery; Degraded mask: warning */
#define FDO_HLTH_FAULTED_MASK (FDO_HLTH_F_HC_FAULTED | \
			       FDO_HLTH_F_SYNC_WEDGED | \
			       FDO_HLTH_F_INSERT_TIMEOUT | \
			       FDO_HLTH_F_FE_RETAINED)

#define FDO_HLTH_MURAM_LOW_WATERMARK   4096U

struct fdo_health_snapshot {
	/* Silicon identity */
	uint16_t ucode_family;
	uint8_t  ucode_major;
	uint8_t  ucode_minor;
	uint8_t  ucode_tier;
	uint8_t  ucode_source;
	uint8_t  bman_probed;
	uint8_t  bman_steer_bpid;
	uint8_t  bman_frag_bpid;
	uint32_t substrate_version;
	uint32_t substrate_flags;

	/* FMan FPM & PCD engagement */
	uint32_t fpm_port_status;
	uint32_t fpm_task_status;
	uint32_t cc_engaged_count;

	/* MURAM budget */
	uint32_t muram_total_bytes;
	uint32_t muram_free_bytes;
	uint32_t muram_largest_free_bytes;
	uint32_t muram_flow_table_bytes;

	/* HC INV0 SYNC & quarantine health */
	uint8_t  hc_inv0_faulted;
	uint8_t  reserved0[3];
	uint64_t hc_sent;
	uint64_t hc_confirmed;
	uint64_t hc_err_frames;
	uint64_t hc_timeouts;
	uint64_t hc_bad_seq;
	uint64_t hc_ern;
	uint32_t ehash_sync_timeouts;
	uint32_t ehash_sync_recovered;
	uint32_t ehash_sync_wedged;
	uint32_t ehash_insert_sync_timeouts;
	uint32_t ehash_poison_clears;
	uint32_t fe_disengage_retained;
	uint32_t quarantined_flows;
	uint32_t quarantined_cu;
	uint32_t quarantined_mc;

	/* BMan & QMan summary */
	uint32_t bman_depleted_pools;
	uint64_t bman_release_timeouts;
	uint32_t bman_steer_seeded;
	uint32_t qman_congested_cgrs;
	uint64_t qman_ern_total;

	/* CAAM / IPsec summary */
	uint32_t ipsec_sas_total;
	uint32_t ipsec_sas_in;
	uint32_t ipsec_sas_out;
	uint64_t ipsec_steer_errors;
	uint64_t ipsec_in_relabelled;
	uint32_t ipsec_oh_discards;

	/* Multicast & tunnels */
	uint32_t mc_groups;
	uint32_t mc_hw_roots;
	uint64_t tnl_ok;
	uint64_t tnl_rejected;

	/* Derived verdict (populated by fdo_health_eval()) */
	uint32_t verdict;             /* enum fdo_health_verdict */
	uint32_t verdict_reason_mask; /* FDO_HLTH_F_* */
};

struct fdo_hw_port_telemetry {
	uint8_t  port_id;
	uint8_t  engaged;
	uint8_t  family_mask;
	uint8_t  fe_retained;
	uint8_t  rx_enabled;
	uint8_t  rx_stats_en;
	uint8_t  tx_stats_en;
	uint8_t  is_oh_port;
	uint32_t ifindex;
	uint32_t punt_mask;
	uint32_t total_tnums;
	uint32_t bmi_rx_frames;
	uint32_t bmi_rx_bad;
	uint32_t bmi_rx_large;
	uint32_t bmi_rx_filtered;
	uint32_t bmi_rx_discard;
	uint32_t bmi_rx_dma_err;
	uint32_t bmi_rx_out_of_buffers;
	uint32_t bmi_tx_frames;
	uint32_t bmi_tx_discard;
	uint32_t bmi_tx_len_err;
	uint32_t bmi_tx_unsupp_fmt;
	uint32_t oh_discards;
	uint32_t lfq_hw_fqid;
	uint32_t lfq_hw_frames;
	uint32_t lfq_hw_bytes;
};

enum fdo_qos_kind {
	FDO_QOS_KIND_POLICER = 1,
	FDO_QOS_KIND_CEETM   = 2,
};

struct fdo_qos_telemetry {
	uint8_t  kind;              /* enum fdo_qos_kind */
	uint8_t  port_id;
	uint8_t  active;
	uint8_t  dscp_map_active;
	uint8_t  red_offloaded;
	uint8_t  reserved0[3];
	uint32_t ifindex;
	uint32_t profile_id;
	uint64_t green_packets;
	uint64_t yellow_packets;
	uint64_t red_packets;
	uint64_t red_drops;
	uint64_t ceetm_deq_frames;
	uint64_t ceetm_deq_bytes;
	uint64_t ceetm_rej_frames;
	uint64_t ceetm_rej_bytes;
};

enum fdo_qbman_kind {
	FDO_QBMAN_KIND_BMAN_POOL = 1,
	FDO_QBMAN_KIND_QMAN_CGR  = 2,
	FDO_QBMAN_KIND_QMAN_FQ   = 3,
};

struct fdo_qbman_telemetry {
	uint8_t  kind;              /* enum fdo_qbman_kind */
	uint8_t  congested;
	uint8_t  state;
	uint8_t  reserved0;
	uint32_t id;                /* BPID, CGRID, or FQID */
	uint32_t count;             /* buffers seeded/free or queued frames */
	uint32_t bytes;             /* queued bytes (QMan FQ) */
	uint64_t errors;            /* release timeouts or ERN count */
	char     label[24];
};

int  fdo_health_collect_core(const struct fdo_instance *fdo,
			     struct fdo_health_snapshot *out);
void fdo_health_eval(struct fdo_health_snapshot *h);
const char *fdo_health_verdict_name(enum fdo_health_verdict v);

#endif /* FDO_CORE_TELEMETRY_H */
