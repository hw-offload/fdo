/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_210_EHASH_H
#define FDO_CORE_210_EHASH_H

#include "fdo_types.h"
#include "fdo_flow_ir.h"
#include "fdo_hal.h"

/* §17 FE descriptor type codes (AD word 0 bits [31:26]) */
#define FDO_FE_TYPE_HM          0x01000000U
#define FDO_FE_TYPE_ENQ         0x02000000U
#define FDO_FE_TYPE_EXIT        0x03000000U
#define FDO_FE_TYPE_MUX         0x04000000U
#define FDO_FE_TYPE_TRANSITION  0x05000000U
#define FDO_FE_TYPE_EXT_HASH    0x06000000U

/* §17 FE descriptor sizes (bytes) */
#define FDO_FE_ENQ_SIZE         16U
#define FDO_FE_EXIT_SIZE        4U
#define FDO_FE_MUX_SIZE         4U
#define FDO_FE_TRANSITION_SIZE  8U
#define FDO_FE_HASH_SIZE        28U

/* Exact DDR ehash geometry (fman_pcd.c:1608, 1979-1984, fman_pcd.h:1265-1277) */
#define FDO_EHASH_NODE_SIZE       16U  /* en_exthash_node descriptor */
#define FDO_EHASH_BUCKET_SIZE     16U  /* lf-5.4 {u64 head; u64 pad} */
#define FDO_EHASH_FLOW_BLK_SIZE   512U /* record + 16B FE context + 32B stats_ext */
#define FDO_EHASH_STATS_EXT_OFF   256U /* Extended stats offset inside flow block */

/* Verified 210.10.1 FE-VM opcodes (fman_pcd.c:3625-3910) */
#define FDO_OPC_ENQUEUE_PKT           0x01U
#define FDO_OPC_ENQUEUE_ONLY          0x03U /* F-343 NAT-T inbound */
#define FDO_OPC_UPDATE_ETH_RX_STATS   0x04U /* 4B: be32(fe_stats_off & 0x00ffffff) */
#define FDO_OPC_PREEMPTIVE_CHECKS     0x05U /* 8B: en_ehash_preempt_op */
#define FDO_OPC_PREEMPT_IPSEC         0x06U /* 136B: F-343 NAT-T SPI validate */
#define FDO_OPC_STRIP_ETH_HDR         0x11U /* 0B; NEVER first opcode in chain */
#define FDO_OPC_STRIP_ALL_VLAN_HDRS   0x12U /* 12B: {vid[2], stats_off, op_flags, pad} */
#define FDO_OPC_STRIP_PPPOE_HDR       0x14U /* 4B: be32(fe_stats_off & 0x00ffffff) */
#define FDO_OPC_STRIP_L2_HDR          0x17U /* 8B: F-343 NAT-T */
#define FDO_OPC_UPDATE_TTL            0x21U /* Fused v4 L3 base; 4B DSCP + [SIP] + [DIP] */
#define FDO_OPC_UPDATE_V4_SIP         0x22U
#define FDO_OPC_UPDATE_V4_DIP         0x24U
#define FDO_OPC_UPDATE_HOPLIMIT       0x29U /* Fused v6 L3 base; 4B TC + [SIP] + [DIP] */
#define FDO_OPC_UPDATE_V6_SIP         0x2AU
#define FDO_OPC_UPDATE_V6_DIP         0x2CU
#define FDO_OPC_UPDATE_SPORT          0x31U /* Fused L4 SPORT|DPORT = 0x33; 4B {dport,sport} */
#define FDO_OPC_UPDATE_DPORT          0x32U
#define FDO_OPC_INSERT_L2_HDR         0x41U /* 20B: {0x4000000e, dst(6), src(6), et(2), pad(2)} */
#define FDO_OPC_INSERT_VLAN_HDR       0x42U /* 8B single-tag or 16B QinQ */
#define FDO_OPC_INSERT_PPPOE_HDR      0x43U /* 8B: {stats_off, 1<<28|1<<24|sid} */
#define FDO_OPC_INSERT_L3_HDR         0x44U /* F-358 W3-3 6in4/4in6 */
#define FDO_OPC_NATPT_4TO6            0x51U /* F-357 X2 */
#define FDO_OPC_NATPT_6TO4            0x52U /* F-357 X2 */

#define FDO_LFQ_HW_CONTEXT_A          0x9a000000c0000000ULL
#define FDO_FE_MAX_OPCODES            16U
#define FDO_FE_MAX_PARAM_BYTES        256U

/* Extended stats block at flow record +0x100 (matches fman_pcd.h:1265-1277) */
struct fdo_ehash_stats_ext {
	uint64_t packet_count_be;
	uint64_t packet_bytes_be;
	uint32_t timestamp_be;
	uint32_t reserved;
	uint32_t timestamp_counter_be;
	uint32_t pad;
};
FDO_STATIC_ASSERT(sizeof(struct fdo_ehash_stats_ext) == 32U, stats_ext_size);

struct fdo_fe_emit_ctx {
	uint32_t fe_stats_off; /* Owned 256B MURAM stats scratch offset (& 0x00ffffff) */
	uint32_t fe_frag_off;  /* Owned 288B MURAM F-262 frag-info offset (& 0x00ffffff) */
	uint32_t natt_spi_be;  /* Network byte order SPI for F-343 NAT-T inbound */
	uint8_t  frag_bpid;    /* Fragmentation BMan pool ID (0 = disabled) */
	bool     dscp_pcp_map; /* F-350 W3-1 DSCP->PCP bit 30 on INSERT_VLAN_HDR */
	bool     frag_disable; /* F-342 NXP FRAG_DISABLE (0x08 << 24) */
};

struct fdo_fe_program {
	uint8_t  opcodes[FDO_FE_MAX_OPCODES];
	uint8_t  opcode_count;
	uint8_t  params[FDO_FE_MAX_PARAM_BYTES];
	uint16_t param_len;
	uint16_t enqueue_param_off;
	uint32_t target_fqid;
};

struct fdo_ehash_table {
	struct fdo_dma_buf buckets_dma;
	uint32_t           num_buckets;
	uint16_t           bucket_mask;
	uint8_t            hash_shift;
	uint8_t            key_size;
	uint32_t           active_entries;
};

int  fdo_210_emit_fe_program(const struct fdo_flow_spec *spec,
			     const struct fdo_fe_emit_ctx *ctx,
			     struct fdo_fe_program *out);
int  fdo_210_ehash_table_create(const struct fdo_hal_ops *hal,
				uint32_t num_buckets, uint8_t key_size,
				uint8_t hash_shift,
				struct fdo_ehash_table *out);
void fdo_210_ehash_table_destroy(const struct fdo_hal_ops *hal,
				 struct fdo_ehash_table *tbl);
int  fdo_210_ehash_bucket_head_write(const struct fdo_hal_ops *hal,
				     struct fdo_ehash_table *tbl,
				     uint16_t bucket_idx,
				     uint64_t next_entry_dma);

#endif /* FDO_CORE_210_EHASH_H */
