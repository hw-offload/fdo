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

/* FE word 0 flag bits (reference fman_pcd.c:1255-1261) */
#define FDO_FE_HM_PAHM               0x00800000U
#define FDO_FE_ENQ_MPPN              0x00800000U
#define FDO_FE_ENQ_FQID              0x00010000U
#define FDO_FE_ENQ_PP                0x00040000U
#define FDO_FE_ENQ_SP                0x00020000U
#define FDO_FE_EXIT_DEALLOCATE       0x00800000U
#define FDO_FE_TRANSITION_AD_FROM_WS 0x00400000U

/* §17 FE descriptor sizes (bytes) */
#define FDO_FE_HM_SIZE          16U
#define FDO_FE_ENQ_SIZE         16U
#define FDO_FE_EXIT_SIZE        4U
#define FDO_FE_MUX_SIZE         4U
#define FDO_FE_TRANSITION_SIZE  8U
#define FDO_FE_HASH_SIZE        28U

/* FE_ENTER root AD & BMI ENQ NIA encodings (reference fman_pcd.c:1600-1615) */
#define FDO_FE_ENQ_CONTEXT_OFFSET  8U
#define FDO_NIA_BMI_AC_ENQ_FRAME   0x00500002U
#define FDO_AD_CONT_LOOKUP_TYPE    0x40000000U
#define FDO_AD_FE_ENTER_ALLOCATE   0x00800000U
#define FDO_AD_FE_ENTER_OPCODE     0x000000f6U
#define FDO_FE_CTX_SIZE            16U
#define FDO_FE_CTX_MUX_OFF         0U
#define FDO_FE_CTX_ENQ_OFF         8U

/* FM_CTL ctrl-params page FE offsets (reference fman_pcd.c:671-675) */
#define FDO_PP_RX_DEFAULT_FQID_OFF 0x0CU
#define FDO_PP_FE_MGMT_IDX_OFF     0x54U
#define FDO_PP_FE_DEPL_CNT_OFF     0x58U
#define FDO_BMI_FIFO_UNITS         0x100U

/* Per-PCD internal buffer management MURAM layout (fman_pcd.c:1951-1985) */
#define FDO_EHASH_INT_BUF_POOL_SIZE   (256U * 128U) /* 32 KiB internal buffer pool */
#define FDO_EHASH_GLOBAL_MEM_SIZE     256U          /* en_exthash_global_mem */
#define FDO_EHASH_INT_BUF_TOTAL       (FDO_EHASH_INT_BUF_POOL_SIZE + FDO_EHASH_GLOBAL_MEM_SIZE)
#define FDO_EHASH_PCP_MAP_OFF         FDO_EHASH_INT_BUF_POOL_SIZE /* +0x8000 */
#define FDO_EHASH_PCP_MAP_COUNT       8U
#define FDO_EHASH_STATS_SCRATCH_SIZE  256U          /* +0x8100 */
#define FDO_EHASH_FRAG_INFO_SIZE      288U          /* +0x8200: 28B frag + 256B dscp_fqid_map + 4B pad */
#define FDO_EHASH_DSCP_MAP_OFF        28U
#define FDO_EHASH_DSCP_MAP_COUNT      64U
#define FDO_EHASH_ALIGN               256U

/* Exact DDR ehash geometry (fman_pcd.c:1608, 1979-1990, 2558-2560) */
#define FDO_EHASH_NODE_SIZE           16U  /* en_exthash_node descriptor */
#define FDO_EHASH_BUCKET_SIZE         16U  /* lf-5.4 {u64 head; u64 pad} */
#define FDO_EHASH_FLOW_REC_SIZE       320U /* MAX_EN_EHASH_EXT_ENTRY_SIZE */
#define FDO_EHASH_FLOW_BLK_SIZE       512U /* record(320) + 16B FE ctx + pad */
#define FDO_EHASH_FLOW_KEY_OFF        8U   /* en_ehash_entry.key[0] */
#define FDO_EHASH_FLOW_KEY_MAX        56U
#define FDO_EHASH_STATS_EXT_OFF       256U /* Extended stats offset inside flow block */

/* F-269: microcode cumulative collision node (en_cumulative_entry, 256B) */
#define FDO_EHASH_CU_SIZE             256U
#define FDO_EHASH_CU_NODE             0x80U
#define FDO_EHASH_CU_INVALID          0x40U
#define FDO_EHASH_CU_NEXT             0x20U
#define FDO_EHASH_CU_KEYS_OFF         12U
#define FDO_EHASH_CU_PTR_SIZE         8U

/* F-271: INV0 SYNC retry ceiling */
#define FDO_EHASH_SYNC_TRIES          3U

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
FDO_STATIC_ASSERT(FDO_EHASH_FLOW_REC_SIZE + FDO_FE_CTX_SIZE <= FDO_EHASH_FLOW_BLK_SIZE,
		  flow_blk_fits_rec_and_ctx);
FDO_STATIC_ASSERT((FDO_EHASH_PCP_MAP_OFF >> 8) == 0x80U, pcp_map_gmo_0x80);

struct fdo_fe_emit_ctx {
	uint32_t fe_stats_off; /* Owned 256B MURAM stats scratch offset (& 0x00ffffff) */
	uint32_t fe_frag_off;  /* Owned 288B MURAM F-262 frag-info offset (& 0x00ffffff) */
	uint32_t natt_spi_be;  /* Network byte order SPI for F-343 NAT-T inbound */
	uint8_t  frag_bpid;    /* Fragmentation BMan pool ID (0 = disabled) */
	bool     dscp_pcp_map; /* F-350 W3-1 DSCP->PCP bit 30 on INSERT_VLAN_HDR */
	bool     dscp_fq_map;  /* F-328 DSCP->FQID map enable on ENQUEUE_PKT word3 */
	bool     frag_disable; /* F-342 NXP FRAG_DISABLE (0x08 << 24) */
	bool     oh_frag;      /* F-342 bare ENQUEUE_PKT post-SEC frag on O/H 0x05 */
};

struct fdo_fe_program {
	uint8_t  opcodes[FDO_FE_MAX_OPCODES];
	uint8_t  opcode_count;
	uint8_t  params[FDO_FE_MAX_PARAM_BYTES];
	uint16_t param_len;
	uint16_t enqueue_param_off;
	uint32_t target_fqid;
};

/* Per-PCD owned MURAM internal buffer pool + global_mem + stats + frag block */
struct fdo_210_int_buf {
	uint32_t refcount;
	int32_t  raw_off;
	size_t   raw_size;
	uint32_t aligned_off;
	uint32_t stats_off;
	uint32_t frag_off;
	uint8_t  pcp_map[FDO_EHASH_PCP_MAP_COUNT];
	bool     pcp_verified;
};

/* Per-port FM_CTL FE workspace + params page (+0x54 / +0x58) ownership */
struct fdo_210_port_workspace {
	bool     active;
	uint8_t  hw_port_id;
	uint8_t  total_tnums;
	uint32_t params_page_off;
	int32_t  pool_raw_off;
	size_t   pool_raw_size;
	uint32_t pool_aligned_off;
	size_t   pool_size;
	int32_t  mgmt_off;
	size_t   mgmt_size;
};

/* Slot states for freestanding DDR flow & cumulative-node slab management */
#define FDO_EHASH_SLOT_FREE         0U
#define FDO_EHASH_SLOT_ACTIVE       1U
#define FDO_EHASH_SLOT_QUARANTINED  2U
#define FDO_EHASH_SLOT_DELETING     3U

#define FDO_EHASH_MAX_SLAB_SLOTS    0x00100000U /* 1M slots ceiling (safe < INT32_MAX & DMA32) */

struct fdo_ehash_flow_meta {
	uint8_t  state;
	uint8_t  key_size;
	uint16_t bucket_idx;
	int32_t  next_in_bucket; /* -1 = end of bucket list */
	int32_t  next_q;         /* -1 = end of free/quarantine list */
	uint64_t owner_cookie;
};

struct fdo_ehash_cu_meta {
	uint8_t  state;
	uint8_t  reserved0;
	uint16_t bucket_idx;
	int32_t  next_in_chain; /* -1 = end of bucket CU chain or quarantine list */
};

struct fdo_ehash_table {
	struct fdo_dma_buf buckets_dma;
	struct fdo_dma_buf rec_slab_dma;
	struct fdo_dma_buf cu_slab_dma;
	struct fdo_dma_buf meta_dma;  /* Fallback if hal->host_alloc is NULL */
	void              *meta_host; /* Preferred host-RAM allocation via hal->host_alloc */
	size_t             meta_size;

	uint32_t num_buckets;
	uint16_t bucket_mask;
	uint8_t  hash_shift;
	uint8_t  hash_mask_bits;
	uint8_t  key_size;
	uint8_t  reserved0;
	uint16_t reserved1;

	uint32_t max_flows;
	uint32_t max_cu_nodes;
	uint32_t active_entries;
	uint32_t quarantined_flow_cnt;
	uint32_t quarantined_cu_cnt;

	int32_t  free_flow_head;
	int32_t  quar_flow_head;
	int32_t  free_cu_head;
	int32_t  quar_cu_head;

	int32_t                    *bucket_flow_heads;
	int32_t                    *bucket_cu_heads;
	struct fdo_ehash_flow_meta *flow_meta;
	struct fdo_ehash_cu_meta   *cu_meta;

	uint32_t ad[4]; /* F-354 en_exthash_node 4-word MURAM root AD template */

	/* F-271 / F-288 SYNC & quarantine telemetry */
	uint32_t sync_timeouts;
	uint32_t sync_recovered;
	uint32_t sync_wedged;
	uint32_t poison_clears;
	bool     poisoned;
	bool     draining;
};

/* FE-VM opcode emission */
int  fdo_210_emit_fe_program(const struct fdo_flow_spec *spec,
			     const struct fdo_fe_emit_ctx *ctx,
			     struct fdo_fe_program *out);

/* Per-PCD internal buffer pool + DSCP/PCP maps */
int  fdo_210_int_buf_acquire(const struct fdo_hal_ops *hal,
			     struct fdo_210_int_buf *ibuf);
void fdo_210_int_buf_release(const struct fdo_hal_ops *hal,
			     struct fdo_210_int_buf *ibuf);
int  fdo_210_pcp_map_compile(const uint8_t *in, size_t n,
			     uint8_t out[FDO_EHASH_PCP_MAP_COUNT],
			     bool *usable);
int  fdo_210_pcp_map_publish(const struct fdo_hal_ops *hal,
			     struct fdo_210_int_buf *ibuf,
			     const uint8_t map[FDO_EHASH_PCP_MAP_COUNT]);
int  fdo_210_dscp_fqid_map_write(const struct fdo_hal_ops *hal,
				 const struct fdo_210_int_buf *ibuf,
				 const uint32_t dscp_fqids[FDO_EHASH_DSCP_MAP_COUNT]);

/* FE descriptor & MURAM root AD encoders */
int  fdo_210_encode_exthash_node(uint64_t table_dma, uint8_t key_size,
				 uint8_t hash_shift, uint8_t hash_mask_bits,
				 uint32_t int_buf_off, uint32_t out_ad[4]);
void fdo_210_fe_enter_ad_encode(uint32_t fe_off, uint32_t out_ad[4]);
int  fdo_210_fe_desc_encode(uint32_t type, uint32_t ws_off, uint32_t flags,
			    uint32_t nia, uint32_t next_fe_off,
			    bool next_from_ws, uint32_t out_words[4],
			    uint32_t *out_word_cnt);

/* Per-port FM_CTL workspace & params page (+0x54 / +0x58) */
int  fdo_210_port_workspace_create(const struct fdo_hal_ops *hal,
				   uint8_t hw_port_id, uint8_t total_tnums,
				   uint32_t params_page_off,
				   struct fdo_210_port_workspace *out);
int  fdo_210_port_workspace_destroy(const struct fdo_hal_ops *hal,
				    struct fdo_210_port_workspace *ws);
int  fdo_210_port_workspace_read_depl(const struct fdo_hal_ops *hal,
				      uint32_t params_page_off,
				      uint32_t *depl_out);

/* DDR external-hash bucket table, cumulative collision nodes, SYNC quarantine */
uint8_t fdo_210_ehash_cu_stride(uint8_t key_size);
int  fdo_210_ehash_table_create(const struct fdo_hal_ops *hal,
				uint32_t num_buckets, uint8_t key_size,
				uint8_t hash_shift,
				struct fdo_ehash_table *out);
int  fdo_210_ehash_table_create_slab(const struct fdo_hal_ops *hal,
				     uint32_t num_buckets, uint8_t key_size,
				     uint8_t hash_shift,
				     uint32_t max_flows, uint32_t max_cu_nodes,
				     uint32_t int_buf_off,
				     struct fdo_ehash_table *out);
void fdo_210_ehash_table_destroy(const struct fdo_hal_ops *hal,
				 struct fdo_ehash_table *tbl);
int  fdo_210_ehash_bucket_head_write(const struct fdo_hal_ops *hal,
				     struct fdo_ehash_table *tbl,
				     uint16_t bucket_idx,
				     uint64_t next_entry_dma);
int  fdo_210_ehash_flow_insert(const struct fdo_hal_ops *hal,
			       struct fdo_ehash_table *tbl,
			       const uint8_t *key, uint8_t key_size,
			       const struct fdo_fe_program *prog,
			       uint32_t enq_fe_off, uint32_t fqid,
			       bool enable_stats, bool natpt_mode,
			       uint64_t owner_cookie,
			       uint32_t *out_slot_idx);
int  fdo_210_ehash_flow_lookup(const struct fdo_hal_ops *hal,
			       const struct fdo_ehash_table *tbl,
			       const uint8_t *key, uint8_t key_size,
			       uint32_t *out_slot_idx);
int  fdo_210_ehash_flow_delete(const struct fdo_hal_ops *hal,
			       struct fdo_ehash_table *tbl,
			       const uint8_t *key, uint8_t key_size);
int  fdo_210_ehash_flow_read_stats(const struct fdo_hal_ops *hal,
				   const struct fdo_ehash_table *tbl,
				   uint32_t slot_idx,
				   struct fdo_flow_stats *out_stats);
int  fdo_210_ehash_recover(const struct fdo_hal_ops *hal,
			   struct fdo_ehash_table *tbl);
int  fdo_210_ehash_drain(const struct fdo_hal_ops *hal,
			 struct fdo_ehash_table *tbl);

#endif /* FDO_CORE_210_EHASH_H */
