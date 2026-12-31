/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Golden host tests for W1 Slice 3:
 *   - Per-PCD internal buffer pool (32 KiB + 256B global_mem + 256B stats + 288B frag)
 *   - F-354 DSCP->PCP 8-byte map compile, fail-closed non-uniform check, SEC-counter isolation
 *   - F-328 64-entry DSCP->FQID map write
 *   - F-354 en_exthash_node 4-word MURAM root AD + FE_ENTER AD + FE descriptors
 *   - Per-port FM_CTL workspace & params page (+0x54/+0x58) + F-310 fail-closed teardown
 *   - DDR ehash slab: single-flow direct pointer, F-269 multi-flow cumulative node chain
 *     (including >3 flows on 50B key chaining 2 cumulative nodes!), F-219 duplicate eviction
 *   - F-254/F-256/F-271 INV0 SYNC retry, timeout quarantine, and recovery reclaim
 *   - F-314 lock-free stats & X16 timestamp readback + full drain
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_crc64.h"
#include "fdo_core/fdo_types.h"

#define MOCK_MURAM_SIZE (384U * 1024U)

struct mock_hw {
	uint8_t  muram[MOCK_MURAM_SIZE];
	uint32_t muram_bump;
	uint32_t muram_live_allocs;
	uint64_t next_dma;
	int      sync_calls;
	int      sync_fail_countdown;
	int      lock_depth;
	int      rmb_calls;
	int      wmb_calls;
};

static void mock_muram_to(void *ctx, uint32_t off, const void *src, size_t len)
{
	struct mock_hw *hw = ctx;
	assert((size_t)off + len <= MOCK_MURAM_SIZE);
	memcpy(&hw->muram[off], src, len);
}

static void mock_muram_from(void *ctx, void *dst, uint32_t off, size_t len)
{
	struct mock_hw *hw = ctx;
	assert((size_t)off + len <= MOCK_MURAM_SIZE);
	memcpy(dst, &hw->muram[off], len);
}

static void mock_muram_memset(void *ctx, uint32_t off, uint8_t val, size_t len)
{
	struct mock_hw *hw = ctx;
	assert((size_t)off + len <= MOCK_MURAM_SIZE);
	memset(&hw->muram[off], val, len);
}

static int32_t mock_muram_alloc(void *ctx, size_t size, size_t align)
{
	struct mock_hw *hw = ctx;
	uint32_t off;
	(void)align;
	off = (hw->muram_bump + 15U) & ~15U;
	if ((size_t)off + size > MOCK_MURAM_SIZE)
		return FDO_ENOMEM;
	hw->muram_bump = off + (uint32_t)size;
	hw->muram_live_allocs++;
	return (int32_t)off;
}

static void mock_muram_free(void *ctx, int32_t off, size_t size)
{
	struct mock_hw *hw = ctx;
	(void)off; (void)size;
	assert(hw->muram_live_allocs > 0U);
	hw->muram_live_allocs--;
}

static size_t mock_muram_avail(void *ctx)
{
	struct mock_hw *hw = ctx;
	return MOCK_MURAM_SIZE - hw->muram_bump;
}

static int mock_dma32_alloc(void *ctx, size_t size, size_t align,
			    struct fdo_dma_buf *out)
{
	struct mock_hw *hw = ctx;
	uint64_t a = align > 64U ? align : 64U;
	uint64_t dma = (hw->next_dma + a - 1ULL) & ~(a - 1ULL);
	out->cpu_addr = calloc(1U, size);
	if (!out->cpu_addr)
		return FDO_ENOMEM;
	out->dma_addr = dma;
	out->size = size;
	hw->next_dma = dma + size + 256ULL;
	return FDO_OK;
}

static void mock_dma32_free(void *ctx, struct fdo_dma_buf *buf)
{
	(void)ctx;
	free(buf->cpu_addr);
	buf->cpu_addr = NULL;
}

static void mock_dma_wmb(void *ctx)
{
	((struct mock_hw *)ctx)->wmb_calls++;
}

static void mock_dma_rmb(void *ctx)
{
	((struct mock_hw *)ctx)->rmb_calls++;
}

static int mock_hc_sync(void *ctx)
{
	struct mock_hw *hw = ctx;
	hw->sync_calls++;
	if (hw->sync_fail_countdown > 0) {
		hw->sync_fail_countdown--;
		return FDO_ETIMEDOUT;
	}
	return FDO_OK;
}

static void mock_lock(void *ctx, uint32_t lock_id, uint64_t *flags)
{
	struct mock_hw *hw = ctx;
	assert(lock_id == FDO_HAL_LOCK_FE_HW);
	assert(hw->lock_depth == 0);
	hw->lock_depth++;
	*flags = 0x55AAULL;
}

static void mock_unlock(void *ctx, uint32_t lock_id, uint64_t flags)
{
	struct mock_hw *hw = ctx;
	assert(lock_id == FDO_HAL_LOCK_FE_HW);
	assert(flags == 0x55AAULL);
	assert(hw->lock_depth == 1);
	hw->lock_depth--;
}

static void *mock_host_alloc(void *ctx, size_t size)
{
	(void)ctx;
	return calloc(1U, size);
}

static void mock_host_free(void *ctx, void *ptr, size_t size)
{
	(void)ctx; (void)size;
	free(ptr);
}

static uint64_t mock_now_ns(void *ctx)
{
	(void)ctx;
	return 123456789ULL;
}

static void make_colliding_keys(uint8_t keys[][50], unsigned int count,
				uint16_t target_bucket, uint16_t mask)
{
	unsigned int found = 0U;
	uint32_t nonce = 1U;
	uint8_t cand[50];

	while (found < count) {
		memset(cand, 0, sizeof(cand));
		cand[0] = 0x0aU;
		cand[1] = 0x00U;
		cand[2] = 0x01U;
		fdo_put_be32(&cand[4], nonce++);
		cand[41] = 6U; /* TCP */
		if (fdo_ehash_bucket_index(cand, 50U, 0U, mask) == target_bucket) {
			memcpy(keys[found], cand, 50U);
			found++;
		}
	}
}

int main(void)
{
	struct mock_hw *hw = calloc(1U, sizeof(*hw));
	struct fdo_hal_ops hal;
	struct fdo_210_int_buf ibuf;
	struct fdo_210_port_workspace ws;
	struct fdo_ehash_table tbl;
	struct fdo_fe_program prog;
	struct fdo_flow_spec spec;
	struct fdo_fe_emit_ctx ectx;
	uint32_t ad[4], words[4], wcnt, depl;
	uint8_t pcp64[64], pcp8[8];
	bool usable = false;
	uint32_t dscp_map[64];
	uint8_t keys[5][50];
	uint32_t slots[5];
	uint32_t lookup_slot = 0U;
	struct fdo_flow_stats st;
	unsigned int i;

	assert(hw != NULL);
	hw->muram_bump = 0x04000U; /* Start after port params pages */
	hw->next_dma = 0x80000000ULL;

	memset(&hal, 0, sizeof(hal));
	hal.os_ctx = hw;
	hal.muram_memcpy_to = mock_muram_to;
	hal.muram_memcpy_from = mock_muram_from;
	hal.muram_memset = mock_muram_memset;
	hal.muram_alloc = mock_muram_alloc;
	hal.muram_free = mock_muram_free;
	hal.muram_largest_free = mock_muram_avail;
	hal.dma32_alloc = mock_dma32_alloc;
	hal.dma32_free = mock_dma32_free;
	hal.dma_wmb = mock_dma_wmb;
	hal.dma_rmb = mock_dma_rmb;
	hal.hc_inv0_sync = mock_hc_sync;
	hal.lock_irqsave = mock_lock;
	hal.unlock_irqrestore = mock_unlock;
	hal.monotonic_ns = mock_now_ns;
	hal.host_alloc = mock_host_alloc;
	hal.host_free = mock_host_free;

	/* 1. Per-PCD internal buffer pool + F-262 frag header + F-354 PCP + F-328 DSCP */
	memset(&ibuf, 0, sizeof(ibuf));
	assert(fdo_210_int_buf_acquire(&hal, &ibuf) == FDO_OK);
	assert(ibuf.refcount == 1U);
	assert((ibuf.aligned_off & 0xffU) == 0U);
	assert(ibuf.stats_off == ibuf.aligned_off + FDO_EHASH_INT_BUF_TOTAL);
	assert(ibuf.frag_off == ibuf.stats_off + FDO_EHASH_STATS_SCRATCH_SIZE);
	assert(fdo_get_be16(&hw->muram[ibuf.frag_off + 0U]) == 0x000cU);
	assert(fdo_get_be32(&hw->muram[ibuf.frag_off + 24U]) == 1U);
	/* Refcount increment/decrement */
	assert(fdo_210_int_buf_acquire(&hal, &ibuf) == FDO_OK);
	assert(ibuf.refcount == 2U);
	fdo_210_int_buf_release(&hal, &ibuf);
	assert(ibuf.refcount == 1U && hw->muram_live_allocs == 1U);

	/* F-354 PCP compile: uniform 64-entry map succeeds; non-uniform fails closed */
	for (i = 0; i < 64U; i++)
		pcp64[i] = (uint8_t)(i / 8U);
	assert(fdo_210_pcp_map_compile(pcp64, 64U, pcp8, &usable) == FDO_OK);
	assert(usable && pcp8[0] == 0U && pcp8[7] == 7U);
	/* Plant sentinel in SEC counters at +0x8008 to prove publish never clobbers them */
	hw->muram[ibuf.aligned_off + FDO_EHASH_PCP_MAP_OFF + 8U] = 0xA5U;
	assert(fdo_210_pcp_map_publish(&hal, &ibuf, pcp8) == FDO_OK);
	assert(ibuf.pcp_verified);
	assert(memcmp(&hw->muram[ibuf.aligned_off + FDO_EHASH_PCP_MAP_OFF], pcp8, 8U) == 0);
	assert(hw->muram[ibuf.aligned_off + FDO_EHASH_PCP_MAP_OFF + 8U] == 0xA5U);

	pcp64[3] = 5U; /* differs inside group 0 */
	assert(fdo_210_pcp_map_compile(pcp64, 64U, pcp8, &usable) == FDO_OK);
	assert(!usable && pcp8[0] == 0U && pcp8[7] == 0U);

	/* F-328 DSCP->FQID map write */
	for (i = 0; i < 64U; i++)
		dscp_map[i] = 0x01000200U + i; /* top byte must be masked to 24 bits */
	assert(fdo_210_dscp_fqid_map_write(&hal, &ibuf, dscp_map) == FDO_OK);
	assert(fdo_get_be32(&hw->muram[ibuf.frag_off + FDO_EHASH_DSCP_MAP_OFF + 12U]) == 0x00000203U);

	/* 2. en_exthash_node 4-word MURAM root AD + FE_ENTER AD + FE descriptors */
	assert(fdo_210_encode_exthash_node(0xf7080000ULL, 50U, 0U, 15U, 0x04c100U, ad) == FDO_OK);
	assert(ad[0] == 0xb2400000U); /* Verified live on board in fman_pcd.c:2253! */
	assert(ad[1] == 0xf7080000U);
	assert(ad[2] == 0x04c1080fU);
	assert(ad[3] == 0x00000000U);

	fdo_210_fe_enter_ad_encode(0x00012340U, ad);
	assert(ad[0] == 0x40800000U && ad[1] == 0U && ad[2] == 0x000000f6U && ad[3] == 0x00012340U);

	assert(fdo_210_fe_desc_encode(FDO_FE_TYPE_ENQ, FDO_FE_ENQ_CONTEXT_OFFSET,
				      FDO_FE_ENQ_FQID, FDO_NIA_BMI_AC_ENQ_FRAME,
				      0x00003300U, false, words, &wcnt) == FDO_OK);
	assert(wcnt == 4U && words[0] == 0x02010008U &&
	       words[1] == 0x00500002U && words[3] == 0x00003300U);

	/* 3. Per-port FM_CTL workspace & params page (+0x54 / +0x58) + F-310 teardown */
	uint32_t pp_off = 0x00001000U;
	assert(fdo_210_port_workspace_create(&hal, 0x10U, 8U, pp_off, &ws) == FDO_OK);
	assert(ws.active && ws.pool_size == 8U * 256U * 2U && ws.mgmt_size == 13U);
	assert(fdo_get_be32(&hw->muram[pp_off + FDO_PP_FE_MGMT_IDX_OFF]) == (uint32_t)ws.mgmt_off);
	assert(fdo_get_be32(&hw->muram[pp_off + FDO_PP_FE_DEPL_CNT_OFF]) == 0U);
	assert(fdo_get_be32(&hw->muram[ws.mgmt_off]) == (0x04000000U | ws.pool_aligned_off));
	assert(hw->muram[ws.mgmt_off + 4U + 7U] == 7U);
	assert(hw->muram[ws.mgmt_off + 4U + 8U] == 0xffU);
	/* Duplicate create on occupied params page must fail with FDO_EBUSY */
	{
		struct fdo_210_port_workspace ws2;
		assert(fdo_210_port_workspace_create(&hal, 0x10U, 8U, pp_off, &ws2) == FDO_EBUSY);
	}
	/* Read depletion counter */
	fdo_put_be32(&hw->muram[pp_off + FDO_PP_FE_DEPL_CNT_OFF], 7U);
	assert(fdo_210_port_workspace_read_depl(&hal, pp_off, &depl) == FDO_OK && depl == 7U);

	/* F-310: if SYNC fails during teardown, +0x54/+0x58 are zeroed AND MURAM is retained! */
	uint32_t allocs_before = hw->muram_live_allocs;
	hw->sync_fail_countdown = 1;
	assert(fdo_210_port_workspace_destroy(&hal, &ws) == FDO_ETIMEDOUT);
	assert(fdo_get_be32(&hw->muram[pp_off + FDO_PP_FE_MGMT_IDX_OFF]) == 0U);
	assert(fdo_get_be32(&hw->muram[pp_off + FDO_PP_FE_DEPL_CNT_OFF]) == 0U);
	assert(hw->muram_live_allocs == allocs_before); /* Retained fail-closed! */
	/* Restore mgmt_off in params page to test normal destroy path */
	fdo_put_be32(&hw->muram[pp_off + FDO_PP_FE_MGMT_IDX_OFF], (uint32_t)ws.mgmt_off);
	assert(fdo_210_port_workspace_destroy(&hal, &ws) == FDO_OK);
	assert(!ws.active && hw->muram_live_allocs == allocs_before - 2U);

	/* 4. DDR ehash slab: single flow -> F-269 cumulative nodes -> 2-node chain (>3 flows) */
	assert(fdo_210_ehash_cu_stride(50U) == 56U);
	assert(fdo_210_ehash_cu_stride(16U) == 16U);
	assert(fdo_210_ehash_table_create_slab(&hal, 64U, 50U, 0U, 16U, 16U,
					       ibuf.aligned_off, &tbl) == FDO_OK);
	/* Verify host-only metadata stayed OUT of <4 GiB DMA32 memory */
	assert(tbl.meta_host != NULL && tbl.meta_dma.cpu_addr == NULL);
	assert(tbl.hash_mask_bits == 6U && tbl.bucket_mask == 63U);
	assert(tbl.ad[1] == (uint32_t)tbl.buckets_dma.dma_addr);

	memset(&spec, 0, sizeof(spec));
	memset(&ectx, 0, sizeof(ectx));
	ectx.fe_stats_off = ibuf.stats_off;
	ectx.fe_frag_off = ibuf.frag_off;
	spec.flow_class = FDO_FLOW_IPV4_ROUTED;
	spec.match.addr_family = 4U;
	spec.actions.action_mask = FDO_ACT_DEC_TTL_HLIM | FDO_ACT_REWRITE_L2_MAC;
	spec.actions.target_tx_fqid = 0x2baU;
	assert(fdo_210_emit_fe_program(&spec, &ectx, &prog) == FDO_OK);

	/* Craft 5 distinct 50B keys that all hash into bucket 7 (forces 2 CU nodes: 3 + 2) */
	make_colliding_keys(keys, 5U, 7U, tbl.bucket_mask);

	/* Insert #1 -> bucket 7 points directly to record 0 (NOT a CU node) */
	assert(fdo_210_ehash_flow_insert(&hal, &tbl, keys[0], 50U, &prog,
					 0x3300U, 0x2baU, true, false, 100ULL, &slots[0]) == FDO_OK);
	assert(tbl.active_entries == 1U);
	uint64_t b7_head = fdo_get_be64((const uint8_t *)tbl.buckets_dma.cpu_addr + 7U * 16U);
	uint64_t rec0_dma = tbl.rec_slab_dma.dma_addr + (uint64_t)slots[0] * FDO_EHASH_FLOW_BLK_SIZE;
	assert(b7_head == rec0_dma);
	/* Verify record wire header: opc_off = 8+52 = 60 (15<<6), param_off = 76 (19), stats=0x3000 */
	const uint8_t *r0 = (const uint8_t *)tbl.rec_slab_dma.cpu_addr +
			    (size_t)slots[0] * FDO_EHASH_FLOW_BLK_SIZE;
	assert(fdo_get_be16(r0) == (0x3000U | (15U << 6) | 19U));
	assert(r0[60] == FDO_OPC_UPDATE_TTL);
	assert(fdo_get_be64(r0 + 76U + prog.param_len) == rec0_dma + 320U);
	assert(fdo_get_be32(r0 + 320U) == 0x3300U);
	assert(fdo_get_be32(r0 + 328U) == 0x2baU);

	/* F-219: re-inserting keys[0] evicts stale duplicate, keeping active_entries == 1 */
	assert(fdo_210_ehash_flow_insert(&hal, &tbl, keys[0], 50U, &prog,
					 0x3300U, 0x2bbU, true, false, 101ULL, &slots[0]) == FDO_OK);
	assert(tbl.active_entries == 1U);
	assert(fdo_210_ehash_flow_lookup(&hal, &tbl, keys[0], 50U, &lookup_slot) == FDO_OK);
	assert(lookup_slot == slots[0]);

	/* Insert #2..#5 into bucket 7 -> switches to 2-node F-269 cumulative chain (3 + 2) */
	for (i = 1U; i < 5U; i++) {
		assert(fdo_210_ehash_flow_insert(&hal, &tbl, keys[i], 50U, &prog,
						 0x3300U, 0x2baU + i, true, false,
						 100ULL + i, &slots[i]) == FDO_OK);
	}
	assert(tbl.active_entries == 5U);
	int32_t cu0 = tbl.bucket_cu_heads[7];
	assert(cu0 >= 0);
	const uint8_t *cu0_va = (const uint8_t *)tbl.cu_slab_dma.cpu_addr + (size_t)cu0 * 256U;
	assert(cu0_va[0] == (FDO_EHASH_CU_NODE | FDO_EHASH_CU_NEXT));
	assert(cu0_va[1] == 3U && cu0_va[2] == 56U && cu0_va[3] == 12U + 1U + 3U * 56U);
	uint64_t cu1_dma = fdo_get_be64(cu0_va + 4U);
	int32_t cu1 = tbl.cu_meta[cu0].next_in_chain;
	assert(cu1 >= 0 && cu1_dma == tbl.cu_slab_dma.dma_addr + (uint64_t)cu1 * 256U);
	const uint8_t *cu1_va = (const uint8_t *)tbl.cu_slab_dma.cpu_addr + (size_t)cu1 * 256U;
	assert(cu1_va[0] == FDO_EHASH_CU_NODE && cu1_va[1] == 2U && cu1_va[2] == 56U);

	/* 5. F-314 lock-free stats & X16 timestamp readback */
	uint8_t *r2_st = (uint8_t *)tbl.rec_slab_dma.cpu_addr +
			 (size_t)slots[2] * FDO_EHASH_FLOW_BLK_SIZE + FDO_EHASH_STATS_EXT_OFF;
	fdo_put_be64(r2_st + 0U, 42000ULL);
	fdo_put_be64(r2_st + 8U, 63000000ULL);
	fdo_put_be32(r2_st + 16U, 0x00123456U);
	assert(fdo_210_ehash_flow_read_stats(&hal, &tbl, slots[2], &st) == FDO_OK);
	assert(st.packets == 42000ULL && st.bytes == 63000000ULL &&
	       st.hw_timestamp == 0x00123456U && st.last_seen_ns == 123456789ULL);

	/* 6. F-271 transient SYNC retry recovery (2 timeouts then 3rd succeeds) */
	hw->sync_fail_countdown = 2;
	assert(fdo_210_ehash_flow_delete(&hal, &tbl, keys[4], 50U) == FDO_OK);
	assert(tbl.active_entries == 4U && !tbl.poisoned);
	assert(tbl.sync_timeouts == 2U && tbl.sync_recovered == 1U && tbl.sync_wedged == 0U);

	/* 7. F-256 exhausted SYNC -> quarantine & poison -> later recover reclaims all */
	hw->sync_fail_countdown = 3;
	assert(fdo_210_ehash_flow_delete(&hal, &tbl, keys[3], 50U) == FDO_ETIMEDOUT);
	assert(tbl.poisoned && tbl.sync_wedged == 1U);
	assert(tbl.quarantined_flow_cnt == 1U && tbl.quarantined_cu_cnt == 2U);
	/* While still timing out, insert must refuse fail-closed */
	hw->sync_fail_countdown = 3;
	assert(fdo_210_ehash_flow_insert(&hal, &tbl, keys[3], 50U, &prog,
					 0x3300U, 0x2baU, true, false, 200ULL, NULL) == FDO_ETIMEDOUT);
	/* Once SYNC recovers, quarantined flow & CU nodes are cleanly reclaimed */
	assert(fdo_210_ehash_recover(&hal, &tbl) == FDO_OK);
	assert(!tbl.poisoned && tbl.poison_clears == 1U);
	assert(tbl.quarantined_flow_cnt == 0U && tbl.quarantined_cu_cnt == 0U);

	/* 8. Full drain + teardown zero-leak verification */
	assert(fdo_210_ehash_drain(&hal, &tbl) == FDO_OK);
	assert(tbl.active_entries == 0U && !tbl.draining && !tbl.poisoned);
	assert(fdo_get_be64((const uint8_t *)tbl.buckets_dma.cpu_addr + 7U * 16U) == 0ULL);
	fdo_210_ehash_table_destroy(&hal, &tbl);
	fdo_210_int_buf_release(&hal, &ibuf);
	assert(hw->muram_live_allocs == 0U && hw->lock_depth == 0);

	free(hw);
	printf("PASS: test_ehash_lifecycle (MURAM pool/F-354/F-328, params +0x54/+0x58, F-269 CU chain, F-256 quarantine, F-314 stats)\n");
	return 0;
}
