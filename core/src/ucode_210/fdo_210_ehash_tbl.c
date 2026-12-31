/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 210.10.1 FE-VM MURAM pool, per-port FM_CTL params page (+0x54/+0x58),
 * en_exthash_node root AD, DDR external-hash bucket table, F-269 cumulative
 * collision nodes, F-254/F-256/F-271 INV0 SYNC quarantine, and F-314 lock-free
 * stats/timestamp reader.
 *
 * Strictly freestanding C99 (zero libc or OS headers). Every wire offset and
 * teardown invariant matches linux/substrate/6.18/reference-pcd-snapshot/fman_pcd.c.
 */
#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_crc64.h"
#include "fdo_core/fdo_types.h"

/* ── Freestanding HAL helpers ─────────────────────────────────────────── */

static void fe_lock(const struct fdo_hal_ops *hal, uint64_t *flags)
{
	*flags = 0ULL;
	if (hal && hal->lock_irqsave)
		hal->lock_irqsave(hal->os_ctx, FDO_HAL_LOCK_FE_HW, flags);
}

static void fe_unlock(const struct fdo_hal_ops *hal, uint64_t flags)
{
	if (hal && hal->unlock_irqrestore)
		hal->unlock_irqrestore(hal->os_ctx, FDO_HAL_LOCK_FE_HW, flags);
}

static void muram_write_be16(const struct fdo_hal_ops *hal, uint32_t off, uint16_t val)
{
	uint8_t buf[2];

	fdo_put_be16(buf, val);
	hal->muram_memcpy_to(hal->os_ctx, off, buf, sizeof(buf));
}

static void muram_write_be32(const struct fdo_hal_ops *hal, uint32_t off, uint32_t val)
{
	uint8_t buf[4];

	fdo_put_be32(buf, val);
	hal->muram_memcpy_to(hal->os_ctx, off, buf, sizeof(buf));
}

static uint32_t muram_read_be32(const struct fdo_hal_ops *hal, uint32_t off)
{
	uint8_t buf[4];

	hal->muram_memcpy_from(hal->os_ctx, buf, off, sizeof(buf));
	return fdo_get_be32(buf);
}

static uint8_t *ehash_rec_va(const struct fdo_ehash_table *tbl, uint32_t slot)
{
	return (uint8_t *)tbl->rec_slab_dma.cpu_addr +
	       (size_t)slot * FDO_EHASH_FLOW_BLK_SIZE;
}

static uint64_t ehash_rec_dma(const struct fdo_ehash_table *tbl, uint32_t slot)
{
	return tbl->rec_slab_dma.dma_addr +
	       (uint64_t)slot * FDO_EHASH_FLOW_BLK_SIZE;
}

static uint8_t *ehash_cu_va(const struct fdo_ehash_table *tbl, uint32_t slot)
{
	return (uint8_t *)tbl->cu_slab_dma.cpu_addr +
	       (size_t)slot * FDO_EHASH_CU_SIZE;
}

static uint64_t ehash_cu_dma(const struct fdo_ehash_table *tbl, uint32_t slot)
{
	return tbl->cu_slab_dma.dma_addr +
	       (uint64_t)slot * FDO_EHASH_CU_SIZE;
}

/* ── 1. Per-PCD internal buffer pool + DSCP->PCP + DSCP->FQID (F-262/328/354) ── */

int fdo_210_pcp_map_compile(const uint8_t *in, size_t n,
			    uint8_t out[FDO_EHASH_PCP_MAP_COUNT],
			    bool *usable)
{
	size_t stride, g, i;

	if (!in || !out || !usable)
		return FDO_EINVAL;
	if (n != FDO_EHASH_PCP_MAP_COUNT && n != 64U)
		return FDO_EINVAL;
	for (i = 0; i < n; i++) {
		if (in[i] > 7U)
			return FDO_EINVAL;
	}

	stride = n / FDO_EHASH_PCP_MAP_COUNT;
	*usable = true;
	for (g = 0; g < FDO_EHASH_PCP_MAP_COUNT; g++) {
		out[g] = in[g * stride];
		for (i = 1U; i < stride; i++) {
			if (in[g * stride + i] != out[g])
				*usable = false;
		}
	}
	if (!*usable)
		fdo_memzero(out, FDO_EHASH_PCP_MAP_COUNT);
	return FDO_OK;
}

int fdo_210_pcp_map_publish(const struct fdo_hal_ops *hal,
			    struct fdo_210_int_buf *ibuf,
			    const uint8_t map[FDO_EHASH_PCP_MAP_COUNT])
{
	uint8_t rb[FDO_EHASH_PCP_MAP_COUNT];
	uint32_t map_off;
	size_t i;

	if (!hal || !ibuf || !map)
		return FDO_EINVAL;
	if (!hal->muram_memcpy_to || !hal->muram_memcpy_from)
		return FDO_EOPNOTSUPP;
	if (ibuf->refcount == 0U || ibuf->aligned_off == 0U)
		return FDO_ENOENT;
	for (i = 0; i < FDO_EHASH_PCP_MAP_COUNT; i++) {
		if (map[i] > 7U)
			return FDO_EINVAL;
	}

	/* F-354: write ONLY dscp_vlanpcp[0..7], never touching SEC counters at +8 */
	ibuf->pcp_verified = false;
	map_off = ibuf->aligned_off + FDO_EHASH_PCP_MAP_OFF;
	hal->muram_memcpy_to(hal->os_ctx, map_off, map, FDO_EHASH_PCP_MAP_COUNT);
	hal->muram_memcpy_from(hal->os_ctx, rb, map_off, FDO_EHASH_PCP_MAP_COUNT);
	if (fdo_memcmp(rb, map, FDO_EHASH_PCP_MAP_COUNT) != 0)
		return FDO_EIO;

	fdo_memcpy(ibuf->pcp_map, map, FDO_EHASH_PCP_MAP_COUNT);
	ibuf->pcp_verified = true;
	return FDO_OK;
}

int fdo_210_dscp_fqid_map_write(const struct fdo_hal_ops *hal,
				const struct fdo_210_int_buf *ibuf,
				const uint32_t dscp_fqids[FDO_EHASH_DSCP_MAP_COUNT])
{
	uint8_t wire[FDO_EHASH_DSCP_MAP_COUNT * 4U];
	size_t i;

	if (!hal || !ibuf || !dscp_fqids)
		return FDO_EINVAL;
	if (!hal->muram_memcpy_to)
		return FDO_EOPNOTSUPP;
	if (ibuf->refcount == 0U || ibuf->frag_off == 0U)
		return FDO_ENOENT;

	for (i = 0; i < FDO_EHASH_DSCP_MAP_COUNT; i++)
		fdo_put_be32(&wire[i * 4U], dscp_fqids[i] & 0x00ffffffU);

	hal->muram_memcpy_to(hal->os_ctx,
			     ibuf->frag_off + FDO_EHASH_DSCP_MAP_OFF,
			     wire, sizeof(wire));
	return FDO_OK;
}

int fdo_210_int_buf_acquire(const struct fdo_hal_ops *hal,
			    struct fdo_210_int_buf *ibuf)
{
	uint64_t flags;
	size_t payload_size, raw_size;
	int32_t raw_off;
	uint32_t aligned_off, stats_off, frag_off;

	if (!hal || !ibuf)
		return FDO_EINVAL;
	if (!hal->muram_alloc || !hal->muram_memset || !hal->muram_memcpy_to)
		return FDO_EOPNOTSUPP;

	fe_lock(hal, &flags);
	if (ibuf->refcount > 0U) {
		ibuf->refcount++;
		fe_unlock(hal, flags);
		return FDO_OK;
	}
	fe_unlock(hal, flags);

	payload_size = FDO_EHASH_INT_BUF_TOTAL +
		       FDO_EHASH_STATS_SCRATCH_SIZE +
		       FDO_EHASH_FRAG_INFO_SIZE;
	raw_size = payload_size + FDO_EHASH_ALIGN;

	if (hal->muram_largest_free && hal->muram_largest_free(hal->os_ctx) < raw_size)
		return FDO_ENOMEM;

	raw_off = hal->muram_alloc(hal->os_ctx, raw_size, FDO_EHASH_ALIGN);
	if (raw_off < 0)
		return (int)raw_off;

	aligned_off = ((uint32_t)raw_off + (FDO_EHASH_ALIGN - 1U)) &
		      ~(uint32_t)(FDO_EHASH_ALIGN - 1U);
	if ((aligned_off & ~0x00ffffffU) != 0U) {
		if (hal->muram_free)
			hal->muram_free(hal->os_ctx, raw_off, raw_size);
		return FDO_ERANGE;
	}

	stats_off = aligned_off + FDO_EHASH_INT_BUF_TOTAL;
	frag_off  = stats_off + FDO_EHASH_STATS_SCRATCH_SIZE;

	hal->muram_memset(hal->os_ctx, aligned_off, 0U, payload_size);

	/* F-262: BPID_ENABLE (0x0008) | OPT_COUNTER_EN (0x0004), v6_id = 1 at +24 */
	muram_write_be16(hal, frag_off + 0U, 0x000cU);
	muram_write_be32(hal, frag_off + 24U, 1U);

	fe_lock(hal, &flags);
	if (ibuf->refcount > 0U) {
		/* Concurrent acquirer won; drop our duplicate allocation */
		ibuf->refcount++;
		fe_unlock(hal, flags);
		if (hal->muram_free)
			hal->muram_free(hal->os_ctx, raw_off, raw_size);
		return FDO_OK;
	}
	ibuf->raw_off = raw_off;
	ibuf->raw_size = raw_size;
	ibuf->aligned_off = aligned_off;
	ibuf->stats_off = stats_off;
	ibuf->frag_off = frag_off;
	ibuf->refcount = 1U;
	ibuf->pcp_verified = false;
	fe_unlock(hal, flags);
	return FDO_OK;
}

void fdo_210_int_buf_release(const struct fdo_hal_ops *hal,
			     struct fdo_210_int_buf *ibuf)
{
	uint64_t flags;
	int32_t raw_off = 0;
	size_t raw_size = 0U;

	if (!hal || !ibuf)
		return;

	fe_lock(hal, &flags);
	if (ibuf->refcount == 0U) {
		fe_unlock(hal, flags);
		return;
	}
	if (--ibuf->refcount > 0U) {
		fe_unlock(hal, flags);
		return;
	}
	raw_off = ibuf->raw_off;
	raw_size = ibuf->raw_size;
	fdo_memzero(ibuf, sizeof(*ibuf));
	fe_unlock(hal, flags);

	if (hal->muram_free && raw_size > 0U)
		hal->muram_free(hal->os_ctx, raw_off, raw_size);
}

/* ── 2. FE descriptors & en_exthash_node MURAM root AD encoders ───────── */

int fdo_210_encode_exthash_node(uint64_t table_dma, uint8_t key_size,
				uint8_t hash_shift, uint8_t hash_mask_bits,
				uint32_t int_buf_off, uint32_t out_ad[4])
{
	uint32_t ibp, gmo;

	if (!out_ad || key_size == 0U || key_size > 0x3fU || hash_shift > 6U ||
	    hash_mask_bits == 0U || hash_mask_bits > 15U)
		return FDO_EINVAL;
	if (table_dma >= FDO_FMAN_DMA32_LIMIT || int_buf_off == 0U ||
	    (int_buf_off & (FDO_EHASH_ALIGN - 1U)) != 0U)
		return FDO_ERANGE;

	ibp = (int_buf_off >> 8) & 0xffffU;
	gmo = (FDO_EHASH_INT_BUF_POOL_SIZE >> 8) & 0xfffU; /* 0x80 */

	out_ad[0] = (2U << 30) |
		    ((uint32_t)(key_size & 0x3fU) << 24) |
		    (4U << 20) |
		    ((uint32_t)(hash_shift & 0x7U) << 16) |
		    ((uint32_t)(table_dma >> 32) & 0xffU);
	out_ad[1] = (uint32_t)(table_dma & 0xffffffffULL);
	out_ad[2] = (ibp << 16) | (gmo << 4) | (uint32_t)(hash_mask_bits & 0xfU);
	out_ad[3] = 0U;
	return FDO_OK;
}

void fdo_210_fe_enter_ad_encode(uint32_t fe_off, uint32_t out_ad[4])
{
	if (!out_ad)
		return;
	out_ad[0] = FDO_AD_CONT_LOOKUP_TYPE | FDO_AD_FE_ENTER_ALLOCATE;
	out_ad[1] = 0U;
	out_ad[2] = FDO_AD_FE_ENTER_OPCODE;
	out_ad[3] = fe_off;
}

int fdo_210_fe_desc_encode(uint32_t type, uint32_t ws_off, uint32_t flags,
			   uint32_t nia, uint32_t next_fe_off,
			   bool next_from_ws, uint32_t out_words[4],
			   uint32_t *out_word_cnt)
{
	if (!out_words || !out_word_cnt)
		return FDO_EINVAL;

	out_words[0] = ws_off | type | flags;
	out_words[1] = 0U;
	out_words[2] = 0U;
	out_words[3] = 0U;

	switch (type) {
	case FDO_FE_TYPE_HM:
		*out_word_cnt = FDO_FE_HM_SIZE / 4U;
		out_words[3] = next_fe_off;
		return FDO_OK;
	case FDO_FE_TYPE_ENQ:
		*out_word_cnt = FDO_FE_ENQ_SIZE / 4U;
		out_words[1] = nia;
		out_words[3] = next_fe_off;
		return FDO_OK;
	case FDO_FE_TYPE_MUX:
		*out_word_cnt = FDO_FE_MUX_SIZE / 4U;
		return FDO_OK;
	case FDO_FE_TYPE_EXIT:
		*out_word_cnt = FDO_FE_EXIT_SIZE / 4U;
		return FDO_OK;
	case FDO_FE_TYPE_TRANSITION:
		*out_word_cnt = FDO_FE_TRANSITION_SIZE / 4U;
		if (!next_from_ws)
			out_words[1] = next_fe_off;
		return FDO_OK;
	default:
		return FDO_EINVAL;
	}
}

/* ── 3. Per-port FM_CTL workspace & params page (+0x54 / +0x58) ───────── */

int fdo_210_port_workspace_create(const struct fdo_hal_ops *hal,
				  uint8_t hw_port_id, uint8_t total_tnums,
				  uint32_t params_page_off,
				  struct fdo_210_port_workspace *out)
{
	uint8_t mgmt_wire[5U + 255U];
	uint8_t mgmt_rb[5U + 255U];
	size_t pool_size, pool_raw_size, mgmt_size, i;
	int32_t pool_raw_off, mgmt_off;
	uint32_t aligned_off;

	if (!hal || !out || total_tnums == 0U || params_page_off == 0U)
		return FDO_EINVAL;
	if (!hal->muram_alloc || !hal->muram_free || !hal->muram_memset ||
	    !hal->muram_memcpy_to || !hal->muram_memcpy_from)
		return FDO_EOPNOTSUPP;

	/* Refuse if params page +0x54 already holds an active workspace */
	if (muram_read_be32(hal, params_page_off + FDO_PP_FE_MGMT_IDX_OFF) != 0U)
		return FDO_EBUSY;

	fdo_memzero(out, sizeof(*out));
	pool_size = (size_t)total_tnums * FDO_BMI_FIFO_UNITS * 2U;
	pool_raw_size = pool_size + FDO_BMI_FIFO_UNITS;
	mgmt_size = 5U + (size_t)total_tnums;

	pool_raw_off = hal->muram_alloc(hal->os_ctx, pool_raw_size, FDO_BMI_FIFO_UNITS);
	if (pool_raw_off < 0)
		return (int)pool_raw_off;

	aligned_off = ((uint32_t)pool_raw_off + (FDO_BMI_FIFO_UNITS - 1U)) &
		      ~(uint32_t)(FDO_BMI_FIFO_UNITS - 1U);
	if ((aligned_off & ~0x00ffffffU) != 0U) {
		hal->muram_free(hal->os_ctx, pool_raw_off, pool_raw_size);
		return FDO_EIO;
	}
	hal->muram_memset(hal->os_ctx, aligned_off, 0U, pool_size);

	mgmt_off = hal->muram_alloc(hal->os_ctx, mgmt_size, 4U);
	if (mgmt_off < 0) {
		hal->muram_free(hal->os_ctx, pool_raw_off, pool_raw_size);
		return (int)mgmt_off;
	}

	/* Free-list header: cursor(4) in top byte | 24-bit pool offset, slots 0..N-1, 0xFF */
	fdo_put_be32(mgmt_wire, 0x04000000U | aligned_off);
	for (i = 0; i < (size_t)total_tnums; i++)
		mgmt_wire[4U + i] = (uint8_t)i;
	mgmt_wire[4U + (size_t)total_tnums] = 0xffU;

	hal->muram_memcpy_to(hal->os_ctx, (uint32_t)mgmt_off, mgmt_wire, mgmt_size);
	hal->muram_memcpy_from(hal->os_ctx, mgmt_rb, (uint32_t)mgmt_off, mgmt_size);
	if (fdo_memcmp(mgmt_rb, mgmt_wire, mgmt_size) != 0) {
		hal->muram_free(hal->os_ctx, mgmt_off, mgmt_size);
		hal->muram_free(hal->os_ctx, pool_raw_off, pool_raw_size);
		return FDO_EIO;
	}

	/* Clear depletion counter (+0x58) then publish mgmt index (+0x54) with readback */
	muram_write_be32(hal, params_page_off + FDO_PP_FE_DEPL_CNT_OFF, 0U);
	if (muram_read_be32(hal, params_page_off + FDO_PP_FE_DEPL_CNT_OFF) != 0U) {
		hal->muram_free(hal->os_ctx, mgmt_off, mgmt_size);
		hal->muram_free(hal->os_ctx, pool_raw_off, pool_raw_size);
		return FDO_EIO;
	}
	muram_write_be32(hal, params_page_off + FDO_PP_FE_MGMT_IDX_OFF, (uint32_t)mgmt_off);
	if (muram_read_be32(hal, params_page_off + FDO_PP_FE_MGMT_IDX_OFF) != (uint32_t)mgmt_off) {
		/* F-291: retain ownership on partial publication failure */
		out->active = true;
		out->hw_port_id = hw_port_id;
		out->total_tnums = total_tnums;
		out->params_page_off = params_page_off;
		out->pool_raw_off = pool_raw_off;
		out->pool_raw_size = pool_raw_size;
		out->pool_aligned_off = aligned_off;
		out->pool_size = pool_size;
		out->mgmt_off = mgmt_off;
		out->mgmt_size = mgmt_size;
		return FDO_EIO;
	}

	out->active = true;
	out->hw_port_id = hw_port_id;
	out->total_tnums = total_tnums;
	out->params_page_off = params_page_off;
	out->pool_raw_off = pool_raw_off;
	out->pool_raw_size = pool_raw_size;
	out->pool_aligned_off = aligned_off;
	out->pool_size = pool_size;
	out->mgmt_off = mgmt_off;
	out->mgmt_size = mgmt_size;
	return FDO_OK;
}

int fdo_210_port_workspace_destroy(const struct fdo_hal_ops *hal,
				   struct fdo_210_port_workspace *ws)
{
	uint32_t live_idx;
	int rc;

	if (!hal || !ws || !ws->active)
		return FDO_EINVAL;
	if (!hal->muram_memcpy_to || !hal->muram_memcpy_from || !hal->muram_free)
		return FDO_EOPNOTSUPP;
	if (!hal->hc_inv0_sync)
		return FDO_ENODEV; /* F-310: fail closed without INV0 SYNC barrier */

	/* F-291: verify workspace ownership before mutating params page */
	live_idx = muram_read_be32(hal, ws->params_page_off + FDO_PP_FE_MGMT_IDX_OFF);
	if (live_idx != (uint32_t)ws->mgmt_off)
		return FDO_EIO;

	/* Unpublish +0x54 FIRST, then reset +0x58, verifying readbacks */
	muram_write_be32(hal, ws->params_page_off + FDO_PP_FE_MGMT_IDX_OFF, 0U);
	if (muram_read_be32(hal, ws->params_page_off + FDO_PP_FE_MGMT_IDX_OFF) != 0U)
		return FDO_EIO;

	muram_write_be32(hal, ws->params_page_off + FDO_PP_FE_DEPL_CNT_OFF, 0U);
	if (muram_read_be32(hal, ws->params_page_off + FDO_PP_FE_DEPL_CNT_OFF) != 0U)
		return FDO_EIO;

	/* F-310: FM_CTL INV0 SYNC barrier before releasing silicon-referenced MURAM */
	if (hal->dma_wmb)
		hal->dma_wmb(hal->os_ctx);
	rc = hal->hc_inv0_sync(hal->os_ctx);
	if (rc != FDO_OK)
		return rc; /* Fail-closed: retain MURAM ownership */

	hal->muram_free(hal->os_ctx, ws->mgmt_off, ws->mgmt_size);
	hal->muram_free(hal->os_ctx, ws->pool_raw_off, ws->pool_raw_size);
	fdo_memzero(ws, sizeof(*ws));
	return FDO_OK;
}

int fdo_210_port_workspace_read_depl(const struct fdo_hal_ops *hal,
				     uint32_t params_page_off,
				     uint32_t *depl_out)
{
	if (!hal || !depl_out || params_page_off == 0U)
		return FDO_EINVAL;
	if (!hal->muram_memcpy_from)
		return FDO_EOPNOTSUPP;
	*depl_out = muram_read_be32(hal, params_page_off + FDO_PP_FE_DEPL_CNT_OFF);
	return FDO_OK;
}

/* ── 4. DDR ehash table, F-269 cumulative nodes & F-254/271 SYNC quarantine ── */

uint8_t fdo_210_ehash_cu_stride(uint8_t key_size)
{
	if (key_size <= 2U)
		return key_size;
	if (key_size <= 4U)
		return 4U;
	return (uint8_t)((key_size + 7U) & 0x38U);
}

static uint8_t u32_log2_pow2(uint32_t v)
{
	uint8_t n = 0U;

	while (v > 1U) {
		v >>= 1U;
		n++;
	}
	return n;
}

static int ehash_sync_with_retry(const struct fdo_hal_ops *hal,
				 struct fdo_ehash_table *tbl)
{
	uint32_t attempt;
	int rc = FDO_OK;

	if (!hal->hc_inv0_sync)
		return FDO_ENODEV; /* Fail closed: never reclaim live DMA without SYNC */
	if (hal->dma_wmb)
		hal->dma_wmb(hal->os_ctx);

	for (attempt = 0U; attempt < FDO_EHASH_SYNC_TRIES; attempt++) {
		rc = hal->hc_inv0_sync(hal->os_ctx);
		if (rc == FDO_OK) {
			if (attempt > 0U)
				tbl->sync_recovered++;
			return FDO_OK;
		}
		tbl->sync_timeouts++;
	}
	tbl->sync_wedged++;
	return rc;
}

static void ehash_cu_chain_free_locked(struct fdo_ehash_table *tbl, int32_t head)
{
	while (head >= 0) {
		int32_t nxt = tbl->cu_meta[head].next_in_chain;

		tbl->cu_meta[head].state = FDO_EHASH_SLOT_FREE;
		tbl->cu_meta[head].bucket_idx = 0U;
		tbl->cu_meta[head].next_in_chain = tbl->free_cu_head;
		tbl->free_cu_head = head;
		head = nxt;
	}
}

static void ehash_cu_chain_quarantine_locked(struct fdo_ehash_table *tbl, int32_t head)
{
	while (head >= 0) {
		int32_t nxt = tbl->cu_meta[head].next_in_chain;

		tbl->cu_meta[head].state = FDO_EHASH_SLOT_QUARANTINED;
		tbl->cu_meta[head].next_in_chain = tbl->quar_cu_head;
		tbl->quar_cu_head = head;
		tbl->quarantined_cu_cnt++;
		head = nxt;
	}
}

static void ehash_write_bucket_head_locked(const struct fdo_hal_ops *hal,
					   struct fdo_ehash_table *tbl,
					   uint16_t bucket_idx,
					   uint64_t next_entry_dma)
{
	size_t off = (size_t)bucket_idx * FDO_EHASH_BUCKET_SIZE;
	uint8_t *slot = (uint8_t *)tbl->buckets_dma.cpu_addr + off;

	/* F-173: order record/CU writes before single atomic 64-bit head store */
	if (hal->dma_wmb)
		hal->dma_wmb(hal->os_ctx);
	fdo_write_be64_atomic(slot, next_entry_dma);
	fdo_write_be64_atomic(slot + 8U, 0ULL);
	if (hal->dma_sync_for_device)
		hal->dma_sync_for_device(hal->os_ctx, &tbl->buckets_dma,
					 off, FDO_EHASH_BUCKET_SIZE);
}

/*
 * Rebuild bucket @bucket_idx from tbl->bucket_flow_heads[bucket_idx], optionally
 * excluding @skip_slot (and any FDO_EHASH_SLOT_DELETING slots), and publish the
 * new head via one atomic 64-bit big-endian store.
 * Returns any replaced CU chain head in *@old_cu_out (caller must SYNC before freeing).
 */
static int ehash_bucket_publish(const struct fdo_hal_ops *hal,
				struct fdo_ehash_table *tbl,
				uint16_t bucket_idx, int32_t skip_slot,
				int32_t *old_cu_out)
{
	uint64_t flags;
	uint8_t stride;
	uint32_t per, n = 0U, nodes = 0U, i, k;
	int32_t cur, only = -1;
	int32_t new_cu_head = -1, cu_tail = -1;
	int32_t cu_list_arr[64];
	uint64_t head_dma = 0ULL;

	*old_cu_out = -1;

	fe_lock(hal, &flags);
	cur = tbl->bucket_flow_heads[bucket_idx];
	while (cur >= 0) {
		if (cur != skip_slot &&
		    tbl->flow_meta[cur].state == FDO_EHASH_SLOT_ACTIVE) {
			only = cur;
			n++;
		}
		cur = tbl->flow_meta[cur].next_in_bucket;
	}

	if (n == 1U) {
		head_dma = ehash_rec_dma(tbl, (uint32_t)only);
	} else if (n > 1U) {
		stride = fdo_210_ehash_cu_stride(tbl->key_size);
		per = (FDO_EHASH_CU_SIZE - FDO_EHASH_CU_KEYS_OFF - 1U) /
		      ((uint32_t)stride + FDO_EHASH_CU_PTR_SIZE);
		if (per == 0U) {
			fe_unlock(hal, flags);
			return FDO_EINVAL;
		}
		nodes = (n + per - 1U) / per;
		if (nodes > 64U) {
			fe_unlock(hal, flags);
			return FDO_ENOSPC;
		}

		for (i = 0U; i < nodes; i++) {
			int32_t cid = tbl->free_cu_head;

			if (cid < 0) {
				ehash_cu_chain_free_locked(tbl, new_cu_head);
				fe_unlock(hal, flags);
				return FDO_ENOMEM;
			}
			tbl->free_cu_head = tbl->cu_meta[cid].next_in_chain;
			tbl->cu_meta[cid].state = FDO_EHASH_SLOT_ACTIVE;
			tbl->cu_meta[cid].bucket_idx = bucket_idx;
			tbl->cu_meta[cid].next_in_chain = -1;
			cu_list_arr[i] = cid;
			if (new_cu_head < 0)
				new_cu_head = cid;
			else
				tbl->cu_meta[cu_tail].next_in_chain = cid;
			cu_tail = cid;
			fdo_memzero(ehash_cu_va(tbl, (uint32_t)cid), FDO_EHASH_CU_SIZE);
		}

		i = 0U;
		k = 0U;
		cur = tbl->bucket_flow_heads[bucket_idx];
		while (cur >= 0) {
			if (cur != skip_slot &&
			    tbl->flow_meta[cur].state == FDO_EHASH_SLOT_ACTIVE) {
				uint32_t rem = n - i * per;
				uint32_t m = rem < per ? rem : per;
				uint8_t *node = ehash_cu_va(tbl, (uint32_t)cu_list_arr[i]);
				const uint8_t *key_p = ehash_rec_va(tbl, (uint32_t)cur) +
						       FDO_EHASH_FLOW_KEY_OFF;
				uint64_t rec_dma = ehash_rec_dma(tbl, (uint32_t)cur);

				if (k == 0U) {
					node[0] = FDO_EHASH_CU_NODE;
					node[1] = (uint8_t)m;
					node[2] = stride;
					node[3] = (uint8_t)(FDO_EHASH_CU_KEYS_OFF + 1U + m * stride);
					if (i + 1U < nodes) {
						node[0] |= FDO_EHASH_CU_NEXT;
						fdo_put_be64(node + 4U,
							     ehash_cu_dma(tbl, (uint32_t)cu_list_arr[i + 1U]));
					}
				}
				fdo_memcpy(node + FDO_EHASH_CU_KEYS_OFF + k * stride,
					   key_p, tbl->key_size);
				fdo_put_be64(node + node[3] + k * FDO_EHASH_CU_PTR_SIZE,
					     rec_dma);
				if (++k == m) {
					k = 0U;
					i++;
				}
			}
			cur = tbl->flow_meta[cur].next_in_bucket;
		}

		if (hal->dma_sync_for_device) {
			for (i = 0U; i < nodes; i++) {
				hal->dma_sync_for_device(hal->os_ctx, &tbl->cu_slab_dma,
							 (size_t)cu_list_arr[i] * FDO_EHASH_CU_SIZE,
							 FDO_EHASH_CU_SIZE);
			}
		}
		head_dma = ehash_cu_dma(tbl, (uint32_t)cu_list_arr[0]);
	}

	ehash_write_bucket_head_locked(hal, tbl, bucket_idx, head_dma);
	*old_cu_out = tbl->bucket_cu_heads[bucket_idx];
	tbl->bucket_cu_heads[bucket_idx] = new_cu_head;
	fe_unlock(hal, flags);
	return FDO_OK;
}

int fdo_210_ehash_table_create_slab(const struct fdo_hal_ops *hal,
				    uint32_t num_buckets, uint8_t key_size,
				    uint8_t hash_shift,
				    uint32_t max_flows, uint32_t max_cu_nodes,
				    uint32_t int_buf_off,
				    struct fdo_ehash_table *out)
{
	size_t bucket_bytes, rec_bytes, cu_bytes, meta_bytes;
	size_t bflow_sz, bcu_sz, fmeta_sz, cmeta_sz;
	uint8_t *mptr;
	uint32_t i;
	int rc;

	if (!hal || !hal->dma32_alloc || !out)
		return FDO_EINVAL;
	if (num_buckets == 0U || (num_buckets & (num_buckets - 1U)) != 0U)
		return FDO_EINVAL;
	if (num_buckets - 1U > FDO_EHASH_MASK_MAX)
		return FDO_ERANGE;
	if (key_size == 0U || key_size > FDO_EHASH_FLOW_KEY_MAX || hash_shift > 6U)
		return FDO_EINVAL;
	if (max_flows > FDO_EHASH_MAX_SLAB_SLOTS ||
	    max_cu_nodes > FDO_EHASH_MAX_SLAB_SLOTS)
		return FDO_ERANGE;

	fdo_memzero(out, sizeof(*out));
	out->free_flow_head = -1;
	out->quar_flow_head = -1;
	out->free_cu_head = -1;
	out->quar_cu_head = -1;

	bucket_bytes = (size_t)num_buckets * FDO_EHASH_BUCKET_SIZE;
	rc = hal->dma32_alloc(hal->os_ctx, bucket_bytes, 64U, &out->buckets_dma);
	if (rc != FDO_OK)
		return rc;
	if (out->buckets_dma.dma_addr + (uint64_t)bucket_bytes > FDO_FMAN_DMA32_LIMIT) {
		rc = FDO_ERANGE;
		goto err_free;
	}

	/* F-263: zero entire DDR bucket array, including bucket 0 */
	fdo_memzero(out->buckets_dma.cpu_addr, bucket_bytes);
	if (hal->dma_sync_for_device)
		hal->dma_sync_for_device(hal->os_ctx, &out->buckets_dma, 0U, bucket_bytes);

	if (max_flows > 0U) {
		rec_bytes = (size_t)max_flows * FDO_EHASH_FLOW_BLK_SIZE;
		rc = hal->dma32_alloc(hal->os_ctx, rec_bytes, FDO_EHASH_FLOW_BLK_SIZE,
				      &out->rec_slab_dma);
		if (rc != FDO_OK)
			goto err_free;
		if (out->rec_slab_dma.dma_addr + (uint64_t)rec_bytes > FDO_FMAN_DMA32_LIMIT) {
			rc = FDO_ERANGE;
			goto err_free;
		}
		fdo_memzero(out->rec_slab_dma.cpu_addr, rec_bytes);

		if (max_cu_nodes > 0U) {
			cu_bytes = (size_t)max_cu_nodes * FDO_EHASH_CU_SIZE;
			rc = hal->dma32_alloc(hal->os_ctx, cu_bytes, FDO_EHASH_CU_SIZE,
					      &out->cu_slab_dma);
			if (rc != FDO_OK)
				goto err_free;
			if (out->cu_slab_dma.dma_addr + (uint64_t)cu_bytes > FDO_FMAN_DMA32_LIMIT) {
				rc = FDO_ERANGE;
				goto err_free;
			}
			fdo_memzero(out->cu_slab_dma.cpu_addr, cu_bytes);
		}

		bflow_sz = (size_t)num_buckets * sizeof(int32_t);
		bcu_sz   = (size_t)num_buckets * sizeof(int32_t);
		fmeta_sz = (size_t)max_flows * sizeof(struct fdo_ehash_flow_meta);
		cmeta_sz = (size_t)max_cu_nodes * sizeof(struct fdo_ehash_cu_meta);
		bflow_sz = (bflow_sz + 7U) & ~7U;
		bcu_sz   = (bcu_sz + 7U) & ~7U;
		fmeta_sz = (fmeta_sz + 7U) & ~7U;
		meta_bytes = bflow_sz + bcu_sz + fmeta_sz + cmeta_sz;

		/* Prefer host virtual memory so metadata never consumes <4 GiB DMA32 */
		if (hal->host_alloc) {
			out->meta_host = hal->host_alloc(hal->os_ctx, meta_bytes);
			if (!out->meta_host) {
				rc = FDO_ENOMEM;
				goto err_free;
			}
			out->meta_size = meta_bytes;
			mptr = (uint8_t *)out->meta_host;
		} else {
			rc = hal->dma32_alloc(hal->os_ctx, meta_bytes, 64U, &out->meta_dma);
			if (rc != FDO_OK)
				goto err_free;
			mptr = (uint8_t *)out->meta_dma.cpu_addr;
		}
		fdo_memzero(mptr, meta_bytes);

		out->bucket_flow_heads = (int32_t *)mptr;
		out->bucket_cu_heads   = (int32_t *)(mptr + bflow_sz);
		out->flow_meta         = (struct fdo_ehash_flow_meta *)(mptr + bflow_sz + bcu_sz);
		out->cu_meta           = max_cu_nodes > 0U ?
			(struct fdo_ehash_cu_meta *)(mptr + bflow_sz + bcu_sz + fmeta_sz) : NULL;

		for (i = 0U; i < num_buckets; i++) {
			out->bucket_flow_heads[i] = -1;
			out->bucket_cu_heads[i] = -1;
		}
		for (i = 0U; i < max_flows; i++) {
			out->flow_meta[i].state = FDO_EHASH_SLOT_FREE;
			out->flow_meta[i].next_in_bucket = -1;
			out->flow_meta[i].next_q = (i + 1U < max_flows) ? (int32_t)(i + 1U) : -1;
		}
		out->free_flow_head = 0;

		for (i = 0U; i < max_cu_nodes; i++) {
			out->cu_meta[i].state = FDO_EHASH_SLOT_FREE;
			out->cu_meta[i].next_in_chain =
				(i + 1U < max_cu_nodes) ? (int32_t)(i + 1U) : -1;
		}
		out->free_cu_head = max_cu_nodes > 0U ? 0 : -1;
	}

	if (hal->dma_wmb)
		hal->dma_wmb(hal->os_ctx);

	out->num_buckets = num_buckets;
	out->bucket_mask = (uint16_t)(num_buckets - 1U);
	out->hash_shift = hash_shift;
	out->hash_mask_bits = u32_log2_pow2(num_buckets);
	out->key_size = key_size;
	out->max_flows = max_flows;
	out->max_cu_nodes = max_cu_nodes;

	if (int_buf_off != 0U) {
		rc = fdo_210_encode_exthash_node(out->buckets_dma.dma_addr, key_size,
						 hash_shift, out->hash_mask_bits,
						 int_buf_off, out->ad);
		if (rc != FDO_OK)
			goto err_free;
	}
	return FDO_OK;

err_free:
	fdo_210_ehash_table_destroy(hal, out);
	return rc;
}

int fdo_210_ehash_table_create(const struct fdo_hal_ops *hal,
			       uint32_t num_buckets, uint8_t key_size,
			       uint8_t hash_shift,
			       struct fdo_ehash_table *out)
{
	return fdo_210_ehash_table_create_slab(hal, num_buckets, key_size,
					       hash_shift, 0U, 0U, 0U, out);
}

void fdo_210_ehash_table_destroy(const struct fdo_hal_ops *hal,
				 struct fdo_ehash_table *tbl)
{
	if (!hal || !tbl)
		return;
	if (tbl->meta_host && hal->host_free)
		hal->host_free(hal->os_ctx, tbl->meta_host, tbl->meta_size);
	if (hal->dma32_free) {
		if (tbl->meta_dma.cpu_addr)
			hal->dma32_free(hal->os_ctx, &tbl->meta_dma);
		if (tbl->cu_slab_dma.cpu_addr)
			hal->dma32_free(hal->os_ctx, &tbl->cu_slab_dma);
		if (tbl->rec_slab_dma.cpu_addr)
			hal->dma32_free(hal->os_ctx, &tbl->rec_slab_dma);
		if (tbl->buckets_dma.cpu_addr)
			hal->dma32_free(hal->os_ctx, &tbl->buckets_dma);
	}
	fdo_memzero(tbl, sizeof(*tbl));
}

int fdo_210_ehash_bucket_head_write(const struct fdo_hal_ops *hal,
				    struct fdo_ehash_table *tbl,
				    uint16_t bucket_idx,
				    uint64_t next_entry_dma)
{
	if (!hal || !tbl || !tbl->buckets_dma.cpu_addr)
		return FDO_EINVAL;
	if ((uint32_t)bucket_idx >= tbl->num_buckets)
		return FDO_ERANGE;
	if (next_entry_dma >= FDO_FMAN_DMA32_LIMIT)
		return FDO_ERANGE;

	ehash_write_bucket_head_locked(hal, tbl, bucket_idx, next_entry_dma);
	return FDO_OK;
}

int fdo_210_ehash_recover(const struct fdo_hal_ops *hal,
			  struct fdo_ehash_table *tbl)
{
	uint64_t flags;
	int32_t snap_qf, snap_qc;
	uint32_t snap_qf_cnt, snap_qc_cnt;
	int rc;

	if (!hal || !tbl)
		return FDO_EINVAL;

	/* Snapshot quarantine heads BEFORE SYNC so anything added mid-SYNC is kept */
	fe_lock(hal, &flags);
	if (!tbl->poisoned) {
		fe_unlock(hal, flags);
		return FDO_OK;
	}
	snap_qf = tbl->quar_flow_head;
	snap_qc = tbl->quar_cu_head;
	snap_qf_cnt = tbl->quarantined_flow_cnt;
	snap_qc_cnt = tbl->quarantined_cu_cnt;
	tbl->quar_flow_head = -1;
	tbl->quar_cu_head = -1;
	tbl->quarantined_flow_cnt = 0U;
	tbl->quarantined_cu_cnt = 0U;
	fe_unlock(hal, flags);

	rc = ehash_sync_with_retry(hal, tbl);
	if (rc != FDO_OK) {
		/* Re-attach snapshotted quarantine items fail-closed */
		fe_lock(hal, &flags);
		if (snap_qc >= 0) {
			int32_t tail = snap_qc;
			while (tbl->cu_meta[tail].next_in_chain >= 0)
				tail = tbl->cu_meta[tail].next_in_chain;
			tbl->cu_meta[tail].next_in_chain = tbl->quar_cu_head;
			tbl->quar_cu_head = snap_qc;
			tbl->quarantined_cu_cnt += snap_qc_cnt;
		}
		if (snap_qf >= 0) {
			int32_t tail = snap_qf;
			while (tbl->flow_meta[tail].next_q >= 0)
				tail = tbl->flow_meta[tail].next_q;
			tbl->flow_meta[tail].next_q = tbl->quar_flow_head;
			tbl->quar_flow_head = snap_qf;
			tbl->quarantined_flow_cnt += snap_qf_cnt;
		}
		tbl->poisoned = true;
		fe_unlock(hal, flags);
		return rc;
	}

	fe_lock(hal, &flags);
	ehash_cu_chain_free_locked(tbl, snap_qc);
	while (snap_qf >= 0) {
		int32_t nxt = tbl->flow_meta[snap_qf].next_q;

		tbl->flow_meta[snap_qf].state = FDO_EHASH_SLOT_FREE;
		tbl->flow_meta[snap_qf].next_in_bucket = -1;
		tbl->flow_meta[snap_qf].next_q = tbl->free_flow_head;
		tbl->free_flow_head = snap_qf;
		snap_qf = nxt;
	}
	/* Only clear poisoned if nothing new was quarantined while SYNC ran */
	if (tbl->quar_flow_head < 0 && tbl->quar_cu_head < 0) {
		tbl->poisoned = false;
		tbl->poison_clears++;
	}
	fe_unlock(hal, flags);
	return FDO_OK;
}

int fdo_210_ehash_flow_lookup(const struct fdo_hal_ops *hal,
			      const struct fdo_ehash_table *tbl,
			      const uint8_t *key, uint8_t key_size,
			      uint32_t *out_slot_idx)
{
	uint64_t flags;
	uint16_t bidx;
	int32_t cur;
	int rc = FDO_ENOENT;

	if (!tbl || !key || !tbl->bucket_flow_heads || tbl->max_flows == 0U)
		return FDO_EINVAL;
	if (key_size == 0U || key_size != tbl->key_size)
		return FDO_EINVAL;

	bidx = fdo_ehash_bucket_index(key, key_size, tbl->hash_shift, tbl->bucket_mask);
	fe_lock(hal, &flags);
	cur = tbl->bucket_flow_heads[bidx];
	while (cur >= 0) {
		const uint8_t *rec_key = ehash_rec_va(tbl, (uint32_t)cur) +
					 FDO_EHASH_FLOW_KEY_OFF;
		if (tbl->flow_meta[cur].state == FDO_EHASH_SLOT_ACTIVE &&
		    tbl->flow_meta[cur].key_size == key_size &&
		    fdo_memcmp(rec_key, key, key_size) == 0) {
			if (out_slot_idx)
				*out_slot_idx = (uint32_t)cur;
			rc = FDO_OK;
			break;
		}
		cur = tbl->flow_meta[cur].next_in_bucket;
	}
	fe_unlock(hal, flags);
	return rc;
}

static int ehash_flow_delete_bidx(const struct fdo_hal_ops *hal,
				  struct fdo_ehash_table *tbl,
				  uint16_t bidx, const uint8_t *key,
				  uint8_t key_size)
{
	uint64_t flags;
	int32_t cur, prev = -1, target = -1;
	int32_t old_cu = -1;
	bool unlinked = false;
	int rc;

	fe_lock(hal, &flags);
	cur = tbl->bucket_flow_heads[bidx];
	while (cur >= 0) {
		const uint8_t *rec_key = ehash_rec_va(tbl, (uint32_t)cur) +
					 FDO_EHASH_FLOW_KEY_OFF;
		if (tbl->flow_meta[cur].state == FDO_EHASH_SLOT_ACTIVE &&
		    tbl->flow_meta[cur].key_size == key_size &&
		    fdo_memcmp(rec_key, key, key_size) == 0) {
			/* Atomically claim slot deletion to prevent TOCTOU double-free */
			tbl->flow_meta[cur].state = FDO_EHASH_SLOT_DELETING;
			target = cur;
			break;
		}
		cur = tbl->flow_meta[cur].next_in_bucket;
	}
	fe_unlock(hal, flags);

	if (target < 0)
		return FDO_ENOENT;

	rc = ehash_bucket_publish(hal, tbl, bidx, target, &old_cu);
	if (rc != FDO_OK) {
		/* F-269 fallback: take bucket out of hardware under fe_lock */
		fe_lock(hal, &flags);
		ehash_write_bucket_head_locked(hal, tbl, bidx, 0ULL);
		old_cu = tbl->bucket_cu_heads[bidx];
		tbl->bucket_cu_heads[bidx] = -1;
		fe_unlock(hal, flags);
	}

	fe_lock(hal, &flags);
	prev = -1;
	cur = tbl->bucket_flow_heads[bidx];
	while (cur >= 0 && cur != target) {
		prev = cur;
		cur = tbl->flow_meta[cur].next_in_bucket;
	}
	if (cur == target) {
		if (prev < 0)
			tbl->bucket_flow_heads[bidx] = tbl->flow_meta[target].next_in_bucket;
		else
			tbl->flow_meta[prev].next_in_bucket = tbl->flow_meta[target].next_in_bucket;
		tbl->flow_meta[target].next_in_bucket = -1;
		if (tbl->active_entries > 0U)
			tbl->active_entries--;
		unlinked = true;
	}
	fe_unlock(hal, flags);

	if (!unlinked)
		return FDO_ENOENT;

	/* F-254: wait out any in-flight FM_CTL walker before reusing slot or CU nodes */
	rc = ehash_sync_with_retry(hal, tbl);
	if (rc != FDO_OK) {
		/* F-256: quarantine record & old CU chain until a later SYNC succeeds */
		fe_lock(hal, &flags);
		if (old_cu >= 0)
			ehash_cu_chain_quarantine_locked(tbl, old_cu);
		tbl->flow_meta[target].state = FDO_EHASH_SLOT_QUARANTINED;
		tbl->flow_meta[target].next_q = tbl->quar_flow_head;
		tbl->quar_flow_head = target;
		tbl->quarantined_flow_cnt++;
		tbl->poisoned = true;
		fe_unlock(hal, flags);
		return rc;
	}

	fe_lock(hal, &flags);
	if (old_cu >= 0)
		ehash_cu_chain_free_locked(tbl, old_cu);
	tbl->flow_meta[target].state = FDO_EHASH_SLOT_FREE;
	tbl->flow_meta[target].next_q = tbl->free_flow_head;
	tbl->free_flow_head = target;
	fe_unlock(hal, flags);
	return FDO_OK;
}

int fdo_210_ehash_flow_delete(const struct fdo_hal_ops *hal,
			      struct fdo_ehash_table *tbl,
			      const uint8_t *key, uint8_t key_size)
{
	uint16_t bidx;
	int rc;

	if (!hal || !tbl || !key || !tbl->bucket_flow_heads || tbl->max_flows == 0U)
		return FDO_EINVAL;
	if (key_size == 0U || key_size != tbl->key_size)
		return FDO_EINVAL;
	if (tbl->draining)
		return FDO_EBUSY;

	rc = fdo_210_ehash_recover(hal, tbl);
	if (rc != FDO_OK)
		return rc;

	bidx = fdo_ehash_bucket_index(key, key_size, tbl->hash_shift, tbl->bucket_mask);
	return ehash_flow_delete_bidx(hal, tbl, bidx, key, key_size);
}

int fdo_210_ehash_flow_insert(const struct fdo_hal_ops *hal,
			      struct fdo_ehash_table *tbl,
			      const uint8_t *key, uint8_t key_size,
			      const struct fdo_fe_program *prog,
			      uint32_t enq_fe_off, uint32_t fqid,
			      bool enable_stats, bool natpt_mode,
			      uint64_t owner_cookie,
			      uint32_t *out_slot_idx)
{
	uint64_t flags;
	size_t aligned_key, opc_off, param_off, fe_ptr_off;
	uint16_t rec_flags, bidx;
	uint8_t *r, *ctx;
	uint64_t rdma, ctx_dma;
	int32_t slot, old_cu = -1;
	int rc;

	if (!hal || !tbl || !key || !prog || !tbl->bucket_flow_heads || tbl->max_flows == 0U)
		return FDO_EINVAL;
	if (key_size == 0U || key_size != tbl->key_size)
		return FDO_EINVAL;
	if (prog->opcode_count > FDO_FE_MAX_OPCODES ||
	    prog->param_len > FDO_FE_MAX_PARAM_BYTES)
		return FDO_EINVAL;
	if (tbl->draining)
		return FDO_EBUSY;

	rc = fdo_210_ehash_recover(hal, tbl);
	if (rc != FDO_OK)
		return rc;

	/* Verify record layout fits strictly before stats_ext at +256 (F-182) */
	aligned_key = ((size_t)key_size + 3U) & ~3U;
	opc_off = FDO_EHASH_FLOW_KEY_OFF + aligned_key;
	param_off = opc_off + FDO_FE_MAX_OPCODES;
	fe_ptr_off = param_off + (size_t)prog->param_len;
	if (fe_ptr_off + 8U > FDO_EHASH_STATS_EXT_OFF)
		return FDO_ERANGE;

	/* Compute CRC-64 bucket once; skip F-219 eviction entirely on empty bucket */
	bidx = fdo_ehash_bucket_index(key, key_size, tbl->hash_shift, tbl->bucket_mask);
	if (tbl->bucket_flow_heads[bidx] >= 0) {
		rc = ehash_flow_delete_bidx(hal, tbl, bidx, key, key_size);
		if (rc != FDO_OK && rc != FDO_ENOENT)
			return rc;
	}

	fe_lock(hal, &flags);
	slot = tbl->free_flow_head;
	if (slot < 0) {
		fe_unlock(hal, flags);
		return FDO_ENOSPC;
	}
	tbl->free_flow_head = tbl->flow_meta[slot].next_q;
	tbl->flow_meta[slot].state = FDO_EHASH_SLOT_ACTIVE;
	tbl->flow_meta[slot].key_size = key_size;
	tbl->flow_meta[slot].owner_cookie = owner_cookie;
	tbl->flow_meta[slot].next_q = -1;
	fe_unlock(hal, flags);

	r = ehash_rec_va(tbl, (uint32_t)slot);
	rdma = ehash_rec_dma(tbl, (uint32_t)slot);
	fdo_memzero(r, FDO_EHASH_FLOW_BLK_SIZE);

	/* Wire header word 0: flags | (opc_off>>2)<<6 | (param_off>>2) */
	rec_flags = enable_stats ? (natpt_mode ? 0x1000U : 0x3000U) : 0U;
	rec_flags |= (uint16_t)(((uint16_t)(opc_off >> 2)) << 6);
	rec_flags |= (uint16_t)((uint16_t)(param_off >> 2) & 0x3fU);
	fdo_put_be16(r + 0U, rec_flags);

	/* F-269: bytes 2..7 remain zero; regular records never chain */
	fdo_memcpy(r + FDO_EHASH_FLOW_KEY_OFF, key, key_size);
	fdo_memcpy(r + opc_off, prog->opcodes, prog->opcode_count);
	if (prog->param_len > 0U)
		fdo_memcpy(r + param_off, prog->params, prog->param_len);

	/* F-175: separate 16B FE context at +320 (FDO_EHASH_FLOW_REC_SIZE) */
	ctx = r + FDO_EHASH_FLOW_REC_SIZE;
	ctx_dma = rdma + FDO_EHASH_FLOW_REC_SIZE;
	fdo_put_be32(ctx + FDO_FE_CTX_MUX_OFF, enq_fe_off);
	fdo_put_be32(ctx + FDO_FE_CTX_ENQ_OFF, fqid & 0x00ffffffU);
	fdo_put_be32(ctx + FDO_FE_CTX_ENQ_OFF + 4U, 0U);
	fdo_put_be64(r + fe_ptr_off, ctx_dma);

	if (hal->dma_sync_for_device)
		hal->dma_sync_for_device(hal->os_ctx, &tbl->rec_slab_dma,
					 (size_t)slot * FDO_EHASH_FLOW_BLK_SIZE,
					 FDO_EHASH_FLOW_BLK_SIZE);

	fe_lock(hal, &flags);
	tbl->flow_meta[slot].bucket_idx = bidx;
	tbl->flow_meta[slot].next_in_bucket = tbl->bucket_flow_heads[bidx];
	tbl->bucket_flow_heads[bidx] = slot;
	tbl->active_entries++;
	fe_unlock(hal, flags);

	rc = ehash_bucket_publish(hal, tbl, bidx, -1, &old_cu);
	if (rc != FDO_OK) {
		int32_t cur, prev = -1;

		/* Safe walk-unlink rollback: never clobber concurrent bucket head */
		fe_lock(hal, &flags);
		cur = tbl->bucket_flow_heads[bidx];
		while (cur >= 0 && cur != slot) {
			prev = cur;
			cur = tbl->flow_meta[cur].next_in_bucket;
		}
		if (cur == slot) {
			if (prev < 0)
				tbl->bucket_flow_heads[bidx] = tbl->flow_meta[slot].next_in_bucket;
			else
				tbl->flow_meta[prev].next_in_bucket = tbl->flow_meta[slot].next_in_bucket;
			if (tbl->active_entries > 0U)
				tbl->active_entries--;
		}
		tbl->flow_meta[slot].state = FDO_EHASH_SLOT_FREE;
		tbl->flow_meta[slot].next_in_bucket = -1;
		tbl->flow_meta[slot].next_q = tbl->free_flow_head;
		tbl->free_flow_head = slot;
		fe_unlock(hal, flags);
		return rc;
	}

	if (old_cu >= 0) {
		int sync_rc = ehash_sync_with_retry(hal, tbl);

		fe_lock(hal, &flags);
		if (sync_rc != FDO_OK) {
			ehash_cu_chain_quarantine_locked(tbl, old_cu);
			tbl->poisoned = true;
		} else {
			ehash_cu_chain_free_locked(tbl, old_cu);
		}
		fe_unlock(hal, flags);
	}

	if (out_slot_idx)
		*out_slot_idx = (uint32_t)slot;
	return FDO_OK;
}

int fdo_210_ehash_flow_read_stats(const struct fdo_hal_ops *hal,
				  const struct fdo_ehash_table *tbl,
				  uint32_t slot_idx,
				  struct fdo_flow_stats *out_stats)
{
	const uint8_t *st;

	if (!hal || !tbl || !out_stats || !tbl->rec_slab_dma.cpu_addr)
		return FDO_EINVAL;
	if (slot_idx >= tbl->max_flows)
		return FDO_ERANGE;
	if (!tbl->flow_meta || tbl->flow_meta[slot_idx].state != FDO_EHASH_SLOT_ACTIVE)
		return FDO_ENOENT;

	/* F-314: lock-free single-instruction 64-bit hardware writeback readback */
	if (hal->dma_rmb)
		hal->dma_rmb(hal->os_ctx);

	st = ehash_rec_va(tbl, slot_idx) + FDO_EHASH_STATS_EXT_OFF;
	fdo_memzero(out_stats, sizeof(*out_stats));
	out_stats->packets = fdo_read_be64_atomic(st + 0U);
	out_stats->bytes = fdo_read_be64_atomic(st + 8U);
	out_stats->hw_timestamp = fdo_get_be32(st + 16U);
	if (hal->monotonic_ns)
		out_stats->last_seen_ns = hal->monotonic_ns(hal->os_ctx);
	return FDO_OK;
}

int fdo_210_ehash_drain(const struct fdo_hal_ops *hal,
			struct fdo_ehash_table *tbl)
{
	uint64_t flags;
	uint32_t i;
	int rc;

	if (!hal || !tbl || !tbl->buckets_dma.cpu_addr)
		return FDO_EINVAL;

	fe_lock(hal, &flags);
	tbl->draining = true;
	for (i = 0U; i < tbl->num_buckets; i++) {
		uint8_t *slot = (uint8_t *)tbl->buckets_dma.cpu_addr +
				(size_t)i * FDO_EHASH_BUCKET_SIZE;
		fdo_write_be64_atomic(slot, 0ULL);
		fdo_write_be64_atomic(slot + 8U, 0ULL);
	}
	if (hal->dma_sync_for_device) {
		hal->dma_sync_for_device(hal->os_ctx, &tbl->buckets_dma, 0U,
					 (size_t)tbl->num_buckets * FDO_EHASH_BUCKET_SIZE);
	}
	fe_unlock(hal, flags);

	rc = ehash_sync_with_retry(hal, tbl);
	if (rc != FDO_OK) {
		/* Fail-closed: leave draining=true & poisoned=true until SYNC recovers */
		tbl->poisoned = true;
		return rc;
	}

	fe_lock(hal, &flags);
	if (tbl->max_flows > 0U && tbl->bucket_flow_heads) {
		for (i = 0U; i < tbl->num_buckets; i++) {
			tbl->bucket_flow_heads[i] = -1;
			tbl->bucket_cu_heads[i] = -1;
		}
		for (i = 0U; i < tbl->max_flows; i++) {
			tbl->flow_meta[i].state = FDO_EHASH_SLOT_FREE;
			tbl->flow_meta[i].next_in_bucket = -1;
			tbl->flow_meta[i].next_q =
				(i + 1U < tbl->max_flows) ? (int32_t)(i + 1U) : -1;
		}
		tbl->free_flow_head = 0;
		tbl->quar_flow_head = -1;
		tbl->active_entries = 0U;
		tbl->quarantined_flow_cnt = 0U;

		for (i = 0U; i < tbl->max_cu_nodes; i++) {
			tbl->cu_meta[i].state = FDO_EHASH_SLOT_FREE;
			tbl->cu_meta[i].next_in_chain =
				(i + 1U < tbl->max_cu_nodes) ? (int32_t)(i + 1U) : -1;
		}
		tbl->free_cu_head = tbl->max_cu_nodes > 0U ? 0 : -1;
		tbl->quar_cu_head = -1;
		tbl->quarantined_cu_cnt = 0U;
	}
	if (tbl->poisoned)
		tbl->poison_clears++;
	tbl->poisoned = false;
	tbl->draining = false;
	fe_unlock(hal, flags);
	return FDO_OK;
}
