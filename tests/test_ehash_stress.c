/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Randomized property/stress test for freestanding DDR ehash slab:
 *   - 2,500 randomized ops across a small 16-bucket table (heavy F-269 collisions)
 *   - Insert, duplicate-key F-219 eviction, lookup, stats readback, delete,
 *     transient F-271 SYNC timeout retries, F-256 SYNC exhaustion quarantine,
 *     and recovery + final drain.
 *   - Asserts zero slot leaks, zero CU node leaks, Bucket 0 clean invariant,
 *     and byte-exact active-entry accounting under ASan + UBSan.
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_crc64.h"
#include "fdo_core/fdo_types.h"

struct stress_hw {
	uint64_t next_dma;
	int      sync_fail_countdown;
	int      lock_depth;
	int      host_allocs;
};

static uint32_t g_rng = 0x12345678U;
static uint32_t xorshift32(void)
{
	uint32_t x = g_rng;
	x ^= x << 13;
	x ^= x >> 17;
	x ^= x << 5;
	g_rng = x;
	return x;
}

static int s_dma32_alloc(void *ctx, size_t size, size_t align, struct fdo_dma_buf *out)
{
	struct stress_hw *hw = ctx;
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

static void s_dma32_free(void *ctx, struct fdo_dma_buf *buf)
{
	(void)ctx;
	free(buf->cpu_addr);
	buf->cpu_addr = NULL;
}

static void *s_host_alloc(void *ctx, size_t size)
{
	struct stress_hw *hw = ctx;
	hw->host_allocs++;
	return calloc(1U, size);
}

static void s_host_free(void *ctx, void *ptr, size_t size)
{
	struct stress_hw *hw = ctx;
	(void)size;
	if (ptr)
		hw->host_allocs--;
	free(ptr);
}

static void s_noop(void *ctx) { (void)ctx; }

static int s_hc_sync(void *ctx)
{
	struct stress_hw *hw = ctx;
	if (hw->sync_fail_countdown > 0) {
		hw->sync_fail_countdown--;
		return FDO_ETIMEDOUT;
	}
	return FDO_OK;
}

static void s_lock(void *ctx, uint32_t id, uint64_t *fl)
{
	struct stress_hw *hw = ctx;
	assert(id == FDO_HAL_LOCK_FE_HW && hw->lock_depth == 0);
	hw->lock_depth++;
	*fl = 1ULL;
}

static void s_unlock(void *ctx, uint32_t id, uint64_t fl)
{
	struct stress_hw *hw = ctx;
	assert(id == FDO_HAL_LOCK_FE_HW && hw->lock_depth == 1 && fl == 1ULL);
	hw->lock_depth--;
}

#define N_KEYS 96U

int main(void)
{
	struct stress_hw hw;
	struct fdo_hal_ops hal;
	struct fdo_ehash_table tbl;
	struct fdo_fe_program prog;
	struct fdo_flow_spec spec;
	struct fdo_fe_emit_ctx ectx;
	uint8_t key_pool[N_KEYS][50];
	bool model_live[N_KEYS];
	uint32_t model_cnt = 0U, i, iter;

	memset(&hw, 0, sizeof(hw));
	hw.next_dma = 0x80000000ULL;

	memset(&hal, 0, sizeof(hal));
	hal.os_ctx = &hw;
	hal.dma32_alloc = s_dma32_alloc;
	hal.dma32_free = s_dma32_free;
	hal.dma_wmb = s_noop;
	hal.dma_rmb = s_noop;
	hal.hc_inv0_sync = s_hc_sync;
	hal.lock_irqsave = s_lock;
	hal.unlock_irqrestore = s_unlock;
	hal.host_alloc = s_host_alloc;
	hal.host_free = s_host_free;

	/* Small 16-bucket table with 96 keys forces deep multi-node F-269 CU chains */
	assert(fdo_210_ehash_table_create_slab(&hal, 16U, 50U, 0U, 128U, 128U,
					       0x04c100U, &tbl) == FDO_OK);
	assert(tbl.meta_host != NULL && tbl.meta_dma.cpu_addr == NULL);

	memset(&spec, 0, sizeof(spec));
	memset(&ectx, 0, sizeof(ectx));
	ectx.fe_stats_off = 0x054200U;
	ectx.fe_frag_off = 0x054300U;
	spec.flow_class = FDO_FLOW_IPV4_ROUTED;
	spec.match.addr_family = 4U;
	spec.actions.action_mask = FDO_ACT_DEC_TTL_HLIM | FDO_ACT_REWRITE_L2_MAC;
	spec.actions.target_tx_fqid = 0x2baU;
	assert(fdo_210_emit_fe_program(&spec, &ectx, &prog) == FDO_OK);

	for (i = 0; i < N_KEYS; i++) {
		memset(key_pool[i], 0, 50U);
		key_pool[i][0] = 0x40U;
		fdo_put_be32(&key_pool[i][1], 0x0a000001U + i);
		fdo_put_be32(&key_pool[i][5], 0x0a010001U + (i * 7U));
		key_pool[i][41] = 6U;
		fdo_put_be16(&key_pool[i][42], (uint16_t)(10000U + i));
		fdo_put_be16(&key_pool[i][44], 443U);
		model_live[i] = false;
	}

	for (iter = 0; iter < 2500U; iter++) {
		uint32_t k = xorshift32() % N_KEYS;
		uint32_t op = xorshift32() % 100U;
		uint32_t slot = 0U;

		if (op < 55U) {
			/* Insert (or duplicate F-219 re-insert) */
			int rc = fdo_210_ehash_flow_insert(&hal, &tbl, key_pool[k], 50U,
							   &prog, 0x3300U, 0x2baU,
							   true, false, k + 1ULL, &slot);
			assert(rc == FDO_OK);
			if (!model_live[k]) {
				model_live[k] = true;
				model_cnt++;
			}
			assert(fdo_210_ehash_flow_lookup(&hal, &tbl, key_pool[k], 50U, &slot) == FDO_OK);
		} else if (op < 85U) {
			/* Delete (5% chance inject transient 1-2 SYNC timeout, 2% inject poison) */
			uint32_t fault = xorshift32() % 100U;
			if (fault < 5U)
				hw.sync_fail_countdown = 1 + (int)(fault & 1U);
			else if (fault < 7U)
				hw.sync_fail_countdown = 3;
			int rc = fdo_210_ehash_flow_delete(&hal, &tbl, key_pool[k], 50U);
			if (model_live[k]) {
				assert(rc == FDO_OK || rc == FDO_ETIMEDOUT);
				model_live[k] = false;
				model_cnt--;
				if (rc == FDO_ETIMEDOUT) {
					assert(tbl.poisoned);
					hw.sync_fail_countdown = 0;
					assert(fdo_210_ehash_recover(&hal, &tbl) == FDO_OK);
					assert(!tbl.poisoned && tbl.quarantined_flow_cnt == 0U &&
					       tbl.quarantined_cu_cnt == 0U);
				}
			} else {
				assert(rc == FDO_ENOENT);
				hw.sync_fail_countdown = 0;
			}
		} else {
			/* Lookup + lock-free stats read */
			int rc = fdo_210_ehash_flow_lookup(&hal, &tbl, key_pool[k], 50U, &slot);
			if (model_live[k]) {
				struct fdo_flow_stats st;
				assert(rc == FDO_OK);
				assert(fdo_210_ehash_flow_read_stats(&hal, &tbl, slot, &st) == FDO_OK);
			} else {
				assert(rc == FDO_ENOENT);
			}
		}
		assert(tbl.active_entries == model_cnt);
		assert(hw.lock_depth == 0);
	}

	/* Verify full drain + zero leaks */
	assert(fdo_210_ehash_drain(&hal, &tbl) == FDO_OK);
	assert(tbl.active_entries == 0U && tbl.quarantined_flow_cnt == 0U &&
	       tbl.quarantined_cu_cnt == 0U);
	for (i = 0; i < 16U; i++) {
		const uint8_t *b = (const uint8_t *)tbl.buckets_dma.cpu_addr + i * 16U;
		assert(fdo_get_be64(b) == 0ULL && fdo_get_be64(b + 8U) == 0ULL);
	}
	fdo_210_ehash_table_destroy(&hal, &tbl);
	assert(hw.host_allocs == 0 && hw.lock_depth == 0);

	printf("PASS: test_ehash_stress (2500 randomized collision/quarantine/recover ops, 0 leaks)\n");
	return 0;
}
