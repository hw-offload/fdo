/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 210.10.1 DDR external-hash bucket table allocator.
 * Enforces:
 *   - 16-byte bucket stride (FMAN_EHASH_BUCKET_SIZE = 16: {u64 head; u64 pad})
 *   - 32-bit FMan DMA ceiling (dma_addr + size <= 4 GiB)
 *   - Bucket 0 clean invariant (F-263: never overwrite bucket 0 with node template)
 *   - dma_sync_for_device() + dma_wmb() before publishing live pointers
 */
#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_crc64.h"
#include "fdo_core/fdo_types.h"

int fdo_210_ehash_table_create(const struct fdo_hal_ops *hal,
			       uint32_t num_buckets, uint8_t key_size,
			       uint8_t hash_shift,
			       struct fdo_ehash_table *out)
{
	size_t bytes;
	int rc;

	if (!hal || !hal->dma32_alloc || !out)
		return FDO_EINVAL;
	if (num_buckets == 0U || (num_buckets & (num_buckets - 1U)) != 0U)
		return FDO_EINVAL;
	if (num_buckets - 1U > FDO_EHASH_MASK_MAX)
		return FDO_ERANGE;
	if (key_size == 0U || key_size > 56U)
		return FDO_EINVAL;

	fdo_memzero(out, sizeof(*out));
	bytes = (size_t)num_buckets * FDO_EHASH_BUCKET_SIZE;

	rc = hal->dma32_alloc(hal->os_ctx, bytes, 64U, &out->buckets_dma);
	if (rc != FDO_OK)
		return rc;

	if (out->buckets_dma.dma_addr + (uint64_t)bytes > FDO_FMAN_DMA32_LIMIT) {
		if (hal->dma32_free)
			hal->dma32_free(hal->os_ctx, &out->buckets_dma);
		return FDO_ERANGE;
	}

	/* F-263: zero entire DDR bucket array, including bucket 0. */
	fdo_memzero(out->buckets_dma.cpu_addr, bytes);
	if (hal->dma_sync_for_device)
		hal->dma_sync_for_device(hal->os_ctx, &out->buckets_dma, 0U, bytes);
	if (hal->dma_wmb)
		hal->dma_wmb(hal->os_ctx);

	out->num_buckets = num_buckets;
	out->bucket_mask = (uint16_t)(num_buckets - 1U);
	out->hash_shift = hash_shift;
	out->key_size = key_size;
	out->active_entries = 0U;
	return FDO_OK;
}

void fdo_210_ehash_table_destroy(const struct fdo_hal_ops *hal,
				 struct fdo_ehash_table *tbl)
{
	if (!hal || !tbl || !tbl->buckets_dma.cpu_addr)
		return;
	if (hal->dma32_free)
		hal->dma32_free(hal->os_ctx, &tbl->buckets_dma);
	fdo_memzero(tbl, sizeof(*tbl));
}

int fdo_210_ehash_bucket_head_write(const struct fdo_hal_ops *hal,
				    struct fdo_ehash_table *tbl,
				    uint16_t bucket_idx,
				    uint64_t next_entry_dma)
{
	size_t off;
	uint8_t *slot;

	if (!hal || !tbl || !tbl->buckets_dma.cpu_addr)
		return FDO_EINVAL;
	if ((uint32_t)bucket_idx >= tbl->num_buckets)
		return FDO_ERANGE;
	if (next_entry_dma >= FDO_FMAN_DMA32_LIMIT)
		return FDO_ERANGE;

	off = (size_t)bucket_idx * FDO_EHASH_BUCKET_SIZE;
	slot = (uint8_t *)tbl->buckets_dma.cpu_addr + off;
	fdo_put_be64(slot, next_entry_dma);
	fdo_put_be64(slot + 8U, 0ULL);

	if (hal->dma_sync_for_device)
		hal->dma_sync_for_device(hal->os_ctx, &tbl->buckets_dma,
					 off, FDO_EHASH_BUCKET_SIZE);
	if (hal->dma_wmb)
		hal->dma_wmb(hal->os_ctx);
	return FDO_OK;
}
