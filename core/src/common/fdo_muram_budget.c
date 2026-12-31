/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_muram.h"
#include "fdo_core/fdo_types.h"

void fdo_muram_budget_init(struct fdo_muram_budget *b,
			   const struct fdo_substrate_info *sub)
{
	fdo_memzero(b, sizeof(*b));
	b->total_bytes = (sub && sub->muram_total_bytes)
		? sub->muram_total_bytes
		: FDO_LS1046A_MURAM_TOTAL_BYTES;
	b->reserved_bytes = (sub && sub->muram_pcd_reserved)
		? sub->muram_pcd_reserved
		: FDO_PCD_MURAM_RESERVED_BYTES;
}

int32_t fdo_muram_alloc_checked(struct fdo_muram_budget *b,
				const struct fdo_hal_ops *hal,
				size_t size, size_t align)
{
	int32_t off;
	size_t largest;

	if (!b || !hal || !hal->muram_alloc || size == 0U)
		return FDO_EINVAL;

	if (hal->muram_largest_free) {
		largest = hal->muram_largest_free(hal->os_ctx);
		if (largest < size) {
			b->enomem_count++;
			return FDO_ENOMEM;
		}
	}

	if (size > (size_t)b->reserved_bytes ||
	    b->allocated_bytes > b->reserved_bytes - (uint32_t)size) {
		b->enomem_count++;
		return FDO_ENOMEM;
	}

	off = hal->muram_alloc(hal->os_ctx, size, align ? align : FDO_PCD_MURAM_GRANULE_BYTES);
	if (off < 0) {
		b->enomem_count++;
		return off;
	}

	b->allocated_bytes += (uint32_t)size;
	if (b->allocated_bytes > b->peak_allocated_bytes)
		b->peak_allocated_bytes = b->allocated_bytes;
	b->alloc_count++;
	return off;
}

void fdo_muram_free_checked(struct fdo_muram_budget *b,
			    const struct fdo_hal_ops *hal,
			    int32_t offset, size_t size)
{
	if (!b || !hal || !hal->muram_free || offset < 0 || size == 0U)
		return;

	hal->muram_free(hal->os_ctx, offset, size);
	if (b->allocated_bytes >= (uint32_t)size)
		b->allocated_bytes -= (uint32_t)size;
	else
		b->allocated_bytes = 0U;
}

/* IFSZ >= roundup(max_frame, 256) + 3 * 256 (arch/muram.md §1) */
uint32_t fdo_muram_min_fifo_bytes(uint16_t max_frame_bytes)
{
	uint32_t rounded = ((uint32_t)max_frame_bytes + 255U) & ~255U;
	return rounded + (3U * 256U);
}
