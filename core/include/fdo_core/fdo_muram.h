/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_MURAM_H
#define FDO_CORE_MURAM_H

#include "fdo_types.h"
#include "fdo_hal.h"

#define FDO_LS1046A_MURAM_TOTAL_BYTES   393216U /* 384 KiB */
#define FDO_PCD_MURAM_RESERVED_BYTES    65536U  /* 64 KiB gen_pool / vmem arena */
#define FDO_PCD_MURAM_GRANULE_BYTES     256U    /* order 8 */
#define FDO_MANIP_CHAIN_MAX_BYTES       1024U   /* Risk #13 ceiling */

struct fdo_muram_budget {
	uint32_t total_bytes;
	uint32_t reserved_bytes;
	uint32_t allocated_bytes;
	uint32_t peak_allocated_bytes;
	uint32_t alloc_count;
	uint32_t enomem_count;
};

void    fdo_muram_budget_init(struct fdo_muram_budget *b,
			      const struct fdo_substrate_info *sub);
int32_t fdo_muram_alloc_checked(struct fdo_muram_budget *b,
				const struct fdo_hal_ops *hal,
				size_t size, size_t align);
void    fdo_muram_free_checked(struct fdo_muram_budget *b,
			       const struct fdo_hal_ops *hal,
			       int32_t offset, size_t size);
uint32_t fdo_muram_min_fifo_bytes(uint16_t max_frame_bytes);

#endif /* FDO_CORE_MURAM_H */
