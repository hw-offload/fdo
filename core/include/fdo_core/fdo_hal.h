/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_HAL_H
#define FDO_CORE_HAL_H

#include "fdo_types.h"
#include "fdo_abi.h"

#define FDO_FMAN_DMA32_LIMIT 0x100000000ULL

/* Well-known HAL spinlock IDs for freestanding core/ serialization */
#define FDO_HAL_LOCK_PLCR_HW 0U
#define FDO_HAL_LOCK_KG_HW   1U
#define FDO_HAL_LOCK_FE_HW   2U
#define FDO_HAL_LOCK_MURAM   3U
#define FDO_HAL_MAX_LOCKS    8U

struct fdo_dma_buf {
	void     *cpu_addr;
	uint64_t  dma_addr;              /* MUST satisfy dma_addr + size <= 0x100000000ULL */
	size_t    size;
	void     *os_priv;
};

struct fdo_port_hw_info {
	uint8_t  hw_port_id;             /* RX 0x08..0x11, TX 0x28..0x31, O/H 0x02..0x07 */
	uint8_t  bpid;
	uint8_t  is_10g     : 1,
		 is_oh_port : 1,
		 reserved   : 6;
	uint8_t  default_kg_scheme;
	uint32_t default_rx_fqid;
	uint32_t lfq_hw_tx_fqid;
	uint32_t port_ccsr_offset;
};

struct fdo_hal_ops {
	void *os_ctx;

	int      (*get_substrate_info)(void *os_ctx, struct fdo_substrate_info *out);

	/* Big-endian FMan CCSR & MURAM MMIO accessors */
	uint32_t (*ccsr_read32)(void *os_ctx, uint32_t offset);
	void     (*ccsr_write32)(void *os_ctx, uint32_t offset, uint32_t val);
	void     (*muram_memcpy_to)(void *os_ctx, uint32_t muram_off, const void *src, size_t len);
	void     (*muram_memcpy_from)(void *os_ctx, void *dst, uint32_t muram_off, size_t len);
	void     (*muram_memset)(void *os_ctx, uint32_t muram_off, uint8_t val, size_t len);

	/* MURAM sub-allocator (returns MURAM-relative offset or < 0) */
	int32_t  (*muram_alloc)(void *os_ctx, size_t size, size_t align);
	void     (*muram_free)(void *os_ctx, int32_t muram_off, size_t size);
	size_t   (*muram_largest_free)(void *os_ctx);

	/* 32-bit DMA allocator (<4 GiB ceiling) + arm64 memory/cache barriers */
	int      (*dma32_alloc)(void *os_ctx, size_t size, size_t align, struct fdo_dma_buf *out);
	void     (*dma32_free)(void *os_ctx, struct fdo_dma_buf *buf);
	void     (*dma_wmb)(void *os_ctx);
	void     (*dma_rmb)(void *os_ctx);
	void     (*dma_sync_for_device)(void *os_ctx, const struct fdo_dma_buf *buf,
					size_t off, size_t len);

	/* Port lifecycle, HC INV0 SYNC barrier, and BMan drain */
	int      (*port_get_info)(void *os_ctx, uint8_t hw_port_id, struct fdo_port_hw_info *out);
	int      (*port_quiesce_rx)(void *os_ctx, uint8_t hw_port_id);
	int      (*port_resume_rx)(void *os_ctx, uint8_t hw_port_id);
	int      (*hc_inv0_sync)(void *os_ctx);
	int      (*bman_drain_hw_fq)(void *os_ctx, uint32_t lfq_hw_fqid);

	/* Synchronization, timing & logging */
	void     (*lock_irqsave)(void *os_ctx, uint32_t lock_id, uint64_t *flags);
	void     (*unlock_irqrestore)(void *os_ctx, uint32_t lock_id, uint64_t flags);
	uint64_t (*monotonic_ns)(void *os_ctx);
	void     (*udelay)(void *os_ctx, uint32_t usec);
	void     (*log)(void *os_ctx, int level, const char *fmt, ...);

	/* Host-only virtual memory allocator (keeps metadata out of <4 GiB DMA32) */
	void    *(*host_alloc)(void *os_ctx, size_t size);
	void     (*host_free)(void *os_ctx, void *ptr, size_t size);
};

#endif /* FDO_CORE_HAL_H */
