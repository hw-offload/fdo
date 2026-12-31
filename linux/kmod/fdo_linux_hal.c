// SPDX-License-Identifier: GPL-2.0-only
/*
 * Linux HAL adapter implementing struct fdo_hal_ops for freestanding fdo_core.
 * Bridges core/ onto Linux ioread32be/iowrite32be, GFP_DMA32 coherent DMA,
 * arm64 memory barriers, ktime_get_ns, and substrate metadata.
 */
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/printk.h>
#include <linux/stdarg.h>

#include "fdo_core/fdo_hal.h"
#include "fdo_core/fdo_types.h"
#include "fdo_core/fdo_ucode.h"

struct fdo_linux_hal_ctx {
	struct device *dev;
	void __iomem *ccsr_base;
	void __iomem *muram_base;
	struct fdo_substrate_info sub;
};

static int linux_get_substrate_info(void *os_ctx, struct fdo_substrate_info *out)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	if (!ctx || !out)
		return FDO_EINVAL;
	*out = ctx->sub;
	return FDO_OK;
}

static uint32_t linux_ccsr_read32(void *os_ctx, uint32_t offset)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	return ioread32be(ctx->ccsr_base + offset);
}

static void linux_ccsr_write32(void *os_ctx, uint32_t offset, uint32_t val)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	iowrite32be(val, ctx->ccsr_base + offset);
}

static void linux_muram_memcpy_to(void *os_ctx, uint32_t muram_off,
				  const void *src, size_t len)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	memcpy_toio(ctx->muram_base + muram_off, src, len);
}

static void linux_muram_memcpy_from(void *os_ctx, void *dst,
				    uint32_t muram_off, size_t len)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	memcpy_fromio(dst, ctx->muram_base + muram_off, len);
}

static void linux_muram_memset(void *os_ctx, uint32_t muram_off,
			       uint8_t val, size_t len)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	memset_io(ctx->muram_base + muram_off, val, len);
}

static int linux_dma32_alloc(void *os_ctx, size_t size, size_t align,
			     struct fdo_dma_buf *out)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;
	dma_addr_t dma;
	void *cpu;
	(void)align;

	if (!ctx || !ctx->dev || !out)
		return FDO_EINVAL;

	cpu = dma_alloc_coherent(ctx->dev, size, &dma, GFP_KERNEL | GFP_DMA32);
	if (!cpu)
		return FDO_ENOMEM;
	if ((uint64_t)dma + (uint64_t)size > FDO_FMAN_DMA32_LIMIT) {
		dma_free_coherent(ctx->dev, size, cpu, dma);
		return FDO_ERANGE;
	}

	out->cpu_addr = cpu;
	out->dma_addr = (uint64_t)dma;
	out->size = size;
	out->os_priv = ctx->dev;
	return FDO_OK;
}

static void linux_dma32_free(void *os_ctx, struct fdo_dma_buf *buf)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	if (!ctx || !ctx->dev || !buf || !buf->cpu_addr)
		return;
	dma_free_coherent(ctx->dev, buf->size, buf->cpu_addr,
			  (dma_addr_t)buf->dma_addr);
	buf->cpu_addr = NULL;
	buf->dma_addr = 0;
}

static void linux_dma_wmb(void *os_ctx)
{
	(void)os_ctx;
	dma_wmb();
}

static void linux_dma_rmb(void *os_ctx)
{
	(void)os_ctx;
	dma_rmb();
}

static uint64_t linux_monotonic_ns(void *os_ctx)
{
	(void)os_ctx;
	return ktime_get_ns();
}

static void linux_udelay(void *os_ctx, uint32_t usec)
{
	(void)os_ctx;
	udelay(usec);
}

static void linux_log(void *os_ctx, int level, const char *fmt, ...)
{
	struct va_format vaf;
	va_list args;
	(void)os_ctx;

	va_start(args, fmt);
	vaf.fmt = fmt;
	vaf.va = &args;
	if (level <= FDO_LOG_ERR)
		pr_err("fdo_core: %pV", &vaf);
	else if (level == FDO_LOG_WARN)
		pr_warn("fdo_core: %pV", &vaf);
	else
		pr_info("fdo_core: %pV", &vaf);
	va_end(args);
}

void fdo_linux_hal_bind(struct fdo_hal_ops *ops, struct fdo_linux_hal_ctx *ctx);

void fdo_linux_hal_bind(struct fdo_hal_ops *ops, struct fdo_linux_hal_ctx *ctx)
{
	memset(ops, 0, sizeof(*ops));
	ops->os_ctx             = ctx;
	ops->get_substrate_info = linux_get_substrate_info;
	ops->ccsr_read32        = linux_ccsr_read32;
	ops->ccsr_write32       = linux_ccsr_write32;
	ops->muram_memcpy_to    = linux_muram_memcpy_to;
	ops->muram_memcpy_from  = linux_muram_memcpy_from;
	ops->muram_memset       = linux_muram_memset;
	ops->dma32_alloc        = linux_dma32_alloc;
	ops->dma32_free         = linux_dma32_free;
	ops->dma_wmb            = linux_dma_wmb;
	ops->dma_rmb            = linux_dma_rmb;
	ops->monotonic_ns       = linux_monotonic_ns;
	ops->udelay             = linux_udelay;
	ops->log                = linux_log;
}
