// SPDX-License-Identifier: GPL-2.0-only
/*
 * Linux HAL adapter implementing ALL 23 struct fdo_hal_ops callbacks for
 * freestanding fdo_core. Bridges core/ onto Linux ioread32be/iowrite32be,
 * FMan substrate MURAM, GFP_DMA32 coherent DMA, arm64 barriers, FMan port
 * quiesce/resume, FPM HC INV0 SYNC, QMan FQ drain, spinlocks, and ktime.
 */
#include <linux/delay.h>
#include <linux/dma-mapping.h>
#include <linux/io.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/printk.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stdarg.h>
#include <soc/fsl/qman.h>

#include "fdo_core/fdo_hal.h"
#include "fdo_core/fdo_plcr_ceetm.h"
#include "fdo_core/fdo_types.h"
#include "fdo_core/fdo_ucode.h"
#include "fdo_linux_hal.h"

/*
 * Forward declarations for exported DPAA1 substrate symbols (from 0001 and
 * 0009). Kept here rather than including <linux/fsl/fdo_substrate.h> so
 * struct fdo_substrate_info is defined solely by fdo_core/fdo_abi.h (which is
 * wire-identical).
 */
struct device;
struct fman;
struct fman_port;

extern struct device *fman_get_dev(struct fman *fman);
extern int fdo_get_substrate_info(struct fdo_substrate_info *out);
extern void __iomem *fdo_substrate_get_ccsr_base(struct fman *fman);
extern void __iomem *fdo_substrate_get_muram_base(struct fman *fman);
extern long fdo_substrate_muram_alloc(struct fman *fman, size_t size);
extern void fdo_substrate_muram_free(struct fman *fman, unsigned long offset,
				     size_t size);
extern size_t fdo_substrate_muram_avail(struct fman *fman);
extern int fman_fpm_extc_sync(struct fman *fman, u32 *value,
			      unsigned int *polls);
extern struct fman_port *fman_port_lookup_rx(struct fman *fm, u8 port_id);
extern struct fman_port *fman_port_lookup_oh(struct fman *fm, u8 port_id);
extern int fman_port_disable(struct fman_port *port);
extern int fman_port_enable(struct fman_port *port);
extern u32 fman_port_get_qman_channel_id(struct fman_port *port);

struct fdo_linux_hal_ctx {
	struct fman   *fman;
	struct device *dev;
	void __iomem  *ccsr_base;
	void __iomem  *muram_base;
	spinlock_t     locks[FDO_HAL_MAX_LOCKS];
};

struct fdo_linux_core {
	struct fdo_linux_hal_ctx hal_ctx;
	struct fdo_instance      core;
};

static int linux_get_substrate_info(void *os_ctx, struct fdo_substrate_info *out)
{
	(void)os_ctx;
	if (!out)
		return FDO_EINVAL;
	return fdo_get_substrate_info(out);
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

static int32_t linux_muram_alloc(void *os_ctx, size_t size, size_t align)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;
	long off;
	(void)align;

	if (!ctx || !ctx->fman || !size)
		return FDO_EINVAL;

	off = fdo_substrate_muram_alloc(ctx->fman, size);
	if (off > S32_MAX)
		return FDO_ENOMEM;
	return (int32_t)off;
}

static void linux_muram_free(void *os_ctx, int32_t muram_off, size_t size)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	if (!ctx || !ctx->fman || muram_off < 0 || !size)
		return;
	fdo_substrate_muram_free(ctx->fman, (unsigned long)muram_off, size);
}

static size_t linux_muram_largest_free(void *os_ctx)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	if (!ctx || !ctx->fman)
		return 0;
	return fdo_substrate_muram_avail(ctx->fman);
}

static int linux_dma32_alloc(void *os_ctx, size_t size, size_t align,
			     struct fdo_dma_buf *out)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;
	dma_addr_t dma;
	void *cpu;

	if (!ctx || !ctx->dev || !out || !size || size > FDO_FMAN_DMA32_LIMIT)
		return FDO_EINVAL;
	if (align > PAGE_SIZE)
		return FDO_EINVAL;

	cpu = dma_alloc_coherent(ctx->dev, size, &dma, GFP_KERNEL | GFP_DMA32);
	if (!cpu)
		return FDO_ENOMEM;
	if ((uint64_t)dma > FDO_FMAN_DMA32_LIMIT - (uint64_t)size ||
	    (align > 1U && ((uint64_t)dma & (align - 1U)) != 0ULL)) {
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

static void linux_dma_sync_for_device(void *os_ctx,
				      const struct fdo_dma_buf *buf,
				      size_t off, size_t len)
{
	(void)os_ctx;
	/*
	 * Buffers come from dma_alloc_coherent(); calling dma_sync_single_*
	 * on coherent mappings violates the Linux DMA API. A dma_wmb() is
	 * both legal and sufficient on ARM64 coherent FMan mappings.
	 */
	if (!buf || !len || off > buf->size || len > buf->size - off)
		return;
	dma_wmb();
}

static int linux_port_get_info(void *os_ctx, uint8_t hw_port_id,
			       struct fdo_port_hw_info *out)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;
	struct fman_port *port;
	bool is_oh = false;

	if (!ctx || !ctx->fman || !out)
		return FDO_EINVAL;

	port = fman_port_lookup_rx(ctx->fman, hw_port_id);
	if (!port) {
		port = fman_port_lookup_oh(ctx->fman, hw_port_id);
		is_oh = (port != NULL);
	}
	if (!port)
		return FDO_ENOENT;

	memset(out, 0, sizeof(*out));
	out->hw_port_id = hw_port_id;
	out->is_oh_port = is_oh ? 1U : 0U;
	out->is_10g = (hw_port_id == 0x10U || hw_port_id == 0x11U) ? 1U : 0U;
	/* FMan BMI port CCSR window: 0x00080000 + hw_port_id * 0x1000 */
	out->port_ccsr_offset = 0x00080000U + ((uint32_t)hw_port_id << 12);
	(void)fman_port_get_qman_channel_id(port);
	return FDO_OK;
}

static int linux_port_quiesce_rx(void *os_ctx, uint8_t hw_port_id)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;
	struct fman_port *port;

	if (!ctx || !ctx->fman)
		return FDO_EINVAL;
	port = fman_port_lookup_rx(ctx->fman, hw_port_id);
	if (!port)
		return FDO_ENOENT;
	return fman_port_disable(port);
}

static int linux_port_resume_rx(void *os_ctx, uint8_t hw_port_id)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;
	struct fman_port *port;

	if (!ctx || !ctx->fman)
		return FDO_EINVAL;
	port = fman_port_lookup_rx(ctx->fman, hw_port_id);
	if (!port)
		return FDO_ENOENT;
	return fman_port_enable(port);
}

static int linux_hc_inv0_sync(void *os_ctx)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;
	u32 val = 0;
	unsigned int polls = 0;

	if (!ctx || !ctx->fman)
		return FDO_EINVAL;
	dma_wmb();
	return fman_fpm_extc_sync(ctx->fman, &val, &polls);
}

static int linux_bman_drain_hw_fq(void *os_ctx, uint32_t lfq_hw_fqid)
{
	struct qman_fq fq;
	struct qm_mcr_queryfq_np np;
	unsigned int tries;
	int rc;
	(void)os_ctx;

	if (!lfq_hw_fqid)
		return FDO_EINVAL;

	memset(&fq, 0, sizeof(fq));
	fq.fqid = lfq_hw_fqid;

	for (tries = 0; tries < 200U; tries++) {
		rc = qman_query_fq_np(&fq, &np);
		if (rc)
			return rc;
		/*
		 * qman_query_fq_np() copies raw big-endian QMan MCR words.
		 * Byteswap before masking; without be32_to_cpu(), 1..255
		 * frames evaluate to 0 on little-endian arm64.
		 */
		if ((be32_to_cpu(np.frm_cnt) & qm_mcr_frm_cnt_mask) == 0U)
			return FDO_OK;
		udelay(50U);
	}
	return FDO_ETIMEDOUT;
}

static void linux_lock_irqsave(void *os_ctx, uint32_t lock_id, uint64_t *flags)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;
	unsigned long irqflags = 0;

	if (!ctx || lock_id >= FDO_HAL_MAX_LOCKS) {
		if (flags)
			*flags = 0ULL;
		return;
	}
	spin_lock_irqsave(&ctx->locks[lock_id], irqflags);
	if (flags)
		*flags = (uint64_t)irqflags;
}

static void linux_unlock_irqrestore(void *os_ctx, uint32_t lock_id,
				    uint64_t flags)
{
	struct fdo_linux_hal_ctx *ctx = os_ctx;

	if (!ctx || lock_id >= FDO_HAL_MAX_LOCKS)
		return;
	spin_unlock_irqrestore(&ctx->locks[lock_id], (unsigned long)flags);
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

static void *linux_host_alloc(void *os_ctx, size_t size)
{
	(void)os_ctx;
	if (!size)
		return NULL;
	return kvzalloc(size, GFP_KERNEL);
}

static void linux_host_free(void *os_ctx, void *ptr, size_t size)
{
	(void)os_ctx;
	(void)size;
	kvfree(ptr);
}

static void fdo_linux_hal_bind(struct fdo_hal_ops *ops,
			       struct fdo_linux_hal_ctx *ctx)
{
	memset(ops, 0, sizeof(*ops));
	ops->os_ctx              = ctx;
	ops->get_substrate_info  = linux_get_substrate_info;
	ops->ccsr_read32         = linux_ccsr_read32;
	ops->ccsr_write32        = linux_ccsr_write32;
	ops->muram_memcpy_to     = linux_muram_memcpy_to;
	ops->muram_memcpy_from   = linux_muram_memcpy_from;
	ops->muram_memset        = linux_muram_memset;
	ops->muram_alloc         = linux_muram_alloc;
	ops->muram_free          = linux_muram_free;
	ops->muram_largest_free  = linux_muram_largest_free;
	ops->dma32_alloc         = linux_dma32_alloc;
	ops->dma32_free          = linux_dma32_free;
	ops->dma_wmb             = linux_dma_wmb;
	ops->dma_rmb             = linux_dma_rmb;
	ops->dma_sync_for_device = linux_dma_sync_for_device;
	ops->port_get_info       = linux_port_get_info;
	ops->port_quiesce_rx     = linux_port_quiesce_rx;
	ops->port_resume_rx      = linux_port_resume_rx;
	ops->hc_inv0_sync        = linux_hc_inv0_sync;
	ops->bman_drain_hw_fq    = linux_bman_drain_hw_fq;
	ops->lock_irqsave        = linux_lock_irqsave;
	ops->unlock_irqrestore   = linux_unlock_irqrestore;
	ops->monotonic_ns        = linux_monotonic_ns;
	ops->udelay              = linux_udelay;
	ops->log                 = linux_log;
	ops->host_alloc          = linux_host_alloc;
	ops->host_free           = linux_host_free;
}

struct fdo_linux_core *fdo_linux_core_create(struct fman *fman)
{
	struct fdo_linux_core *lc;
	struct fdo_hal_ops ops;
	unsigned int i;
	int rc;

	if (!fman)
		return NULL;

	lc = kzalloc(sizeof(*lc), GFP_KERNEL);
	if (!lc)
		return NULL;

	lc->hal_ctx.fman       = fman;
	lc->hal_ctx.dev        = fman_get_dev(fman);
	lc->hal_ctx.ccsr_base  = fdo_substrate_get_ccsr_base(fman);
	lc->hal_ctx.muram_base = fdo_substrate_get_muram_base(fman);
	for (i = 0; i < FDO_HAL_MAX_LOCKS; i++)
		spin_lock_init(&lc->hal_ctx.locks[i]);

	if (!lc->hal_ctx.dev || !lc->hal_ctx.ccsr_base || !lc->hal_ctx.muram_base) {
		pr_err("fdo_core: missing FMan CCSR/MURAM substrate mappings\n");
		kfree(lc);
		return NULL;
	}

	fdo_linux_hal_bind(&ops, &lc->hal_ctx);
	rc = fdo_core_init(&lc->core, &ops);
	if (rc != FDO_OK) {
		pr_warn("fdo_core: core init returned %d (continuing in S0)\n", rc);
		kfree(lc);
		return NULL;
	}

	pr_info("fdo_core: initialized backend '%s' (tier=%d, caps=0x%08x)\n",
		lc->core.ops ? lc->core.ops->name : "none",
		lc->core.ops ? (int)lc->core.ops->tier : 0,
		lc->core.ops ? lc->core.ops->cap_mask : 0U);
	return lc;
}

void fdo_linux_core_destroy(struct fdo_linux_core *lc)
{
	if (!lc)
		return;
	fdo_core_teardown(&lc->core);
	kfree(lc);
}

int fdo_linux_core_plcr_install(struct fdo_linux_core *lc, u8 port_id,
				u8 profile_id, u64 cir, u64 pir,
				u32 cbs, u32 pbs, u32 next_nia,
				bool trtcm, bool color_aware,
				bool drop_yellow, bool pkt_mode,
				bool no_pmr)
{
	struct fdo_plcr_hw_spec spec;

	if (!lc)
		return -ENODEV;

	spec.cir_rate    = cir;
	spec.pir_rate    = pir;
	spec.cbs         = cbs;
	spec.pbs         = pbs;
	spec.next_nia    = next_nia;
	spec.trtcm       = trtcm;
	spec.color_aware = color_aware;
	spec.drop_yellow = drop_yellow;
	spec.pkt_mode    = pkt_mode;
	spec.no_pmr      = no_pmr;

	return fdo_plcr_hw_install(&lc->core.hal, port_id, profile_id, &spec);
}

int fdo_linux_core_plcr_read_counters(struct fdo_linux_core *lc,
				      u8 profile_id, u32 *green,
				      u32 *yellow, u32 *red)
{
	if (!lc)
		return -ENODEV;
	return fdo_plcr_hw_read_counters(&lc->core.hal, profile_id,
					 green, yellow, red);
}

int fdo_linux_core_plcr_destroy(struct fdo_linux_core *lc, u8 port_id,
				u8 profile_id, bool has_pmr)
{
	if (!lc)
		return -ENODEV;
	return fdo_plcr_hw_destroy(&lc->core.hal, port_id, profile_id, has_pmr);
}
