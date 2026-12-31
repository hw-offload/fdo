/* SPDX-License-Identifier: BSD-2-Clause */
/*
 * FreeBSD HAL adapter skeleton implementing struct fdo_hal_ops over bus_space,
 * bus_dma (strictly bounded to BUS_SPACE_MAXADDR_32BIT < 4 GiB), vmem(9) MURAM,
 * and FreeBSD memory barriers.
 */
#include <sys/param.h>
#include <sys/bus.h>
#include <sys/kernel.h>
#include <sys/module.h>
#include <sys/systm.h>
#include <machine/bus.h>

#include "fdo_core/fdo_hal.h"
#include "fdo_core/fdo_types.h"
#include "fdo_core/fdo_ucode.h"

struct fdo_freebsd_hal_ctx {
	device_t           dev;
	bus_space_tag_t    bst;
	bus_space_handle_t ccsr_bsh;
	bus_space_handle_t muram_bsh;
	struct fdo_substrate_info sub;
};

static int fbsd_get_substrate_info(void *os_ctx, struct fdo_substrate_info *out)
{
	struct fdo_freebsd_hal_ctx *ctx = os_ctx;

	if (!ctx || !out)
		return FDO_EINVAL;
	*out = ctx->sub;
	return FDO_OK;
}

static uint32_t fbsd_ccsr_read32(void *os_ctx, uint32_t offset)
{
	struct fdo_freebsd_hal_ctx *ctx = os_ctx;

	return be32toh(bus_space_read_4(ctx->bst, ctx->ccsr_bsh, offset));
}

static void fbsd_ccsr_write32(void *os_ctx, uint32_t offset, uint32_t val)
{
	struct fdo_freebsd_hal_ctx *ctx = os_ctx;

	bus_space_write_4(ctx->bst, ctx->ccsr_bsh, offset, htobe32(val));
}

static void fbsd_dma_wmb(void *os_ctx)
{
	(void)os_ctx;
	wmb();
}

static void fbsd_dma_rmb(void *os_ctx)
{
	(void)os_ctx;
	rmb();
}

static void fbsd_udelay(void *os_ctx, uint32_t usec)
{
	(void)os_ctx;
	DELAY(usec);
}

void fdo_freebsd_hal_bind(struct fdo_hal_ops *ops, struct fdo_freebsd_hal_ctx *ctx);

void fdo_freebsd_hal_bind(struct fdo_hal_ops *ops, struct fdo_freebsd_hal_ctx *ctx)
{
	memset(ops, 0, sizeof(*ops));
	ops->os_ctx             = ctx;
	ops->get_substrate_info = fbsd_get_substrate_info;
	ops->ccsr_read32        = fbsd_ccsr_read32;
	ops->ccsr_write32       = fbsd_ccsr_write32;
	ops->dma_wmb            = fbsd_dma_wmb;
	ops->dma_rmb            = fbsd_dma_rmb;
	ops->udelay             = fbsd_udelay;
}
