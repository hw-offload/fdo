/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_plcr_ceetm.h"
#include "fdo_core/fdo_types.h"

int fdo_plcr_enable_global(const struct fdo_hal_ops *hal)
{
	uint32_t gcr, rb;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;

	gcr = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_GCR_OFF);
	gcr |= (FDO_FMPL_GCR_EN | FDO_FMPL_GCR_STEN);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_GCR_OFF, gcr);

	rb = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_GCR_OFF);
	if ((rb & (FDO_FMPL_GCR_EN | FDO_FMPL_GCR_STEN)) !=
	    (FDO_FMPL_GCR_EN | FDO_FMPL_GCR_STEN))
		return FDO_EIO;

	return FDO_OK;
}

int fdo_plcr_validate_profile(const struct fdo_plcr_profile *p)
{
	if (!p || p->profile_id >= FDO_FMPL_MAX_PROFILES)
		return FDO_EINVAL;
	if (p->alg == FDO_PLCR_ALG_RFC2698 && p->pir < p->cir)
		return FDO_EINVAL;
	return FDO_OK;
}
