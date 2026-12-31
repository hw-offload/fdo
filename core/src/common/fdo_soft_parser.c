/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_soft_parser.h"
#include "fdo_core/fdo_types.h"

int fdo_soft_parser_validate(const struct fdo_sp_image *img)
{
	if (!img || !img->code || img->code_len == 0U)
		return FDO_EINVAL;
	if ((img->code_len & 3U) != 0U || (img->load_offset & 3U) != 0U)
		return FDO_EINVAL;
	if ((size_t)img->load_offset > FDO_SOFT_PARSER_SRAM_BYTES ||
	    img->code_len > FDO_SOFT_PARSER_SRAM_BYTES - (size_t)img->load_offset)
		return FDO_ERANGE;
	return FDO_OK;
}

int fdo_soft_parser_load(const struct fdo_hal_ops *hal,
			 const struct fdo_sp_image *img)
{
	uint32_t rpimac, poll;
	int rc;

	rc = fdo_soft_parser_validate(img);
	if (rc != FDO_OK)
		return rc;
	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;

	/* Disable global parser block (FMPR_RPIMAC[EN]=0) and wait for PSTAT idle */
	rpimac = hal->ccsr_read32(hal->os_ctx, FDO_FMPR_RPIMAC_OFF);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPR_RPIMAC_OFF,
			  rpimac & ~FDO_FMPR_RPIMAC_EN);

	for (poll = 0U; poll < 1000U; poll++) {
		if ((hal->ccsr_read32(hal->os_ctx, FDO_FMPR_RPIMAC_OFF) &
		     FDO_FMPR_RPIMAC_PSTAT) == 0U)
			break;
		if (hal->udelay)
			hal->udelay(hal->os_ctx, 1U);
	}
	if (poll == 1000U) {
		hal->ccsr_write32(hal->os_ctx, FDO_FMPR_RPIMAC_OFF, rpimac);
		return FDO_ETIMEDOUT;
	}

	/* Stream 32-bit words into Soft Parser SRAM window */
	for (poll = 0U; poll < (uint32_t)(img->code_len / 4U); poll++) {
		uint32_t w = fdo_get_be32(img->code + (size_t)poll * 4U);
		hal->ccsr_write32(hal->os_ctx,
				  FDO_SOFT_PARSER_BASE_OFF + (uint32_t)img->load_offset + (poll * 4U),
				  w);
	}

	/* Restore FMPR_RPIMAC */
	hal->ccsr_write32(hal->os_ctx, FDO_FMPR_RPIMAC_OFF, rpimac);
	return FDO_OK;
}
