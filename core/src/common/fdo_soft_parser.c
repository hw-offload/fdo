/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_soft_parser.h"
#include "fdo_core/fdo_types.h"

int fdo_soft_parser_validate(const struct fdo_sp_image *img)
{
	if (!img || !img->code || img->code_len == 0U)
		return FDO_EINVAL;
	if ((img->code_len & 3U) != 0U || (img->load_offset & 3U) != 0U)
		return FDO_EINVAL;
	if ((size_t)img->load_offset + img->code_len > FDO_SOFT_PARSER_SRAM_BYTES)
		return FDO_ERANGE;
	return FDO_OK;
}

int fdo_soft_parser_load(const struct fdo_hal_ops *hal,
			 const struct fdo_sp_image *img)
{
	uint32_t rpimac;
	int rc;

	rc = fdo_soft_parser_validate(img);
	if (rc != FDO_OK)
		return rc;
	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;

	/* Disable global parser block (FMPR_RPIMAC[EN]=0) around SRAM write */
	rpimac = hal->ccsr_read32(hal->os_ctx, FDO_FMPR_RPIMAC_OFF);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPR_RPIMAC_OFF,
			  rpimac & ~FDO_FMPR_RPIMAC_EN);

	/* Phase 2B: stream 32-bit words into Soft Parser SRAM window */
	(void)img;

	/* Restore FMPR_RPIMAC */
	hal->ccsr_write32(hal->os_ctx, FDO_FMPR_RPIMAC_OFF, rpimac);
	return FDO_OK;
}
