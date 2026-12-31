/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_SOFT_PARSER_H
#define FDO_CORE_SOFT_PARSER_H

#include "fdo_types.h"
#include "fdo_hal.h"

#define FDO_SOFT_PARSER_SRAM_BYTES 2048U /* Dedicated 2 KiB SRAM (not MURAM) */
#define FDO_SOFT_PARSER_BASE_OFF   0x000C7000U
#define FDO_FMPR_RPIMAC_OFF        (FDO_SOFT_PARSER_BASE_OFF + 0x844U)
#define FDO_FMPR_RPIMAC_EN         (1U << 0)
#define FDO_FMPR_RPIMAC_PSTAT      (1U << 8)

struct fdo_sp_image {
	const uint8_t *code;
	size_t         code_len;
	uint16_t       load_offset;
	uint8_t        lcv_mask;
};

int fdo_soft_parser_validate(const struct fdo_sp_image *img);
int fdo_soft_parser_load(const struct fdo_hal_ops *hal,
			 const struct fdo_sp_image *img);

#endif /* FDO_CORE_SOFT_PARSER_H */
