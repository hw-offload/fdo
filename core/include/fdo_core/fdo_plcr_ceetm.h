/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef FDO_CORE_PLCR_CEETM_H
#define FDO_CORE_PLCR_CEETM_H

#include "fdo_types.h"
#include "fdo_hal.h"

/* Separate 16 KiB PRAM (256 x 64 B profiles; does not draw from 384 KiB MURAM) */
#define FDO_FMPL_MAX_PROFILES  256U
#define FDO_FMPL_BASE_OFF      0x000C0000U
#define FDO_FMPL_GCR_OFF       (FDO_FMPL_BASE_OFF + 0x00U)
#define FDO_FMPL_GCR_EN        0x80000000U /* Policer master enable */
#define FDO_FMPL_GCR_STEN      0x40000000U /* Global colour stats enable (0xC0500002 with DEFNIA) */

enum fdo_plcr_alg {
	FDO_PLCR_ALG_PASS_THROUGH = 0,
	FDO_PLCR_ALG_RFC2698      = 1,
	FDO_PLCR_ALG_RFC4115      = 2,
};

struct fdo_plcr_profile {
	uint16_t          profile_id;
	enum fdo_plcr_alg alg;
	bool              packet_mode; /* true = pps, false = bps */
	uint64_t          cir;
	uint64_t          pir;
	uint32_t          cbs;
	uint32_t          pbs;
};

int fdo_plcr_enable_global(const struct fdo_hal_ops *hal);
int fdo_plcr_validate_profile(const struct fdo_plcr_profile *p);

#endif /* FDO_CORE_PLCR_CEETM_H */
