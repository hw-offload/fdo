/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 106.x / 108.x Tier 106-A RX Parse-Result + KeyGen hash validator
 * (aligned with dpaa_eth.c FM_FD_STAT_RX_ERRORS and specs/x7-slow-path-l4cv-hash-spec.md).
 */
#include "fdo_core/fdo_types.h"

#define FDO_FM_FD_STAT_L4CV        0x00000004U

/* Exact FM_FD_STAT_RX_ERRORS from dpaa_eth.c:76-81 + fman.h:26-63:
 * DMA (0x01000000) | PHYSICAL (0x00080000) | SIZE (0x00040000) |
 * CLS_DISCARD (0x00020000) | EXTRACTION (0x00008000) | NO_SCHEME (0x00004000) |
 * PRS_TIMEOUT (0x00000080) | PRS_ILL_INSTRUCT (0x00000040) | PRS_HDR_ERR (0x00000020)
 */
#define FDO_FM_FD_STAT_RX_ERRORS   0x010EC0E0U

FDO_STATIC_ASSERT(FDO_FM_FD_STAT_RX_ERRORS ==
	(0x01000000U | 0x00080000U | 0x00040000U | 0x00020000U |
	 0x00008000U | 0x00004000U | 0x00000080U | 0x00000040U | 0x00000020U),
	rx_err_mask_exact);

struct fdo_rx_assist_result {
	bool     csum_valid;
	bool     hash_valid;
	bool     is_l4_hash;
	uint32_t kg_hash32;
};

void fdo_106_rx_assist_eval(uint32_t fd_status, const uint8_t *hash_prefix,
			    struct fdo_rx_assist_result *out);

void fdo_106_rx_assist_eval(uint32_t fd_status, const uint8_t *hash_prefix,
			    struct fdo_rx_assist_result *out)
{
	if (!out)
		return;
	fdo_memzero(out, sizeof(*out));

	/* Never mark checksum valid when any parser/RX error bit is set (X7 negative gate) */
	if ((fd_status & FDO_FM_FD_STAT_RX_ERRORS) != 0U)
		return;

	if ((fd_status & FDO_FM_FD_STAT_L4CV) != 0U) {
		out->csum_valid = true;
		out->is_l4_hash = true;
	}
	if (hash_prefix) {
		out->kg_hash32 = fdo_get_be32(hash_prefix);
		out->hash_valid = true;
	}
}
