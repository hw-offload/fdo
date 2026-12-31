/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 106.x / 108.x Assisted Backend (FDO_TIER_106_ASSISTED).
 * Guardrail: NEVER emits 210-only DDR ehash NIA descriptors, Slot 19 aging,
 * or FE-VM packet-edit opcodes.
 */
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_plcr_ceetm.h"
#include "fdo_core/fdo_types.h"

extern bool fdo_106_cc_acl_eligible(const struct fdo_flow_spec *spec);
extern int  fdo_106_hm_cache_admit(struct fdo_instance *fdo,
				   const struct fdo_flow_spec *spec);

static int ucode_106_init_global(struct fdo_instance *fdo)
{
	if (!fdo)
		return FDO_EINVAL;
	if (fdo->sub.ucode_family != 106U && fdo->sub.ucode_family != 108U)
		return FDO_EOPNOTSUPP;
	return FDO_OK;
}

static void ucode_106_teardown_global(struct fdo_instance *fdo)
{
	(void)fdo;
}

static int ucode_106_port_engage(struct fdo_instance *fdo, uint8_t hw_port_id,
				 uint32_t family_mask)
{
	struct fdo_port_hw_info pinfo;
	int rc;

	if (!fdo || family_mask == 0U || !fdo->hal.port_get_info)
		return FDO_EINVAL;

	rc = fdo->hal.port_get_info(fdo->hal.os_ctx, hw_port_id, &pinfo);
	if (rc != FDO_OK)
		return rc;

	/* Capture S0 state; NEVER overwrite FMBM_RFNE with 210 AC_CC FE vector */
	return fdo_s0_capture_port(fdo, &pinfo);
}

static int ucode_106_port_disengage_s0(struct fdo_instance *fdo, uint8_t hw_port_id)
{
	if (!fdo)
		return FDO_EINVAL;
	return fdo_s0_restore_port(fdo, hw_port_id);
}

static int ucode_106_flow_add(struct fdo_instance *fdo,
			      const struct fdo_flow_spec *spec,
			      struct fdo_flow_handle **out_handle)
{
	if (!fdo || !spec)
		return FDO_EINVAL;

	/* Tier 106-B stateless drop ACL check */
	if (fdo_106_cc_acl_eligible(spec)) {
		if (out_handle)
			*out_handle = (struct fdo_flow_handle *)(uintptr_t)(spec->os_cookie ? spec->os_cookie : 1ULL);
		return FDO_OK;
	}

	/* Tier 106-C opt-in elephant cache (off by default -> FDO_EOPNOTSUPP) */
	return fdo_106_hm_cache_admit(fdo, spec);
}

static int ucode_106_flow_del(struct fdo_instance *fdo, struct fdo_flow_handle *handle)
{
	if (!fdo || !handle)
		return FDO_EINVAL;
	return FDO_OK;
}

static int ucode_106_flow_stats(struct fdo_instance *fdo,
				struct fdo_flow_handle *handle,
				struct fdo_flow_stats *out_stats)
{
	if (!fdo || !handle || !out_stats)
		return FDO_EINVAL;
	fdo_memzero(out_stats, sizeof(*out_stats));
	return FDO_OK;
}

const struct fdo_ucode_ops fdo_ucode_106_ops = {
	.name = "qef-106-assisted",
	.tier = FDO_TIER_106_ASSISTED,
	.cap_mask = FDO_CAP_HW_PARSER_KEYGEN_RSS |
		    FDO_CAP_HW_POLICER_FMPL |
		    FDO_CAP_HW_QOS_CEETM |
		    FDO_CAP_RX_PARSE_HASH_ASSIST,
	.init_global       = ucode_106_init_global,
	.teardown_global   = ucode_106_teardown_global,
	.port_engage       = ucode_106_port_engage,
	.port_disengage_s0 = ucode_106_port_disengage_s0,
	.port_recover      = ucode_106_port_disengage_s0,
	.flow_add          = ucode_106_flow_add,
	.flow_del          = ucode_106_flow_del,
	.flow_stats        = ucode_106_flow_stats,
};
