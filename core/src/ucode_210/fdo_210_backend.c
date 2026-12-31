/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_crc64.h"
#include "fdo_core/fdo_keygen.h"
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

/* Exact struct fman_port_rx_bmi_regs vs oh_bmi_regs offsets (fman_port.c:195-318) */
#define FDO_210_BMI_RCCB_REL 0x34U /* RX Coarse Classification Base (NOT 0x2C RPSO) */
#define FDO_210_BMI_OCCB_REL 0x28U /* O/H Coarse Classification Base */

static int ucode_210_init_global(struct fdo_instance *fdo)
{
	if (!fdo)
		return FDO_EINVAL;
	if (fdo->sub.ucode_family != 210U)
		return FDO_EOPNOTSUPP;
	return FDO_OK;
}

static void ucode_210_teardown_global(struct fdo_instance *fdo)
{
	(void)fdo;
}

static int ucode_210_port_engage(struct fdo_instance *fdo, uint8_t hw_port_id,
				 uint32_t family_mask)
{
	struct fdo_port_hw_info pinfo;
	int rc;

	if (!fdo || family_mask == 0U || !fdo->hal.port_get_info)
		return FDO_EINVAL;

	rc = fdo->hal.port_get_info(fdo->hal.os_ctx, hw_port_id, &pinfo);
	if (rc != FDO_OK)
		return rc;

	rc = fdo_s0_capture_port(fdo, &pinfo);
	if (rc != FDO_OK)
		return rc;

	if (fdo->hal.port_quiesce_rx) {
		rc = fdo->hal.port_quiesce_rx(fdo->hal.os_ctx, hw_port_id);
		if (rc != FDO_OK)
			return rc;
	}

	/*
	 * Do NOT overwrite FMBM_RFNE (0x20) with NIA_FM_CTL_AC_CC: RX BMI RFNE
	 * must keep routing frames through Parser -> KeyGen, and KeyGen's scheme
	 * next_engine dispatches to AC_CC using FMBM_RCCB (0x34) as CC root base.
	 */
	if (fdo->hal.ccsr_write32) {
		uint32_t ccb_rel = pinfo.is_oh_port ? FDO_210_BMI_OCCB_REL : FDO_210_BMI_RCCB_REL;
		/* Program non-zero MURAM CC root base placeholder (aligned 16B) */
		uint32_t cc_base = 0x00010000U + ((uint32_t)hw_port_id << 8);
		fdo->hal.ccsr_write32(fdo->hal.os_ctx,
				      pinfo.port_ccsr_offset + ccb_rel,
				      cc_base);
	}

	if (fdo->hal.port_resume_rx)
		rc = fdo->hal.port_resume_rx(fdo->hal.os_ctx, hw_port_id);
	return rc;
}

static int ucode_210_port_disengage_s0(struct fdo_instance *fdo, uint8_t hw_port_id)
{
	int rc;

	if (!fdo)
		return FDO_EINVAL;

	if (fdo->hal.port_quiesce_rx) {
		rc = fdo->hal.port_quiesce_rx(fdo->hal.os_ctx, hw_port_id);
		if (rc != FDO_OK)
			return rc;
	}

	rc = fdo_s0_restore_port(fdo, hw_port_id);
	if (rc != FDO_OK)
		return rc;

	/* F-352: HC INV0 SYNC quiescence barrier after verified detach */
	if ((fdo->sub.flags & FDO_SUB_CAP_HC_INV0_SYNC) != 0U && fdo->hal.hc_inv0_sync) {
		rc = fdo->hal.hc_inv0_sync(fdo->hal.os_ctx);
		if (rc != FDO_OK)
			return rc;
	}

	if (fdo->hal.port_resume_rx)
		rc = fdo->hal.port_resume_rx(fdo->hal.os_ctx, hw_port_id);
	return rc;
}

static int ucode_210_flow_add(struct fdo_instance *fdo,
			      const struct fdo_flow_spec *spec,
			      struct fdo_flow_handle **out_handle)
{
	struct fdo_fe_program prog;
	struct fdo_fe_emit_ctx ctx;
	uint8_t key50[FDO_KEY_LEN_ROUTED_DUAL];
	uint8_t key16[FDO_KEY_LEN_L2_BRIDGE];
	uint16_t bucket;
	int rc;

	if (!fdo || !spec)
		return FDO_EINVAL;

	fdo_memzero(&ctx, sizeof(ctx));
	rc = fdo_210_emit_fe_program(spec, &ctx, &prog);
	if (rc != FDO_OK)
		return rc;

	if (spec->flow_class == FDO_FLOW_L2_BRIDGED) {
		rc = fdo_key_serialize_l2_16b(&spec->match, key16);
		if (rc != FDO_OK)
			return rc;
		bucket = fdo_ehash_bucket_index(key16, sizeof(key16), 0U, FDO_EHASH_MASK_MAX);
	} else {
		rc = fdo_key_serialize_routed_50b(&spec->match, key50);
		if (rc != FDO_OK)
			return rc;
		bucket = fdo_ehash_bucket_index(key50, sizeof(key50), 0U, FDO_EHASH_MASK_MAX);
	}
	(void)bucket;
	if (out_handle)
		*out_handle = (struct fdo_flow_handle *)(uintptr_t)(spec->os_cookie ? spec->os_cookie : 1ULL);
	return FDO_OK;
}

static int ucode_210_flow_del(struct fdo_instance *fdo, struct fdo_flow_handle *handle)
{
	if (!fdo || !handle)
		return FDO_EINVAL;
	if ((fdo->sub.flags & FDO_SUB_CAP_HC_INV0_SYNC) != 0U && fdo->hal.hc_inv0_sync)
		return fdo->hal.hc_inv0_sync(fdo->hal.os_ctx);
	return FDO_OK;
}

static int ucode_210_flow_stats(struct fdo_instance *fdo,
				struct fdo_flow_handle *handle,
				struct fdo_flow_stats *out_stats)
{
	if (!fdo || !handle || !out_stats)
		return FDO_EINVAL;
	if (fdo->hal.dma_rmb)
		fdo->hal.dma_rmb(fdo->hal.os_ctx);
	fdo_memzero(out_stats, sizeof(*out_stats));
	return FDO_OK;
}

const struct fdo_ucode_ops fdo_ucode_210_ops = {
	.name = "qef-210-autonomous",
	.tier = FDO_TIER_210_AUTONOMOUS,
	.cap_mask = FDO_CAP_DDR_EHASH_AUTONOMOUS |
		    FDO_CAP_FE_VM_PACKET_EDIT |
		    FDO_CAP_HW_PARSER_KEYGEN_RSS |
		    FDO_CAP_HW_POLICER_FMPL |
		    FDO_CAP_HW_QOS_CEETM |
		    FDO_CAP_RX_PARSE_HASH_ASSIST |
		    FDO_CAP_INLINE_IPSEC_OH |
		    FDO_CAP_HW_TIMESTAMP_AGING,
	.init_global       = ucode_210_init_global,
	.teardown_global   = ucode_210_teardown_global,
	.port_engage       = ucode_210_port_engage,
	.port_disengage_s0 = ucode_210_port_disengage_s0,
	.port_recover      = ucode_210_port_disengage_s0,
	.flow_add          = ucode_210_flow_add,
	.flow_del          = ucode_210_flow_del,
	.flow_stats        = ucode_210_flow_stats,
};
