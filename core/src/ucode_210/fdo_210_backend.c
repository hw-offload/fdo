/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 210.10.1 autonomous backend: wires KeyGen (FMKG_AR), MURAM internal
 * buffer pool, per-port DDR external hash slab, FE-VM opcode emission,
 * S0 snapshot/rollback, F-293 fail-closed HC/INV0 SYNC, and W4-2/W4-3 recovery.
 */
#include "fdo_core/fdo_210_ehash.h"
#include "fdo_core/fdo_210_ipsec_oh.h"
#include "fdo_core/fdo_210_mc.h"
#include "fdo_core/fdo_crc64.h"
#include "fdo_core/fdo_hc.h"
#include "fdo_core/fdo_keygen.h"
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

/* Exact struct fman_port_rx_bmi_regs vs oh_bmi_regs offsets (fman_port.c:195-318) */
#define FDO_210_BMI_RCCB_REL         0x34U /* RX Coarse Classification Base (NOT 0x2C RPSO) */
#define FDO_210_BMI_OCCB_REL         0x28U /* O/H Coarse Classification Base */

/* Default per-port DDR ehash sizing when full DMA32 HAL is active */
#define FDO_210_DEFAULT_BUCKETS      256U
#define FDO_210_DEFAULT_MAX_FLOWS    512U
#define FDO_210_DEFAULT_MAX_CU       128U
#define FDO_210_ROOT_AD_BYTES        16U
#define FDO_210_ENQ_OBJ_BYTES        16U
#define FDO_210_FLOW_HANDLE_TAG      0x80000000ULL

struct fdo_210_port_state {
	bool                   active;
	bool                   full_hw;
	bool                   l2_only;
	uint8_t                hw_port_id;
	int8_t                 kg_scheme_id;
	uint32_t               family_mask;
	int32_t                root_ad_off;
	int32_t                enq_obj_off;
	struct fdo_ehash_table ehash;
};

struct fdo_210_backend_state {
	bool                      has_int_buf;
	bool                      has_cls_plan0;
	struct fdo_210_int_buf    int_buf;
	struct fdo_210_port_state ports[FDO_MAX_PORTS];
};

static struct fdo_210_backend_state *u210_state(struct fdo_instance *fdo)
{
	return (struct fdo_210_backend_state *)fdo->backend_priv;
}

static struct fdo_210_port_state *u210_find_port(struct fdo_210_backend_state *st,
						 uint8_t hw_port_id,
						 uint32_t *out_idx)
{
	uint32_t i;

	if (!st)
		return NULL;
	for (i = 0U; i < FDO_MAX_PORTS; i++) {
		if (st->ports[i].active && st->ports[i].hw_port_id == hw_port_id) {
			if (out_idx)
				*out_idx = i;
			return &st->ports[i];
		}
	}
	return NULL;
}

static struct fdo_210_port_state *u210_alloc_port(struct fdo_210_backend_state *st,
						  uint8_t hw_port_id)
{
	uint32_t i;

	if (!st)
		return NULL;
	for (i = 0U; i < FDO_MAX_PORTS; i++) {
		if (st->ports[i].active && st->ports[i].hw_port_id == hw_port_id)
			return &st->ports[i];
	}
	for (i = 0U; i < FDO_MAX_PORTS; i++) {
		if (!st->ports[i].active)
			return &st->ports[i];
	}
	return NULL;
}

static bool u210_has_full_hw_hal(const struct fdo_hal_ops *hal)
{
	return hal && hal->dma32_alloc && hal->dma32_free &&
	       hal->muram_alloc && hal->muram_free &&
	       hal->muram_memcpy_to && hal->muram_memset &&
	       hal->ccsr_read32 && hal->ccsr_write32;
}

static int ucode_210_init_global(struct fdo_instance *fdo)
{
	struct fdo_210_backend_state *st = NULL;
	int rc;

	if (!fdo)
		return FDO_EINVAL;
	if (fdo->sub.ucode_family != 210U)
		return FDO_EOPNOTSUPP;

	if (fdo->hal.host_alloc) {
		st = (struct fdo_210_backend_state *)fdo->hal.host_alloc(
			fdo->hal.os_ctx, sizeof(*st));
		if (!st)
			return FDO_ENOMEM;
		fdo_memzero(st, sizeof(*st));
		fdo->backend_priv = st;
	}

	if (st && u210_has_full_hw_hal(&fdo->hal)) {
		rc = fdo_210_int_buf_acquire(&fdo->hal, &st->int_buf);
		if (rc != FDO_OK) {
			fdo->hal.host_free(fdo->hal.os_ctx, st, sizeof(*st));
			fdo->backend_priv = NULL;
			return rc;
		}
		st->has_int_buf = true;
	}
	return FDO_OK;
}

static void ucode_210_teardown_global(struct fdo_instance *fdo)
{
	struct fdo_210_backend_state *st;

	if (!fdo)
		return;
	st = u210_state(fdo);
	if (!st)
		return;

	if (st->has_int_buf && !fdo_hc_is_faulted(fdo)) {
		fdo_210_int_buf_release(&fdo->hal, &st->int_buf);
		st->has_int_buf = false;
	}
	if (fdo->hal.host_free)
		fdo->hal.host_free(fdo->hal.os_ctx, st, sizeof(*st));
	fdo->backend_priv = NULL;
}

static int u210_program_full_port(struct fdo_instance *fdo,
				  struct fdo_210_backend_state *st,
				  struct fdo_210_port_state *ps,
				  const struct fdo_port_hw_info *pinfo,
				  uint32_t family_mask)
{
	struct fdo_kg_scheme_regs sregs;
	uint32_t enq_words[4];
	uint32_t enq_cnt = 0U;
	uint8_t enq_be[16];
	uint8_t ad_be[16];
	uint8_t key_size;
	uint8_t scheme_id = 0U;
	uint32_t i;
	int rc;

	ps->l2_only = (family_mask == (1U << FDO_FLOW_L2_BRIDGED));
	key_size = ps->l2_only ? FDO_KEY_LEN_L2_BRIDGE : FDO_KEY_LEN_ROUTED_DUAL;

	/* 1. Allocate 16B MURAM FE_ENQ object and 16B root AD */
	ps->enq_obj_off = fdo->hal.muram_alloc(fdo->hal.os_ctx,
					       FDO_210_ENQ_OBJ_BYTES, 16U);
	if (ps->enq_obj_off < 0)
		return ps->enq_obj_off;

	rc = fdo_210_fe_desc_encode(FDO_FE_TYPE_ENQ, FDO_FE_ENQ_CONTEXT_OFFSET,
				    FDO_FE_ENQ_FQID | FDO_FE_ENQ_MPPN,
				    FDO_NIA_BMI_AC_ENQ_FRAME, 0U, false,
				    enq_words, &enq_cnt);
	if (rc != FDO_OK)
		goto err_free_enq;
	for (i = 0U; i < 4U; i++)
		fdo_put_be32(enq_be + (i * 4U), enq_words[i]);
	fdo->hal.muram_memcpy_to(fdo->hal.os_ctx, (uint32_t)ps->enq_obj_off,
				 enq_be, sizeof(enq_be));

	ps->root_ad_off = fdo->hal.muram_alloc(fdo->hal.os_ctx,
					       FDO_210_ROOT_AD_BYTES, 16U);
	if (ps->root_ad_off < 0) {
		rc = ps->root_ad_off;
		goto err_free_enq;
	}

	/* 2. Allocate per-port DDR ehash bucket table & flow/CU slabs */
	rc = fdo_210_ehash_table_create_slab(&fdo->hal,
					     FDO_210_DEFAULT_BUCKETS,
					     key_size, 0U,
					     FDO_210_DEFAULT_MAX_FLOWS,
					     FDO_210_DEFAULT_MAX_CU,
					     st->int_buf.aligned_off,
					     &ps->ehash);
	if (rc != FDO_OK)
		goto err_free_ad;

	for (i = 0U; i < 4U; i++)
		fdo_put_be32(ad_be + (i * 4U), ps->ehash.ad[i]);
	fdo->hal.muram_memcpy_to(fdo->hal.os_ctx, (uint32_t)ps->root_ad_off,
				 ad_be, sizeof(ad_be));

	/* 3. Allocate & install KeyGen scheme routing to CC -> ehash root AD */
	rc = fdo_kg_alloc_scheme(&fdo->kg_alloc, &scheme_id);
	if (rc != FDO_OK)
		goto err_free_tbl;

	if (ps->l2_only)
		fdo_kg_build_l2_ekfc_scheme(&sregs, pinfo->default_rx_fqid,
					    0U, FDO_KG_MODE_NIA_AC_CC);
	else
		fdo_kg_build_routed_50b_scheme(&sregs, pinfo->default_rx_fqid,
					       0U, FDO_KG_MODE_NIA_AC_CC);

	/* F-214: pass-all cls-plan0 on this port before binding scheme */
	(void)fdo_kg_hw_cls_plan0_passall(&fdo->hal, pinfo->hw_port_id);

	rc = fdo_kg_hw_write_scheme(&fdo->hal, scheme_id, &sregs, true, true);
	if (rc != FDO_OK)
		goto err_free_scheme;

	rc = fdo_kg_hw_port_bind_scheme(&fdo->hal, pinfo->hw_port_id,
					scheme_id, true);
	if (rc != FDO_OK) {
		(void)fdo_kg_hw_clear_scheme(&fdo->hal, scheme_id);
		goto err_free_scheme;
	}

	ps->kg_scheme_id = (int8_t)scheme_id;
	ps->full_hw = true;
	return FDO_OK;

err_free_scheme:
	(void)fdo_kg_free_scheme(&fdo->kg_alloc, scheme_id);
err_free_tbl:
	fdo_210_ehash_table_destroy(&fdo->hal, &ps->ehash);
err_free_ad:
	fdo->hal.muram_free(fdo->hal.os_ctx, ps->root_ad_off, FDO_210_ROOT_AD_BYTES);
	ps->root_ad_off = -1;
err_free_enq:
	fdo->hal.muram_free(fdo->hal.os_ctx, ps->enq_obj_off, FDO_210_ENQ_OBJ_BYTES);
	ps->enq_obj_off = -1;
	return rc;
}

static int ucode_210_port_engage(struct fdo_instance *fdo, uint8_t hw_port_id,
				 uint32_t family_mask)
{
	struct fdo_210_backend_state *st;
	struct fdo_210_port_state *ps = NULL;
	struct fdo_port_hw_info pinfo;
	uint32_t cc_base;
	int rc;

	if (!fdo || family_mask == 0U || !fdo->hal.port_get_info)
		return FDO_EINVAL;
	if (fdo_hc_is_faulted(fdo))
		return FDO_EIO;

	rc = fdo->hal.port_get_info(fdo->hal.os_ctx, hw_port_id, &pinfo);
	if (rc != FDO_OK)
		return rc;

	rc = fdo_s0_capture_port(fdo, &pinfo);
	if (rc != FDO_OK)
		return rc;

	st = u210_state(fdo);
	if (st && st->has_int_buf) {
		ps = u210_alloc_port(st, hw_port_id);
		if (!ps)
			return FDO_ENOSPC;
		if (ps->active)
			return FDO_EEXIST;
		fdo_memzero(ps, sizeof(*ps));
		ps->hw_port_id   = hw_port_id;
		ps->kg_scheme_id = -1;
		ps->root_ad_off  = -1;
		ps->enq_obj_off  = -1;
		ps->family_mask  = family_mask;
	}

	if (fdo->hal.port_quiesce_rx) {
		rc = fdo->hal.port_quiesce_rx(fdo->hal.os_ctx, hw_port_id);
		if (rc != FDO_OK)
			return rc;
	}

	if (ps && st && st->has_int_buf && u210_has_full_hw_hal(&fdo->hal)) {
		rc = u210_program_full_port(fdo, st, ps, &pinfo, family_mask);
		if (rc != FDO_OK) {
			(void)fdo_s0_restore_port(fdo, hw_port_id);
			if (fdo->hal.port_resume_rx)
				(void)fdo->hal.port_resume_rx(fdo->hal.os_ctx, hw_port_id);
			return rc;
		}
		cc_base = (uint32_t)ps->root_ad_off;
		ps->active = true;
	} else {
		/* Register-only HAL (minimal mock tests) */
		cc_base = 0x00010000U + ((uint32_t)hw_port_id << 8);
	}

	/*
	 * Do NOT overwrite FMBM_RFNE (0x20) with NIA_FM_CTL_AC_CC: RX BMI RFNE
	 * must keep routing frames through Parser -> KeyGen, and KeyGen's scheme
	 * next_engine dispatches to AC_CC using FMBM_RCCB (0x34) as CC root base.
	 */
	if (fdo->hal.ccsr_write32) {
		uint32_t ccb_rel = pinfo.is_oh_port ?
				   FDO_210_BMI_OCCB_REL : FDO_210_BMI_RCCB_REL;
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
	struct fdo_210_backend_state *st;
	struct fdo_210_port_state *ps;
	int sync_rc = FDO_OK;
	int rc;

	if (!fdo)
		return FDO_EINVAL;

	if (fdo->hal.port_quiesce_rx) {
		rc = fdo->hal.port_quiesce_rx(fdo->hal.os_ctx, hw_port_id);
		if (rc != FDO_OK)
			return rc;
	}

	st = u210_state(fdo);
	ps = u210_find_port(st, hw_port_id, NULL);
	if (ps && ps->full_hw && ps->kg_scheme_id >= 0) {
		/* F-323: unbind port scheme and clear KG scheme RAM before S0 restore */
		(void)fdo_kg_hw_port_bind_scheme(&fdo->hal, hw_port_id,
						 (uint8_t)ps->kg_scheme_id, false);
		(void)fdo_kg_hw_clear_scheme(&fdo->hal, (uint8_t)ps->kg_scheme_id);
		(void)fdo_kg_free_scheme(&fdo->kg_alloc, (uint8_t)ps->kg_scheme_id);
		ps->kg_scheme_id = -1;
	}

	rc = fdo_s0_restore_port(fdo, hw_port_id);
	if (rc != FDO_OK)
		return rc;

	/* F-352 / F-293: HC INV0 SYNC quiescence barrier after verified detach */
	if ((fdo->sub.flags & FDO_SUB_CAP_HC_INV0_SYNC) != 0U && fdo->hal.hc_inv0_sync)
		sync_rc = fdo_hc_sync_barrier(fdo);

	/*
	 * F-293 fail-closed memory retention: ONLY free DDR ehash slabs and
	 * MURAM root AD / ENQ objects if the quiescence barrier succeeded.
	 */
	if (ps && ps->full_hw) {
		if (sync_rc == FDO_OK && !fdo_hc_is_faulted(fdo)) {
			(void)fdo_210_ehash_drain(&fdo->hal, &ps->ehash);
			fdo_210_ehash_table_destroy(&fdo->hal, &ps->ehash);
			if (ps->root_ad_off >= 0)
				fdo->hal.muram_free(fdo->hal.os_ctx, ps->root_ad_off,
						    FDO_210_ROOT_AD_BYTES);
			if (ps->enq_obj_off >= 0)
				fdo->hal.muram_free(fdo->hal.os_ctx, ps->enq_obj_off,
						    FDO_210_ENQ_OBJ_BYTES);
			ps->root_ad_off = -1;
			ps->enq_obj_off = -1;
			ps->full_hw = false;
			ps->active = false;
		}
	}

	if (fdo->hal.port_resume_rx) {
		int res_rc = fdo->hal.port_resume_rx(fdo->hal.os_ctx, hw_port_id);
		if (sync_rc == FDO_OK)
			sync_rc = res_rc;
	}
	return sync_rc;
}

static int ucode_210_port_recover(struct fdo_instance *fdo, uint8_t hw_port_id)
{
	struct fdo_210_backend_state *st;
	struct fdo_210_port_state *ps;

	if (!fdo)
		return FDO_EINVAL;
	if (fdo_hc_is_faulted(fdo))
		return FDO_EIO;

	/* W4-2 / W4-3: try quarantine reclaim first if table is merely poisoned */
	st = u210_state(fdo);
	ps = u210_find_port(st, hw_port_id, NULL);
	if (ps && ps->full_hw && ps->ehash.poisoned) {
		int rc = fdo_210_ehash_recover(&fdo->hal, &ps->ehash);
		if (rc == FDO_OK)
			return FDO_OK;
	}
	return ucode_210_port_disengage_s0(fdo, hw_port_id);
}

static int ucode_210_flow_add(struct fdo_instance *fdo,
			      const struct fdo_flow_spec *spec,
			      struct fdo_flow_handle **out_handle)
{
	struct fdo_210_backend_state *st;
	struct fdo_210_port_state *ps = NULL;
	struct fdo_fe_program prog;
	struct fdo_fe_emit_ctx ctx;
	uint8_t key50[FDO_KEY_LEN_ROUTED_DUAL];
	uint8_t key16[FDO_KEY_LEN_L2_BRIDGE];
	const uint8_t *kptr;
	uint8_t klen;
	uint32_t port_idx = 0U;
	uint32_t slot_idx = 0U;
	int rc;

	if (!fdo || !spec)
		return FDO_EINVAL;
	if (fdo_hc_is_faulted(fdo))
		return FDO_EIO;

	if (spec->flow_class == FDO_FLOW_IPSEC_OUTBOUND ||
	    spec->flow_class == FDO_FLOW_IPSEC_INBOUND ||
	    spec->flow_class == FDO_FLOW_IPSEC_NATT_IN) {
		rc = fdo_210_ipsec_validate_spec(spec);
		if (rc != FDO_OK)
			return rc;
	}

	st = u210_state(fdo);
	fdo_memzero(&ctx, sizeof(ctx));
	if (st && st->has_int_buf) {
		ctx.fe_stats_off = st->int_buf.stats_off;
		ctx.fe_frag_off  = st->int_buf.frag_off;
	}
	rc = fdo_210_emit_fe_program(spec, &ctx, &prog);
	if (rc != FDO_OK)
		return rc;

	if (spec->flow_class == FDO_FLOW_L2_BRIDGED) {
		rc = fdo_key_serialize_l2_16b(&spec->match, key16);
		if (rc != FDO_OK)
			return rc;
		kptr = key16;
		klen = (uint8_t)sizeof(key16);
	} else {
		rc = fdo_key_serialize_routed_50b(&spec->match, key50);
		if (rc != FDO_OK)
			return rc;
		kptr = key50;
		klen = (uint8_t)sizeof(key50);
	}

	ps = u210_find_port(st, spec->match.ingress_hw_port_id, &port_idx);
	if (ps && ps->full_hw) {
		rc = fdo_210_ehash_flow_insert(&fdo->hal, &ps->ehash,
					       kptr, klen, &prog,
					       (uint32_t)ps->enq_obj_off,
					       spec->actions.target_tx_fqid,
					       true, false,
					       spec->os_cookie,
					       &slot_idx);
		if (rc != FDO_OK)
			return rc;
		if (out_handle) {
			uint64_t enc = FDO_210_FLOW_HANDLE_TAG |
				       ((uint64_t)port_idx << 24) |
				       ((uint64_t)slot_idx & 0x00FFFFFFULL);
			*out_handle = (struct fdo_flow_handle *)(uintptr_t)enc;
		}
		return FDO_OK;
	}

	/* Minimal register-only HAL fallback */
	(void)fdo_ehash_bucket_index(kptr, klen, 0U, FDO_EHASH_MASK_MAX);
	if (out_handle)
		*out_handle = (struct fdo_flow_handle *)(uintptr_t)(spec->os_cookie ? spec->os_cookie : 1ULL);
	return FDO_OK;
}

static int ucode_210_flow_del(struct fdo_instance *fdo, struct fdo_flow_handle *handle)
{
	struct fdo_210_backend_state *st;
	uint64_t enc;

	if (!fdo || !handle)
		return FDO_EINVAL;

	enc = (uint64_t)(uintptr_t)handle;
	st = u210_state(fdo);
	if (st && (enc & FDO_210_FLOW_HANDLE_TAG) != 0ULL) {
		uint32_t port_idx = (uint32_t)((enc >> 24) & 0x7FU);
		uint32_t slot_idx = (uint32_t)(enc & 0x00FFFFFFULL);
		struct fdo_210_port_state *ps;
		const uint8_t *rec_key;
		uint8_t kcopy[FDO_EHASH_FLOW_KEY_MAX];
		uint8_t klen;

		if (port_idx >= FDO_MAX_PORTS)
			return FDO_EINVAL;
		ps = &st->ports[port_idx];
		if (!ps->active || !ps->full_hw || slot_idx >= ps->ehash.max_flows)
			return FDO_ENOENT;
		if (ps->ehash.flow_meta[slot_idx].state != FDO_EHASH_SLOT_ACTIVE)
			return FDO_ENOENT;

		klen = ps->ehash.flow_meta[slot_idx].key_size;
		if (klen == 0U || klen > FDO_EHASH_FLOW_KEY_MAX)
			return FDO_EINVAL;
		rec_key = (const uint8_t *)ps->ehash.rec_slab_dma.cpu_addr +
			  ((size_t)slot_idx * FDO_EHASH_FLOW_BLK_SIZE) +
			  FDO_EHASH_FLOW_KEY_OFF;
		fdo_memcpy(kcopy, rec_key, klen);
		return fdo_210_ehash_flow_delete(&fdo->hal, &ps->ehash, kcopy, klen);
	}

	if ((fdo->sub.flags & FDO_SUB_CAP_HC_INV0_SYNC) != 0U && fdo->hal.hc_inv0_sync)
		return fdo_hc_sync_barrier(fdo);
	return FDO_OK;
}

static int ucode_210_flow_stats(struct fdo_instance *fdo,
				struct fdo_flow_handle *handle,
				struct fdo_flow_stats *out_stats)
{
	struct fdo_210_backend_state *st;
	uint64_t enc;

	if (!fdo || !handle || !out_stats)
		return FDO_EINVAL;

	enc = (uint64_t)(uintptr_t)handle;
	st = u210_state(fdo);
	if (st && (enc & FDO_210_FLOW_HANDLE_TAG) != 0ULL) {
		uint32_t port_idx = (uint32_t)((enc >> 24) & 0x7FU);
		uint32_t slot_idx = (uint32_t)(enc & 0x00FFFFFFULL);

		if (port_idx >= FDO_MAX_PORTS)
			return FDO_EINVAL;
		if (!st->ports[port_idx].active || !st->ports[port_idx].full_hw)
			return FDO_ENOENT;
		return fdo_210_ehash_flow_read_stats(&fdo->hal,
						     &st->ports[port_idx].ehash,
						     slot_idx, out_stats);
	}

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
	.port_recover      = ucode_210_port_recover,
	.flow_add          = ucode_210_flow_add,
	.flow_del          = ucode_210_flow_del,
	.flow_stats        = ucode_210_flow_stats,
};
