/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

/* Relative offsets within struct fman_port_rx_bmi_regs vs oh_bmi_regs (fman_port.c:195-318) */
#define FDO_BMI_CFG_REL     0x00U
#define FDO_BMI_CFG_EN      0x80000000U
#define FDO_BMI_RFNE_REL    0x20U /* RX FMBM_RFNE */
#define FDO_BMI_RCCB_REL    0x34U /* RX FMBM_RCCB (NOT 0x2C RPSO) */
#define FDO_BMI_OFNE_REL    0x14U /* O/H FMBM_OFNE */
#define FDO_BMI_OCCB_REL    0x28U /* O/H FMBM_OCCB */

static struct fdo_port_s0_snapshot *find_snap(struct fdo_instance *fdo,
					      uint8_t hw_port_id, bool create)
{
	uint32_t i;
	struct fdo_port_s0_snapshot *free_slot = NULL;

	for (i = 0; i < FDO_MAX_PORTS; i++) {
		if (fdo->s0_snap[i].valid &&
		    fdo->s0_snap[i].hw_port_id == hw_port_id)
			return &fdo->s0_snap[i];
		if (!fdo->s0_snap[i].valid && !free_slot)
			free_slot = &fdo->s0_snap[i];
	}
	return create ? free_slot : NULL;
}

int fdo_s0_capture_port(struct fdo_instance *fdo,
			const struct fdo_port_hw_info *pinfo)
{
	struct fdo_port_s0_snapshot *s;
	uint32_t base, fne_rel, ccb_rel;

	if (!fdo || !pinfo || !fdo->hal.ccsr_read32)
		return FDO_EINVAL;

	s = find_snap(fdo, pinfo->hw_port_id, true);
	if (!s)
		return FDO_ENOSPC;
	if (s->valid)
		return FDO_OK; /* Preserve original S0 snapshot on re-engage */

	base = pinfo->port_ccsr_offset;
	fne_rel = pinfo->is_oh_port ? FDO_BMI_OFNE_REL : FDO_BMI_RFNE_REL;
	ccb_rel = pinfo->is_oh_port ? FDO_BMI_OCCB_REL : FDO_BMI_RCCB_REL;
	s->hw_port_id = pinfo->hw_port_id;
	s->is_oh_port = pinfo->is_oh_port != 0U;
	s->port_ccsr_offset = base;
	s->fmbm_rcfg = fdo->hal.ccsr_read32(fdo->hal.os_ctx, base + FDO_BMI_CFG_REL);
	s->fmbm_rfne = fdo->hal.ccsr_read32(fdo->hal.os_ctx, base + fne_rel);
	s->fmbm_rccb = fdo->hal.ccsr_read32(fdo->hal.os_ctx, base + ccb_rel);
	s->valid = true;
	return FDO_OK;
}

int fdo_s0_restore_port(struct fdo_instance *fdo, uint8_t hw_port_id)
{
	struct fdo_port_s0_snapshot *s;
	uint32_t base, fne_rel, ccb_rel, rb_rfne, rb_rccb;

	if (!fdo || !fdo->hal.ccsr_write32 || !fdo->hal.ccsr_read32)
		return FDO_EINVAL;

	s = find_snap(fdo, hw_port_id, false);
	if (!s || !s->valid)
		return FDO_ENOENT;

	base = s->port_ccsr_offset;
	fne_rel = s->is_oh_port ? FDO_BMI_OFNE_REL : FDO_BMI_RFNE_REL;
	ccb_rel = s->is_oh_port ? FDO_BMI_OCCB_REL : FDO_BMI_RCCB_REL;
	fdo->hal.ccsr_write32(fdo->hal.os_ctx, base + fne_rel, s->fmbm_rfne);
	fdo->hal.ccsr_write32(fdo->hal.os_ctx, base + ccb_rel, s->fmbm_rccb);
	/* Keep BMI_PORT_CFG_EN cleared until caller completes INV0 SYNC and port_resume_rx() */
	fdo->hal.ccsr_write32(fdo->hal.os_ctx, base + FDO_BMI_CFG_REL,
			      s->fmbm_rcfg & ~FDO_BMI_CFG_EN);

	rb_rfne = fdo->hal.ccsr_read32(fdo->hal.os_ctx, base + fne_rel);
	rb_rccb = fdo->hal.ccsr_read32(fdo->hal.os_ctx, base + ccb_rel);
	if (rb_rfne != s->fmbm_rfne || rb_rccb != s->fmbm_rccb)
		return FDO_EIO;

	s->valid = false;
	return FDO_OK;
}

int fdo_core_init(struct fdo_instance *fdo, const struct fdo_hal_ops *hal)
{
	int rc;

	if (!fdo || !hal || !hal->get_substrate_info)
		return FDO_EINVAL;

	fdo_memzero(fdo, sizeof(*fdo));
	fdo->hal = *hal;

	rc = fdo->hal.get_substrate_info(fdo->hal.os_ctx, &fdo->sub);
	if (rc != FDO_OK)
		return rc;

	if (fdo->sub.magic != FDO_DPAA1_SUBSTRATE_MAGIC ||
	    fdo->sub.version != FDO_DPAA1_SUBSTRATE_VERSION)
		return FDO_EOPNOTSUPP;

	fdo_muram_budget_init(&fdo->muram, &fdo->sub);
	fdo_kg_alloc_init(&fdo->kg_alloc, 0U);

	fdo->ops = fdo_ucode_select_ops(&fdo->sub);
	if (!fdo->ops)
		return FDO_EOPNOTSUPP; /* Fail closed: stay in S0 */

	if (fdo->ops->init_global) {
		rc = fdo->ops->init_global(fdo);
		if (rc != FDO_OK) {
			fdo->ops = NULL;
			return rc;
		}
	}

	fdo->initialized = true;
	return FDO_OK;
}

void fdo_core_teardown(struct fdo_instance *fdo)
{
	uint32_t i;

	if (!fdo || !fdo->initialized)
		return;

	for (i = 0; i < FDO_MAX_PORTS; i++) {
		if (fdo->s0_snap[i].valid && fdo->ops && fdo->ops->port_disengage_s0)
			(void)fdo->ops->port_disengage_s0(fdo, fdo->s0_snap[i].hw_port_id);
	}
	if (fdo->ops && fdo->ops->teardown_global)
		fdo->ops->teardown_global(fdo);

	fdo->initialized = false;
	fdo->ops = NULL;
}

int fdo_core_port_engage(struct fdo_instance *fdo, uint8_t hw_port_id,
			 uint32_t family_mask)
{
	if (!fdo || !fdo->initialized || !fdo->ops || !fdo->ops->port_engage)
		return FDO_ENODEV;
	return fdo->ops->port_engage(fdo, hw_port_id, family_mask);
}

int fdo_core_port_disengage_s0(struct fdo_instance *fdo, uint8_t hw_port_id)
{
	if (!fdo || !fdo->initialized || !fdo->ops || !fdo->ops->port_disengage_s0)
		return FDO_ENODEV;
	return fdo->ops->port_disengage_s0(fdo, hw_port_id);
}

int fdo_core_port_recover(struct fdo_instance *fdo, uint8_t hw_port_id)
{
	if (!fdo || !fdo->initialized || !fdo->ops)
		return FDO_ENODEV;
	if (fdo->ops->port_recover)
		return fdo->ops->port_recover(fdo, hw_port_id);
	if (fdo->ops->port_disengage_s0)
		return fdo->ops->port_disengage_s0(fdo, hw_port_id);
	return FDO_EOPNOTSUPP;
}

int fdo_core_flow_add(struct fdo_instance *fdo, const struct fdo_flow_spec *spec,
		      struct fdo_flow_handle **out_handle)
{
	if (!fdo || !fdo->initialized || !fdo->ops || !fdo->ops->flow_add)
		return FDO_ENODEV;
	return fdo->ops->flow_add(fdo, spec, out_handle);
}

int fdo_core_flow_del(struct fdo_instance *fdo, struct fdo_flow_handle *handle)
{
	if (!fdo || !fdo->initialized || !fdo->ops || !fdo->ops->flow_del)
		return FDO_ENODEV;
	return fdo->ops->flow_del(fdo, handle);
}

int fdo_core_flow_stats(struct fdo_instance *fdo, struct fdo_flow_handle *handle,
			struct fdo_flow_stats *out_stats)
{
	if (!fdo || !fdo->initialized || !fdo->ops || !fdo->ops->flow_stats)
		return FDO_ENODEV;
	return fdo->ops->flow_stats(fdo, handle, out_stats);
}
