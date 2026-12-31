/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Freestanding C99 FMan KeyGen (FMKG) scheme allocator, silicon key
 * serializers, and FMKG_AR indirect register engine (RM §5.10 / §8.7.4).
 */
#include "fdo_core/fdo_keygen.h"
#include "fdo_core/fdo_types.h"

static void kg_lock(const struct fdo_hal_ops *hal, uint64_t *flags)
{
	if (hal->lock_irqsave)
		hal->lock_irqsave(hal->os_ctx, FDO_HAL_LOCK_KG_HW, flags);
	else
		*flags = 0ULL;
}

static void kg_unlock(const struct fdo_hal_ops *hal, uint64_t flags)
{
	if (hal->unlock_irqrestore)
		hal->unlock_irqrestore(hal->os_ctx, FDO_HAL_LOCK_KG_HW, flags);
}

static int kg_wait_ar(const struct fdo_hal_ops *hal)
{
	uint32_t i, val;

	for (i = 0; i < FDO_FMKG_AR_POLL_COUNT; i++) {
		val = hal->ccsr_read32(hal->os_ctx, FDO_FMKG_AR_OFF);
		if ((val & FDO_FMKG_AR_GO) == 0U)
			return (val & FDO_FMKG_AR_ER) ? FDO_EIO : FDO_OK;
		if (hal->udelay)
			hal->udelay(hal->os_ctx, 1U);
	}
	return FDO_ETIMEDOUT;
}

static int kg_exec_ar(const struct fdo_hal_ops *hal, uint32_t ar)
{
	if (kg_wait_ar(hal) != FDO_OK)
		return FDO_EBUSY;
	hal->ccsr_write32(hal->os_ctx, FDO_FMKG_AR_OFF, ar);
	return kg_wait_ar(hal);
}

static void kg_regs_to_words(const struct fdo_kg_scheme_regs *r,
			     uint32_t w[FDO_KG_SCHEME_WORDS])
{
	uint32_t i;

	w[0]  = r->mode;
	w[1]  = r->ekfc;
	w[2]  = r->ekdv;
	w[3]  = r->bmch;
	w[4]  = r->bmcl;
	w[5]  = r->fqb;
	w[6]  = r->hc;
	w[7]  = r->ppc;
	for (i = 0; i < FDO_KG_NUM_GEC_REGS; i++)
		w[8U + i] = r->gec[i];
	w[16] = r->spc;
	w[17] = r->dv0;
	w[18] = r->dv1;
	w[19] = r->ccbs;
	w[20] = r->mv;
	w[21] = r->om;
	w[22] = r->vsp;
}

static void kg_words_to_regs(const uint32_t w[FDO_KG_SCHEME_WORDS],
			     struct fdo_kg_scheme_regs *r)
{
	uint32_t i;

	r->mode = w[0];
	r->ekfc = w[1];
	r->ekdv = w[2];
	r->bmch = w[3];
	r->bmcl = w[4];
	r->fqb  = w[5];
	r->hc   = w[6];
	r->ppc  = w[7];
	for (i = 0; i < FDO_KG_NUM_GEC_REGS; i++)
		r->gec[i] = w[8U + i];
	r->spc  = w[16];
	r->dv0  = w[17];
	r->dv1  = w[18];
	r->ccbs = w[19];
	r->mv   = w[20];
	r->om   = w[21];
	r->vsp  = w[22];
}

void fdo_kg_alloc_init(struct fdo_kg_allocator *alloc, uint32_t s0_rss_mask)
{
	if (!alloc)
		return;
	alloc->s0_rss_mask = s0_rss_mask;
	alloc->allocated_mask = s0_rss_mask;
}

int fdo_kg_alloc_scheme(struct fdo_kg_allocator *alloc, uint8_t *scheme_id_out)
{
	uint8_t i;

	if (!alloc || !scheme_id_out)
		return FDO_EINVAL;

	for (i = 0; i < FDO_KG_MAX_SCHEMES; i++) {
		uint32_t bit = (1U << i);
		if ((alloc->allocated_mask & bit) == 0U) {
			alloc->allocated_mask |= bit;
			*scheme_id_out = i;
			return FDO_OK;
		}
	}
	return FDO_ENOSPC;
}

int fdo_kg_free_scheme(struct fdo_kg_allocator *alloc, uint8_t scheme_id)
{
	uint32_t bit;

	if (!alloc || scheme_id >= FDO_KG_MAX_SCHEMES)
		return FDO_EINVAL;
	bit = (1U << scheme_id);
	/* Never free an OS-owned S0 RSS scheme */
	if (alloc->s0_rss_mask & bit)
		return FDO_EPERM;
	alloc->allocated_mask &= ~bit;
	return FDO_OK;
}

/*
 * Exact F-259 50-byte dual-lane GEC routed key layout:
 *   [0]      family byte (0x40 IPv4, 0x60 IPv6)
 *   [1..4]   IPv4 src (zero if v6)
 *   [5..8]   IPv4 dst (zero if v6)
 *   [9..24]  IPv6 src (zero if v4)
 *   [25..40] IPv6 dst (zero if v4)
 *   [41]     ip_proto
 *   [42..43] src_port (NBO)
 *   [44..45] dst_port (NBO)
 *   [46..47] ingress_vlan_vid & 0x0FFF (BE16)
 *   [48..49] pppoe_session_id (BE16)
 */
int fdo_key_serialize_routed_50b(const struct fdo_flow_tuple *t,
				 uint8_t out[FDO_KEY_LEN_ROUTED_DUAL])
{
	if (!t || !out)
		return FDO_EINVAL;

	fdo_memzero(out, FDO_KEY_LEN_ROUTED_DUAL);
	if (t->addr_family == 4U) {
		out[0] = FDO_FE_FAMILY_V4;
		fdo_memcpy(&out[1], &t->src_ip.v4, 4U);
		fdo_memcpy(&out[5], &t->dst_ip.v4, 4U);
	} else if (t->addr_family == 6U) {
		out[0] = FDO_FE_FAMILY_V6;
		fdo_memcpy(&out[9], t->src_ip.v6, 16U);
		fdo_memcpy(&out[25], t->dst_ip.v6, 16U);
	} else {
		return FDO_EINVAL;
	}

	out[41] = t->ip_proto;
	fdo_memcpy(&out[42], &t->src_port, 2U);
	fdo_memcpy(&out[44], &t->dst_port, 2U);
	fdo_put_be16(&out[46], (uint16_t)(t->ingress_vlan_vid & 0x0fffU));
	fdo_put_be16(&out[48], t->pppoe_session_id);
	return FDO_OK;
}

/*
 * Exact F-255 / B7a 16-byte L2 bridge key layout:
 *   [0..5]   dst_mac
 *   [6..11]  src_mac
 *   [12..13] outer_vlan_tci (BE16, 0 if untagged)
 *   [14..15] eth_type (NBO: 0x0800 IPv4 / 0x86DD IPv6)
 */
int fdo_key_serialize_l2_16b(const struct fdo_flow_tuple *t,
			     uint8_t out[FDO_KEY_LEN_L2_BRIDGE])
{
	if (!t || !out)
		return FDO_EINVAL;

	fdo_memcpy(&out[0], t->dst_mac, 6U);
	fdo_memcpy(&out[6], t->src_mac, 6U);
	fdo_put_be16(&out[12], t->outer_vlan_tci);
	fdo_memcpy(&out[14], &t->eth_type, 2U);
	return FDO_OK;
}

/* Legacy 14-byte IPv4 EKFC key: 0x00 | SIP(4) | DIP(4) | PROTO(1) | SPORT(2) | DPORT(2) */
int fdo_key_serialize_ekfc_v4(const struct fdo_flow_tuple *t,
			      uint8_t out[FDO_KEY_LEN_EKFC_V4])
{
	if (!t || !out || t->addr_family != 4U)
		return FDO_EINVAL;

	out[0] = 0U; /* F-188: PORT_ID reads scheme default 0x00 */
	fdo_memcpy(&out[1], &t->src_ip.v4, 4U);
	fdo_memcpy(&out[5], &t->dst_ip.v4, 4U);
	out[9] = t->ip_proto;
	fdo_memcpy(&out[10], &t->src_port, 2U);
	fdo_memcpy(&out[12], &t->dst_port, 2U);
	return FDO_OK;
}

/* Cold-boot hardware reset image (F-323 verified) */
void fdo_kg_scheme_init_reset(struct fdo_kg_scheme_regs *r)
{
	uint32_t i;

	if (!r)
		return;
	fdo_memzero(r, sizeof(*r));
	r->bmcl = FDO_KG_BMCL_RESET;
	for (i = 0; i < FDO_KG_NUM_GEC_REGS; i++)
		r->gec[i] = FDO_KG_GEC_RESET;
}

/*
 * Build F-259 50-byte dual-lane GEC routed scheme (pure GEC, EKFC=0,
 * zeroed defaults F-179, no-op BMCL F-242, HC=0 F-201).
 */
void fdo_kg_build_routed_50b_scheme(struct fdo_kg_scheme_regs *r,
				    uint32_t default_fqid,
				    uint32_t match_vector,
				    uint32_t next_nia)
{
	if (!r)
		return;
	fdo_kg_scheme_init_reset(r);
	r->mode   = FDO_KG_MODE_EN | (next_nia & 0x7FFFFFFFU);
	r->ekfc   = 0U;
	r->ekdv   = 0U;
	r->dv0    = 0U;
	r->dv1    = 0U;
	r->bmch   = 0U;
	r->bmcl   = FDO_KG_BMCL_RESET;
	r->fqb    = default_fqid & 0x00FFFFFFU;
	r->hc     = 0U;
	r->ppc    = FDO_KG_PPC_NONE;
	r->vsp    = FDO_KG_VSP_NO_KSPEN;
	r->mv     = match_vector;
	r->gec[0] = FDO_KG_GEC_DUAL_FAMILY;
	r->gec[1] = FDO_KG_GEC_DUAL_V4_ADDRS;
	r->gec[2] = FDO_KG_GEC_DUAL_V6_SRC;
	r->gec[3] = FDO_KG_GEC_DUAL_V6_DST;
	r->gec[4] = FDO_KG_GEC_DUAL_PROTO;
	r->gec[5] = FDO_KG_GEC_DUAL_L4_PORTS;
	r->gec[6] = FDO_KG_GEC_DUAL_VLAN1_TCI;
	r->gec[7] = FDO_KG_GEC_DUAL_PPPOE_SID;
}

/* Build B7a / F-255 16-byte L2 bridge scheme (EKFC = MACDST|MACSRC|TCI1|ETYPE = 0x74000000) */
void fdo_kg_build_l2_ekfc_scheme(struct fdo_kg_scheme_regs *r,
				 uint32_t default_fqid,
				 uint32_t match_vector,
				 uint32_t next_nia)
{
	if (!r)
		return;
	fdo_kg_scheme_init_reset(r);
	r->mode = FDO_KG_MODE_EN | (next_nia & 0x7FFFFFFFU);
	r->ekfc = FDO_KG_KN_MACDST | FDO_KG_KN_MACSRC |
		  FDO_KG_KN_TCI1   | FDO_KG_KN_ETYPE;
	r->ekdv = 0U;
	r->dv0  = 0U;
	r->dv1  = 0U;
	r->bmch = 0U;
	r->bmcl = FDO_KG_BMCL_RESET;
	r->fqb  = default_fqid & 0x00FFFFFFU;
	r->hc   = 0U;
	r->ppc  = FDO_KG_PPC_NONE;
	r->vsp  = FDO_KG_VSP_NO_KSPEN;
	r->mv   = match_vector;
}

int fdo_kg_hw_write_scheme(const struct fdo_hal_ops *hal, uint8_t scheme_id,
			   const struct fdo_kg_scheme_regs *regs,
			   bool update_spc, bool verify_readback)
{
	uint32_t words[FDO_KG_SCHEME_WORDS], rb[FDO_KG_SCHEME_WORDS];
	uint64_t flags;
	uint32_t i, ar;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32 || !regs ||
	    scheme_id >= FDO_KG_MAX_SCHEMES)
		return FDO_EINVAL;

	kg_regs_to_words(regs, words);

	kg_lock(hal, &flags);
	/* Wait for FMKG_AR[GO]==0 BEFORE staging FMKG_AWR words */
	if (kg_wait_ar(hal) != FDO_OK) {
		kg_unlock(hal, flags);
		return FDO_EBUSY;
	}
	for (i = 0; i < FDO_KG_SCHEME_WORDS; i++)
		hal->ccsr_write32(hal->os_ctx, FDO_FMKG_AWR_OFF + (i * 4U), words[i]);

	ar = FDO_FMKG_AR_GO | FDO_FMKG_AR_WRITE | FDO_FMKG_AR_SEL_SCHEME |
	     ((uint32_t)scheme_id << FDO_FMKG_AR_NUM_SHIFT) |
	     (update_spc ? FDO_FMKG_AR_WSEL_SPC : 0U);
	rc = kg_exec_ar(hal, ar);

	if (rc == FDO_OK && verify_readback) {
		ar = FDO_FMKG_AR_GO | FDO_FMKG_AR_READ | FDO_FMKG_AR_SEL_SCHEME |
		     ((uint32_t)scheme_id << FDO_FMKG_AR_NUM_SHIFT);
		rc = kg_exec_ar(hal, ar);
		if (rc == FDO_OK) {
			for (i = 0; i < FDO_KG_SCHEME_WORDS; i++) {
				rb[i] = hal->ccsr_read32(hal->os_ctx,
							 FDO_FMKG_AWR_OFF + (i * 4U));
				/* Exclude live kgse_spc (word 16): packet hits can increment it */
				if (i == 16U)
					continue;
				if (rb[i] != words[i]) {
					rc = FDO_EIO;
					break;
				}
			}
		}
	}
	kg_unlock(hal, flags);
	return rc;
}

int fdo_kg_hw_read_scheme(const struct fdo_hal_ops *hal, uint8_t scheme_id,
			  struct fdo_kg_scheme_regs *out)
{
	uint32_t words[FDO_KG_SCHEME_WORDS];
	uint64_t flags;
	uint32_t i, ar;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32 || !out ||
	    scheme_id >= FDO_KG_MAX_SCHEMES)
		return FDO_EINVAL;

	kg_lock(hal, &flags);
	ar = FDO_FMKG_AR_GO | FDO_FMKG_AR_READ | FDO_FMKG_AR_SEL_SCHEME |
	     ((uint32_t)scheme_id << FDO_FMKG_AR_NUM_SHIFT);
	rc = kg_exec_ar(hal, ar);
	if (rc == FDO_OK) {
		for (i = 0; i < FDO_KG_SCHEME_WORDS; i++)
			words[i] = hal->ccsr_read32(hal->os_ctx,
						    FDO_FMKG_AWR_OFF + (i * 4U));
		kg_words_to_regs(words, out);
	}
	kg_unlock(hal, flags);
	return rc;
}

int fdo_kg_hw_clear_scheme(const struct fdo_hal_ops *hal, uint8_t scheme_id)
{
	struct fdo_kg_scheme_regs rst;

	fdo_kg_scheme_init_reset(&rst);
	return fdo_kg_hw_write_scheme(hal, scheme_id, &rst, true, true);
}

int fdo_kg_hw_read_spc(const struct fdo_hal_ops *hal, uint8_t scheme_id,
		       uint32_t *spc_out)
{
	struct fdo_kg_scheme_regs rb;
	int rc;

	if (!spc_out)
		return FDO_EINVAL;
	rc = fdo_kg_hw_read_scheme(hal, scheme_id, &rb);
	if (rc == FDO_OK)
		*spc_out = rb.spc;
	return rc;
}

/* F-214: set classification-plan group 0 = 0xFFFFFFFF across all 8 entries + verify */
int fdo_kg_hw_cls_plan0_passall(const struct fdo_hal_ops *hal, uint8_t hw_port_id)
{
	uint64_t flags;
	uint32_t i, ar, rv;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;

	kg_lock(hal, &flags);
	if (kg_wait_ar(hal) != FDO_OK) {
		kg_unlock(hal, flags);
		return FDO_EBUSY;
	}
	for (i = 0; i < 8U; i++)
		hal->ccsr_write32(hal->os_ctx, FDO_FMKG_AWR_OFF + (i * 4U), 0xFFFFFFFFU);

	ar = FDO_FMKG_AR_GO | FDO_FMKG_AR_WRITE | FDO_FMKG_AR_SEL_CLS_PLAN |
	     FDO_FMKG_AR_WSEL_ALL_CP | ((uint32_t)hw_port_id & 0x3FU);
	rc = kg_exec_ar(hal, ar);
	if (rc == FDO_OK) {
		ar = FDO_FMKG_AR_GO | FDO_FMKG_AR_READ | FDO_FMKG_AR_SEL_CLS_PLAN |
		     FDO_FMKG_AR_WSEL_ALL_CP | ((uint32_t)hw_port_id & 0x3FU);
		rc = kg_exec_ar(hal, ar);
		if (rc == FDO_OK) {
			rv = hal->ccsr_read32(hal->os_ctx, FDO_FMKG_AWR_OFF);
			if (rv != 0xFFFFFFFFU)
				rc = FDO_EIO;
		}
	}
	kg_unlock(hal, flags);
	return rc;
}

int fdo_kg_hw_port_init_partition(const struct fdo_hal_ops *hal, uint8_t hw_port_id,
				  uint32_t schemes_vec, uint32_t cpp)
{
	uint64_t flags;
	uint32_t ar;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32 ||
	    hw_port_id < 0x02U || hw_port_id > 0x3FU)
		return FDO_EINVAL;

	kg_lock(hal, &flags);
	if (kg_wait_ar(hal) != FDO_OK) {
		kg_unlock(hal, flags);
		return FDO_EBUSY;
	}
	hal->ccsr_write32(hal->os_ctx, FDO_FMKG_AWR_OFF + 0U, schemes_vec);
	hal->ccsr_write32(hal->os_ctx, FDO_FMKG_AWR_OFF + 4U, cpp);
	ar = FDO_FMKG_AR_GO | FDO_FMKG_AR_WRITE | FDO_FMKG_AR_SEL_PORT_ENTRY |
	     FDO_FMKG_AR_WSEL_PE_BOTH | ((uint32_t)hw_port_id & 0x3FU);
	rc = kg_exec_ar(hal, ar);
	kg_unlock(hal, flags);
	return rc;
}

int fdo_kg_hw_port_bind_scheme(const struct fdo_hal_ops *hal, uint8_t hw_port_id,
			       uint8_t scheme_id, bool bind)
{
	uint64_t flags;
	uint32_t ar, sp, bit;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32 ||
	    scheme_id >= FDO_KG_MAX_SCHEMES ||
	    hw_port_id < 0x02U || hw_port_id > 0x3FU)
		return FDO_EINVAL;

	bit = 0x80000000U >> scheme_id; /* MSB-first scheme partition vector */

	kg_lock(hal, &flags);
	ar = FDO_FMKG_AR_GO | FDO_FMKG_AR_READ | FDO_FMKG_AR_SEL_PORT_ENTRY |
	     FDO_FMKG_AR_WSEL_PE_SP | ((uint32_t)hw_port_id & 0x3FU);
	rc = kg_exec_ar(hal, ar);
	if (rc == FDO_OK) {
		sp = hal->ccsr_read32(hal->os_ctx, FDO_FMKG_AWR_OFF);
		if (bind)
			sp |= bit;
		else
			sp &= ~bit;
		hal->ccsr_write32(hal->os_ctx, FDO_FMKG_AWR_OFF, sp);
		ar = FDO_FMKG_AR_GO | FDO_FMKG_AR_WRITE | FDO_FMKG_AR_SEL_PORT_ENTRY |
		     FDO_FMKG_AR_WSEL_PE_SP | ((uint32_t)hw_port_id & 0x3FU);
		rc = kg_exec_ar(hal, ar);
	}
	kg_unlock(hal, flags);
	return rc;
}
