/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Freestanding C99 FMan Policer (FMPL) hardware engine.
 * Faithful silicon port of LS1046A RM §8.7 indirect 16-word profile-entry
 * window + FMPL_PAR GO handshake + RFC 2698 16.16 fixed-point rate encoder.
 */
#include "fdo_core/fdo_plcr_ceetm.h"
#include "fdo_core/fdo_types.h"

static void plcr_lock(const struct fdo_hal_ops *hal, uint64_t *flags)
{
	if (hal->lock_irqsave)
		hal->lock_irqsave(hal->os_ctx, FDO_HAL_LOCK_PLCR_HW, flags);
	else
		*flags = 0ULL;
}

static void plcr_unlock(const struct fdo_hal_ops *hal, uint64_t flags)
{
	if (hal->unlock_irqrestore)
		hal->unlock_irqrestore(hal->os_ctx, FDO_HAL_LOCK_PLCR_HW, flags);
}

static int plcr_wait_par(const struct fdo_hal_ops *hal)
{
	uint32_t i;

	for (i = 0; i < FDO_FMPL_PAR_POLL_COUNT; i++) {
		if ((hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PAR_OFF) &
		     FDO_FMPL_PAR_GO) == 0U)
			return FDO_OK;
		if (hal->udelay)
			hal->udelay(hal->os_ctx, 1U);
	}
	return FDO_ETIMEDOUT;
}

static int plcr_write_par(const struct fdo_hal_ops *hal, uint32_t par)
{
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PAR_OFF, par);
	return plcr_wait_par(hal);
}

static int plcr_read_par(const struct fdo_hal_ops *hal, uint8_t profile_id,
			 uint32_t word_mask)
{
	if (plcr_wait_par(hal) != FDO_OK)
		return FDO_EBUSY;
	return plcr_write_par(hal,
			      FDO_FMPL_PAR_GO | FDO_FMPL_PAR_R |
			      ((uint32_t)profile_id << FDO_FMPL_PAR_PNUM_SHIFT) |
			      (word_mask & FDO_FMPL_PAR_PWSEL_MASK));
}

static int plcr_verify_profile(const struct fdo_hal_ops *hal, uint8_t profile_id,
			       const struct fdo_plcr_profile_regs *expected)
{
	uint32_t mode;
	int rc;

	rc = plcr_read_par(hal, profile_id, FDO_FMPL_PAR_PWSEL_MASK);
	if (rc != FDO_OK)
		return rc;

	mode = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PEMODE_OFF);
	if (!expected)
		return (mode & FDO_FMPL_PEMODE_PI) ? FDO_EIO : FDO_OK;

	if (mode != expected->pemode ||
	    hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PEGNIA_OFF) != expected->pegnia ||
	    hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PEYNIA_OFF) != expected->peynia ||
	    hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PERNIA_OFF) != expected->pernia)
		return FDO_EIO;

	return FDO_OK;
}

uint32_t fdo_plcr_calc_fpp(uint32_t fpp_shift)
{
	if (fpp_shift > 15U)
		return 15U - (0x1fU - fpp_shift);
	return 16U + fpp_shift;
}

/*
 * Modular u64 overflow cancellation (identical to fman_pcd_plcr.c):
 * At high rates ((shifted << 16)) wraps mod 2^64 by the exact same amount as
 * ((*p_integer << 16) * div), so their unsigned difference equals the exact
 * remainder (< div < 2^37). Do not clamp intermediate values.
 */
static void plcr_get_inforate(uint64_t rate, uint32_t fpp_shift, bool pkt_mode,
			      uint64_t *p_integer, uint64_t *p_fraction)
{
	uint64_t tmp = rate * FDO_FMPL_TSU_TENTH_NANO;
	uint64_t div = pkt_mode ? FDO_FMPL_PKT_DIV : FDO_FMPL_BYTE_DIV;
	uint64_t shifted = tmp << fpp_shift;
	uint64_t integer = shifted / div;
	uint64_t rem = (shifted << 16) - ((integer << 16) * div);

	*p_integer = integer;
	*p_fraction = rem / div;
}

void fdo_plcr_calc_rates(uint64_t cir_rate, uint64_t pir_rate,
			 uint32_t cbs, uint32_t pbs, bool pkt_mode,
			 uint32_t *cir_out, uint32_t *cbs_out,
			 uint32_t *pir_out, uint32_t *pbs_out,
			 uint32_t *fpp_out)
{
	uint64_t integer, fraction;
	uint64_t faster = (cir_rate > pir_rate) ? cir_rate : pir_rate;
	uint32_t temp, fpp_shift = 0U;

	plcr_get_inforate(faster, 0U, pkt_mode, &integer, &fraction);
	temp = (uint32_t)((integer << 16) & 0xFFFFFFFFULL);

	if (temp != 0U) {
		while ((temp & 0x80000000U) == 0U) {
			temp <<= 1;
			fpp_shift++;
		}
		if (fpp_shift > 15U)
			fpp_shift = 15U;
	} else {
		temp = (uint32_t)fraction;
		if (temp == 0U) {
			fpp_shift = 31U;
		} else {
			fpp_shift = 16U;
			while ((temp & 0x8000U) == 0U) {
				temp <<= 1;
				fpp_shift++;
			}
		}
	}

	plcr_get_inforate(cir_rate, fpp_shift, pkt_mode, &integer, &fraction);
	*cir_out = (uint32_t)((integer << 16) | (fraction & 0xFFFFU));
	plcr_get_inforate(pir_rate, fpp_shift, pkt_mode, &integer, &fraction);
	*pir_out = (uint32_t)((integer << 16) | (fraction & 0xFFFFU));

	*cbs_out = cbs;
	*pbs_out = pbs;
	*fpp_out = fdo_plcr_calc_fpp(fpp_shift);
}

int fdo_plcr_validate_hw_spec(uint8_t port_id, const struct fdo_plcr_hw_spec *spec)
{
	if (!spec)
		return FDO_EINVAL;
	if (spec->no_pmr ? (port_id > 63U) : (port_id < 1U || port_id > 63U))
		return FDO_EINVAL;
	if (spec->cir_rate == 0ULL || spec->cbs == 0U)
		return FDO_EINVAL;

	if (spec->pkt_mode) {
		if (spec->cir_rate > FDO_FMPL_MAX_PKT_RATE ||
		    spec->pir_rate > FDO_FMPL_MAX_PKT_RATE ||
		    spec->cbs > FDO_FMPL_MAX_PKT_BURST ||
		    spec->pbs > FDO_FMPL_MAX_PKT_BURST)
			return FDO_ERANGE;
	} else {
		if (spec->cir_rate > FDO_FMPL_MAX_BPS ||
		    spec->pir_rate > FDO_FMPL_MAX_BPS)
			return FDO_ERANGE;
	}

	if (spec->trtcm && (spec->pir_rate < spec->cir_rate || spec->pbs == 0U))
		return FDO_ERANGE;

	return FDO_OK;
}

void fdo_plcr_build_profile_regs(const struct fdo_plcr_hw_spec *spec,
				 struct fdo_plcr_profile_regs *r)
{
	uint32_t cir, cbs, pir_eir, pbs_ebs, fpp;
	uint32_t pemode, pass_nia;

	fdo_plcr_calc_rates(spec->cir_rate, spec->pir_rate, spec->cbs,
			    spec->pbs, spec->pkt_mode,
			    &cir, &cbs, &pir_eir, &pbs_ebs, &fpp);

	pemode = FDO_FMPL_PEMODE_PI | FDO_FMPL_PEMODE_ALG_RFC2698;
	if (!spec->color_aware)
		pemode |= FDO_FMPL_PEMODE_CBLND;
	if (spec->pkt_mode)
		pemode |= FDO_FMPL_PEMODE_PKT;
	else
		pemode |= FDO_FMPL_PEMODE_FLS_L2;
	pemode |= (fpp << FDO_FMPL_PEMODE_FPP_SHIFT);

	pass_nia = spec->next_nia ?
		(FDO_FMPL_NIA_VALID | (spec->next_nia & 0x00FFFFFFU)) :
		FDO_FMPL_NIA_ENQUEUE;

	r->pemode    = pemode;
	r->pegnia    = pass_nia;
	r->peynia    = spec->drop_yellow ? FDO_FMPL_NIA_DISCARD : pass_nia;
	r->pernia    = FDO_FMPL_NIA_DISCARD;
	r->pecir     = cir;
	r->pecbs     = cbs;
	r->pepir_eir = pir_eir;
	r->pepbs_ebs = pbs_ebs;
	r->pelts     = 0U;
	r->pects     = 0xFFFFFFFFU; /* Committed token bucket full */
	r->pepts_ets = 0xFFFFFFFFU; /* Peak token bucket full */
	r->pegpc     = 0U;
	r->peypc     = 0U;
	r->perpc     = 0U;
	r->perypc    = 0U;
	r->perrpc    = 0U;
}

int fdo_plcr_enable_global(const struct fdo_hal_ops *hal)
{
	uint64_t flags;
	uint32_t gcr, rb;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;

	plcr_lock(hal, &flags);
	gcr = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_GCR_OFF);
	gcr |= (FDO_FMPL_GCR_EN | FDO_FMPL_GCR_STEN);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_GCR_OFF, gcr);
	rb = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_GCR_OFF);
	plcr_unlock(hal, flags);

	if ((rb & (FDO_FMPL_GCR_EN | FDO_FMPL_GCR_STEN)) !=
	    (FDO_FMPL_GCR_EN | FDO_FMPL_GCR_STEN))
		return FDO_EIO;

	return FDO_OK;
}

int fdo_plcr_validate_profile(const struct fdo_plcr_profile *p)
{
	if (!p || p->profile_id >= FDO_FMPL_MAX_PROFILES)
		return FDO_EINVAL;
	if (p->alg == FDO_PLCR_ALG_RFC2698 && p->pir < p->cir)
		return FDO_EINVAL;
	return FDO_OK;
}

int fdo_plcr_hw_install(const struct fdo_hal_ops *hal, uint8_t port_id,
			uint8_t profile_id, const struct fdo_plcr_hw_spec *spec)
{
	struct fdo_plcr_profile_regs regs;
	uint64_t flags;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;

	rc = fdo_plcr_validate_hw_spec(port_id, spec);
	if (rc != FDO_OK)
		return rc;

	fdo_plcr_build_profile_regs(spec, &regs);

	plcr_lock(hal, &flags);
	if (plcr_wait_par(hal) != FDO_OK) {
		plcr_unlock(hal, flags);
		return FDO_EBUSY;
	}

	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEMODE_OFF,    regs.pemode);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEGNIA_OFF,    regs.pegnia);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEYNIA_OFF,    regs.peynia);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PERNIA_OFF,    regs.pernia);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PECIR_OFF,     regs.pecir);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PECBS_OFF,     regs.pecbs);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEPIR_EIR_OFF, regs.pepir_eir);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEPBS_EBS_OFF, regs.pepbs_ebs);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PELTS_OFF,     regs.pelts);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PECTS_OFF,     regs.pects);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEPTS_ETS_OFF, regs.pepts_ets);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEGPC_OFF,     regs.pegpc);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEYPC_OFF,     regs.peypc);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PERPC_OFF,     regs.perpc);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PERYPC_OFF,    regs.perypc);
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PERRPC_OFF,    regs.perrpc);

	rc = plcr_write_par(hal,
			    FDO_FMPL_PAR_GO |
			    ((uint32_t)profile_id << FDO_FMPL_PAR_PNUM_SHIFT) |
			    FDO_FMPL_PAR_PWSEL_MASK);
	if (rc == FDO_OK)
		rc = plcr_verify_profile(hal, profile_id, &regs);
	if (rc != FDO_OK) {
		plcr_unlock(hal, flags);
		return FDO_EUCLEAN;
	}

	/* Ensure global policer block is enabled (preserving low DEFNIA bits) */
	{
		uint32_t gcr = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_GCR_OFF);

		gcr |= (FDO_FMPL_GCR_EN | FDO_FMPL_GCR_STEN);
		hal->ccsr_write32(hal->os_ctx, FDO_FMPL_GCR_OFF, gcr);
	}

	if (!spec->no_pmr) {
		uint32_t pmr_off = FDO_FMPL_PMR_BASE_OFF + ((uint32_t)(port_id - 1U) * 4U);
		uint32_t pmr_val = FDO_FMPL_PMR_V | (uint32_t)profile_id; /* BRN=0 (1 profile) */

		hal->ccsr_write32(hal->os_ctx, pmr_off, pmr_val);
	}

	plcr_unlock(hal, flags);
	return FDO_OK;
}

int fdo_plcr_hw_destroy(const struct fdo_hal_ops *hal, uint8_t port_id,
			uint8_t profile_id, bool has_pmr)
{
	uint64_t flags;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;
	if (has_pmr && (port_id < 1U || port_id > 63U))
		return FDO_EINVAL;

	plcr_lock(hal, &flags);
	if (has_pmr) {
		uint32_t pmr_off = FDO_FMPL_PMR_BASE_OFF + ((uint32_t)(port_id - 1U) * 4U);
		uint32_t cur = hal->ccsr_read32(hal->os_ctx, pmr_off);

		if (cur == (FDO_FMPL_PMR_V | (uint32_t)profile_id))
			hal->ccsr_write32(hal->os_ctx, pmr_off, 0U);
	}

	rc = plcr_wait_par(hal);
	if (rc == FDO_OK) {
		hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEMODE_OFF, 0U);
		rc = plcr_write_par(hal,
				    FDO_FMPL_PAR_GO |
				    ((uint32_t)profile_id << FDO_FMPL_PAR_PNUM_SHIFT) |
				    FDO_FMPL_PAR_PWSEL_PEMODE);
		if (rc == FDO_OK)
			rc = plcr_verify_profile(hal, profile_id, NULL);
	}
	plcr_unlock(hal, flags);
	return rc;
}

int fdo_plcr_hw_update_next_nia(const struct fdo_hal_ops *hal, uint8_t profile_id,
				uint32_t next_nia, bool drop_yellow)
{
	uint64_t flags;
	uint32_t pass_nia, pwsel;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32 || next_nia == 0U)
		return FDO_EINVAL;

	pass_nia = FDO_FMPL_NIA_VALID | (next_nia & 0x00FFFFFFU);
	pwsel = FDO_FMPL_PAR_PWSEL_PEGNIA;
	if (!drop_yellow)
		pwsel |= FDO_FMPL_PAR_PWSEL_PEYNIA;

	plcr_lock(hal, &flags);
	if (plcr_wait_par(hal) != FDO_OK) {
		plcr_unlock(hal, flags);
		return FDO_EBUSY;
	}
	hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEGNIA_OFF, pass_nia);
	if (!drop_yellow)
		hal->ccsr_write32(hal->os_ctx, FDO_FMPL_PE_PEYNIA_OFF, pass_nia);
	rc = plcr_write_par(hal,
			    FDO_FMPL_PAR_GO |
			    ((uint32_t)profile_id << FDO_FMPL_PAR_PNUM_SHIFT) |
			    pwsel);
	plcr_unlock(hal, flags);
	return (rc == FDO_OK) ? FDO_OK : FDO_EUCLEAN;
}

int fdo_plcr_hw_read_nias(const struct fdo_hal_ops *hal, uint8_t profile_id,
			  uint32_t *pegnia, uint32_t *peynia)
{
	uint64_t flags;
	uint32_t gn = 0U, yn = 0U;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;

	plcr_lock(hal, &flags);
	rc = plcr_read_par(hal, profile_id,
			   FDO_FMPL_PAR_PWSEL_PEGNIA | FDO_FMPL_PAR_PWSEL_PEYNIA);
	if (rc == FDO_OK) {
		gn = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PEGNIA_OFF);
		yn = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PEYNIA_OFF);
	}
	plcr_unlock(hal, flags);

	if (rc != FDO_OK)
		return rc;
	if (pegnia)
		*pegnia = gn;
	if (peynia)
		*peynia = yn;
	return FDO_OK;
}

int fdo_plcr_hw_read_counters(const struct fdo_hal_ops *hal, uint8_t profile_id,
			      uint32_t *green, uint32_t *yellow, uint32_t *red)
{
	uint64_t flags;
	uint32_t g = 0U, y = 0U, r = 0U;
	int rc;

	if (!hal || !hal->ccsr_read32 || !hal->ccsr_write32)
		return FDO_EINVAL;

	plcr_lock(hal, &flags);
	rc = plcr_read_par(hal, profile_id,
			   FDO_FMPL_PAR_PWSEL_PEGPC |
			   FDO_FMPL_PAR_PWSEL_PEYPC |
			   FDO_FMPL_PAR_PWSEL_PERPC);
	if (rc == FDO_OK) {
		g = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PEGPC_OFF);
		y = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PEYPC_OFF);
		r = hal->ccsr_read32(hal->os_ctx, FDO_FMPL_PE_PERPC_OFF);
	}
	plcr_unlock(hal, flags);

	if (rc != FDO_OK)
		return rc;
	if (green)
		*green = g;
	if (yellow)
		*yellow = y;
	if (red)
		*red = r;
	return FDO_OK;
}
