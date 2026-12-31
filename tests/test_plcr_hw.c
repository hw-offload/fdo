/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Golden host unit tests for freestanding FMPL policer hardware engine
 * (core/src/common/fdo_plcr.c): validates 16.16 fixed-point rate math,
 * 16-word profile image layout, FMPL_PAR indirect read/write/verify,
 * FMPL_GCR enable, FMPL_PMR window, selective NIA update, counters,
 * lock balance, and destroy invalidation.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "fdo_core/fdo_plcr_ceetm.h"
#include "fdo_core/fdo_hal.h"
#include "fdo_core/fdo_types.h"

struct mock_fmpl {
	uint32_t gcr;
	uint32_t par;
	uint32_t pe_win[16];
	uint32_t pram[FDO_FMPL_MAX_PROFILES][16];
	uint32_t pmr[64];
	int      lock_depth;
	int      lock_ops;
	bool     par_stuck;
};

static uint32_t mock_rd32(void *ctx, uint32_t off)
{
	struct mock_fmpl *m = (struct mock_fmpl *)ctx;

	if (off == FDO_FMPL_GCR_OFF)
		return m->gcr;
	if (off == FDO_FMPL_PAR_OFF)
		return m->par_stuck ? (m->par | FDO_FMPL_PAR_GO) : (m->par & ~FDO_FMPL_PAR_GO);
	if (off >= FDO_FMPL_PE_PEMODE_OFF && off <= FDO_FMPL_PE_PERRPC_OFF)
		return m->pe_win[(off - FDO_FMPL_PE_PEMODE_OFF) / 4U];
	if (off >= FDO_FMPL_PMR_BASE_OFF && off < FDO_FMPL_PMR_BASE_OFF + 63U * 4U)
		return m->pmr[(off - FDO_FMPL_PMR_BASE_OFF) / 4U];
	return 0U;
}

static void mock_wr32(void *ctx, uint32_t off, uint32_t val)
{
	struct mock_fmpl *m = (struct mock_fmpl *)ctx;

	if (off == FDO_FMPL_GCR_OFF) {
		m->gcr = val;
		return;
	}
	if (off >= FDO_FMPL_PE_PEMODE_OFF && off <= FDO_FMPL_PE_PERRPC_OFF) {
		m->pe_win[(off - FDO_FMPL_PE_PEMODE_OFF) / 4U] = val;
		return;
	}
	if (off >= FDO_FMPL_PMR_BASE_OFF && off < FDO_FMPL_PMR_BASE_OFF + 63U * 4U) {
		m->pmr[(off - FDO_FMPL_PMR_BASE_OFF) / 4U] = val;
		return;
	}
	if (off == FDO_FMPL_PAR_OFF) {
		m->par = val;
		if (!m->par_stuck && (val & FDO_FMPL_PAR_GO)) {
			uint8_t pnum = (uint8_t)((val >> FDO_FMPL_PAR_PNUM_SHIFT) & 0xFFU);
			uint32_t mask = val & FDO_FMPL_PAR_PWSEL_MASK;
			int is_read = (val & FDO_FMPL_PAR_R) != 0U;
			uint32_t w;

			/* PWSEL bit 15 = word 0 (PEMODE) ... bit 0 = word 15 (PERRPC) */
			for (w = 0; w < 16U; w++) {
				if (mask & (1U << (15U - w))) {
					if (is_read)
						m->pe_win[w] = m->pram[pnum][w];
					else
						m->pram[pnum][w] = m->pe_win[w];
				}
			}
			m->par &= ~FDO_FMPL_PAR_GO;
		}
	}
}

static void mock_lock(void *ctx, uint32_t lock_id, uint64_t *flags)
{
	struct mock_fmpl *m = (struct mock_fmpl *)ctx;
	assert(lock_id == FDO_HAL_LOCK_PLCR_HW);
	assert(m->lock_depth == 0);
	m->lock_depth++;
	m->lock_ops++;
	*flags = 0xCAFEULL;
}

static void mock_unlock(void *ctx, uint32_t lock_id, uint64_t flags)
{
	struct mock_fmpl *m = (struct mock_fmpl *)ctx;
	assert(lock_id == FDO_HAL_LOCK_PLCR_HW);
	assert(flags == 0xCAFEULL);
	assert(m->lock_depth == 1);
	m->lock_depth--;
}

static void mock_udelay(void *ctx, uint32_t usec)
{
	(void)ctx;
	(void)usec;
}

int main(void)
{
	struct mock_fmpl fmpl;
	struct fdo_hal_ops hal;
	struct fdo_plcr_hw_spec spec;
	struct fdo_plcr_profile_regs regs;
	uint32_t cir, cbs, pir, pbs, fpp;
	uint32_t gn = 0, yn = 0, g = 0, y = 0, r = 0;

	/* 1. FPP mapping checks (RM §8.7 / SDK CalcFPP) */
	assert(fdo_plcr_calc_fpp(0U) == 16U);
	assert(fdo_plcr_calc_fpp(15U) == 31U);
	assert(fdo_plcr_calc_fpp(16U) == 0U);
	assert(fdo_plcr_calc_fpp(31U) == 15U);

	/* 2. Byte-mode 1 Gbps & 10 Gbps rate encoding */
	fdo_plcr_calc_rates(1000000000ULL, 1000000000ULL, 65536U, 65536U,
			    false, &cir, &cbs, &pir, &pbs, &fpp);
	assert(cir != 0U && cir == pir);
	assert(cbs == 65536U && pbs == 65536U);
	assert(fpp <= 31U);

	fdo_plcr_calc_rates(10000000000ULL, 10000000000ULL, 131072U, 131072U,
			    false, &cir, &cbs, &pir, &pbs, &fpp);
	assert(cir != 0U && cir == pir);

	/* 3. Packet-mode SEC policer (740k CIR / 1.06M PIR, 32/64 pkts) */
	memset(&spec, 0, sizeof(spec));
	spec.cir_rate    = 740000ULL;
	spec.pir_rate    = 1060000ULL;
	spec.cbs         = 32U;
	spec.pbs         = 64U;
	spec.next_nia    = 0x00440000U;
	spec.trtcm       = true;
	spec.color_aware = false;
	spec.drop_yellow = false;
	spec.pkt_mode    = true;
	spec.no_pmr      = true;

	fdo_plcr_build_profile_regs(&spec, &regs);
	assert((regs.pemode & FDO_FMPL_PEMODE_PI) != 0U);
	assert((regs.pemode & FDO_FMPL_PEMODE_CBLND) != 0U);
	assert((regs.pemode & FDO_FMPL_PEMODE_ALG_RFC2698) != 0U);
	assert((regs.pemode & FDO_FMPL_PEMODE_PKT) != 0U);
	assert((regs.pemode & FDO_FMPL_PEMODE_FLS_L2) == 0U);
	assert(regs.pegnia == 0x80440000U);
	assert(regs.peynia == 0x80440000U);
	assert(regs.pernia == FDO_FMPL_NIA_DISCARD);
	assert(regs.pects == 0xFFFFFFFFU && regs.pepts_ets == 0xFFFFFFFFU);
	assert(regs.pecir < regs.pepir_eir);

	/* 4. Install SEC no-PMR profile via HAL and verify hardware state */
	memset(&fmpl, 0, sizeof(fmpl));
	fmpl.gcr = 0x00500002U; /* Mainline DEFNIA before enable */
	memset(&hal, 0, sizeof(hal));
	hal.os_ctx            = &fmpl;
	hal.ccsr_read32       = mock_rd32;
	hal.ccsr_write32      = mock_wr32;
	hal.lock_irqsave      = mock_lock;
	hal.unlock_irqrestore = mock_unlock;
	hal.udelay            = mock_udelay;

	assert(fdo_plcr_hw_install(&hal, 0U, 250U, &spec) == FDO_OK);
	assert(fmpl.gcr == 0xC0500002U);
	assert(fmpl.pram[250][0] == regs.pemode);
	assert(fmpl.pram[250][1] == 0x80440000U);
	assert(fmpl.pram[250][2] == 0x80440000U);
	assert(fmpl.pram[250][3] == FDO_FMPL_NIA_DISCARD);
	assert(fmpl.pram[250][9] == 0xFFFFFFFFU);
	assert(fmpl.pram[250][10] == 0xFFFFFFFFU);
	assert(fmpl.lock_depth == 0);

	/* 5. Simulate traffic counters and verify counter readback */
	fmpl.pram[250][11] = 123456U;
	fmpl.pram[250][12] = 789U;
	fmpl.pram[250][13] = 42U;
	assert(fdo_plcr_hw_read_counters(&hal, 250U, &g, &y, &r) == FDO_OK);
	assert(g == 123456U && y == 789U && r == 42U);

	/* 6. Selective live NIA update preserves counters & token buckets */
	assert(fdo_plcr_hw_update_next_nia(&hal, 250U, 0x00480000U, false) == FDO_OK);
	assert(fdo_plcr_hw_read_nias(&hal, 250U, &gn, &yn) == FDO_OK);
	assert(gn == 0x80480000U && yn == 0x80480000U);
	assert(fmpl.pram[250][11] == 123456U && fmpl.pram[250][13] == 42U);

	/* 7. Per-port PMR byte-mode install + destroy clears PMR and PEMODE[PI] */
	memset(&spec, 0, sizeof(spec));
	spec.cir_rate    = 100000000ULL; /* 100 Mbps */
	spec.pir_rate    = 100000000ULL;
	spec.cbs         = 32768U;
	spec.pbs         = 32768U;
	spec.trtcm       = true;
	spec.drop_yellow = true;
	spec.pkt_mode    = false;
	spec.no_pmr      = false;

	assert(fdo_plcr_hw_install(&hal, 0x10U, 7U, &spec) == FDO_OK);
	assert(fmpl.pmr[0x10U - 1U] == (FDO_FMPL_PMR_V | 7U));
	assert(fmpl.pram[7][1] == FDO_FMPL_NIA_ENQUEUE);
	assert(fmpl.pram[7][2] == FDO_FMPL_NIA_DISCARD);
	assert((fmpl.pram[7][0] & FDO_FMPL_PEMODE_FLS_L2) != 0U);

	assert(fdo_plcr_hw_destroy(&hal, 0x10U, 7U, true) == FDO_OK);
	assert(fmpl.pmr[0x10U - 1U] == 0U);
	assert((fmpl.pram[7][0] & FDO_FMPL_PEMODE_PI) == 0U);

	/* 8. Validation and PAR timeout error paths keep lock balanced */
	spec.cir_rate = 0ULL;
	assert(fdo_plcr_hw_install(&hal, 0x10U, 7U, &spec) == FDO_EINVAL);
	spec.cir_rate = 200000000ULL;
	spec.pir_rate = 100000000ULL;
	assert(fdo_plcr_hw_install(&hal, 0x10U, 7U, &spec) == FDO_ERANGE);

	spec.pir_rate = 200000000ULL;
	fmpl.par_stuck = true;
	assert(fdo_plcr_hw_install(&hal, 0x10U, 7U, &spec) == FDO_EBUSY);
	assert(fmpl.lock_depth == 0);
	assert(fmpl.lock_ops > 0);

	printf("PASS: test_plcr_hw (FMPL 16.16 rate math, PAR commit/verify, PMR, live NIA, counters, destroy)\n");
	return 0;
}
