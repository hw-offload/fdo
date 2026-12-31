/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Golden host unit tests for freestanding KeyGen FMKG_AR indirect register
 * engine (core/src/common/fdo_keygen.c): validates F-259 50B dual-lane GEC
 * builder, B7a L2 builder, F-323 cold-boot clear + readback verification,
 * F-214 cls-plan0 pass-all, MSB-first port partition bind/unbind, SPC counter
 * preservation/readback, and HAL spinlock balance.
 */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "fdo_core/fdo_keygen.h"
#include "fdo_core/fdo_hal.h"
#include "fdo_core/fdo_types.h"

struct mock_fmkg {
	uint32_t awr[FDO_KG_SCHEME_WORDS];
	uint32_t ar;
	uint32_t schemes[FDO_KG_MAX_SCHEMES][FDO_KG_SCHEME_WORDS];
	uint32_t cpg[8];
	uint32_t port_sp[64];
	uint32_t port_cpp[64];
	int      lock_depth;
	int      lock_ops;
};

static uint32_t mock_rd32(void *ctx, uint32_t off)
{
	struct mock_fmkg *m = (struct mock_fmkg *)ctx;

	if (off >= FDO_FMKG_AWR_OFF &&
	    off < FDO_FMKG_AWR_OFF + FDO_KG_SCHEME_WORDS * 4U)
		return m->awr[(off - FDO_FMKG_AWR_OFF) / 4U];
	if (off == FDO_FMKG_AR_OFF)
		return m->ar & ~FDO_FMKG_AR_GO;
	return 0U;
}

static void mock_wr32(void *ctx, uint32_t off, uint32_t val)
{
	struct mock_fmkg *m = (struct mock_fmkg *)ctx;

	if (off >= FDO_FMKG_AWR_OFF &&
	    off < FDO_FMKG_AWR_OFF + FDO_KG_SCHEME_WORDS * 4U) {
		m->awr[(off - FDO_FMKG_AWR_OFF) / 4U] = val;
		return;
	}
	if (off == FDO_FMKG_AR_OFF) {
		m->ar = val;
		if (val & FDO_FMKG_AR_GO) {
			uint32_t sel  = (val >> 24) & 3U;
			uint32_t num  = (val >> 16) & 0x1FU;
			uint32_t wsel = (val >> 8) & 0xFFU;
			uint32_t port = val & 0x3FU;
			int is_read = (val & FDO_FMKG_AR_READ) != 0U;
			uint32_t i;

			if (sel == 0U) {
				for (i = 0; i < FDO_KG_SCHEME_WORDS; i++) {
					if (is_read) {
						m->awr[i] = m->schemes[num][i];
					} else {
						if (i == 16U && !(wsel & 0x80U))
							continue;
						m->schemes[num][i] = m->awr[i];
					}
				}
			} else if (sel == 1U) {
				for (i = 0; i < 8U; i++) {
					if (is_read)
						m->awr[i] = m->cpg[i];
					else if (wsel & (0x80U >> i))
						m->cpg[i] = m->awr[i];
				}
			} else if (sel == 2U) {
				if (is_read) {
					m->awr[0] = m->port_sp[port];
					m->awr[1] = m->port_cpp[port];
				} else {
					if (wsel & 0x80U)
						m->port_sp[port] = m->awr[0];
					if (wsel & 0x40U)
						m->port_cpp[port] = m->awr[1];
				}
			}
			m->ar &= ~(FDO_FMKG_AR_GO | FDO_FMKG_AR_ER);
		}
	}
}

static void mock_lock(void *ctx, uint32_t lock_id, uint64_t *flags)
{
	struct mock_fmkg *m = (struct mock_fmkg *)ctx;
	assert(lock_id == FDO_HAL_LOCK_KG_HW);
	assert(m->lock_depth == 0);
	m->lock_depth++;
	m->lock_ops++;
	*flags = 0xBEEFULL;
}

static void mock_unlock(void *ctx, uint32_t lock_id, uint64_t flags)
{
	struct mock_fmkg *m = (struct mock_fmkg *)ctx;
	assert(lock_id == FDO_HAL_LOCK_KG_HW);
	assert(flags == 0xBEEFULL);
	assert(m->lock_depth == 1);
	m->lock_depth--;
}

int main(void)
{
	struct mock_fmkg kg;
	struct fdo_hal_ops hal;
	struct fdo_kg_scheme_regs r, rb;
	uint32_t spc = 0U, i;

	memset(&kg, 0, sizeof(kg));
	memset(&hal, 0, sizeof(hal));
	hal.os_ctx            = &kg;
	hal.ccsr_read32       = mock_rd32;
	hal.ccsr_write32      = mock_wr32;
	hal.lock_irqsave      = mock_lock;
	hal.unlock_irqrestore = mock_unlock;

	/* 1. F-214 classification-plan group 0 pass-all */
	assert(fdo_kg_hw_cls_plan0_passall(&hal, 0x10U) == FDO_OK);
	for (i = 0; i < 8U; i++)
		assert(kg.cpg[i] == 0xFFFFFFFFU);

	/* 2. Init port partition and MSB-first bind/unbind */
	assert(fdo_kg_hw_port_init_partition(&hal, 0x10U, 0U, 0U) == FDO_OK);
	assert(fdo_kg_hw_port_bind_scheme(&hal, 0x10U, 4U, true) == FDO_OK);
	assert(kg.port_sp[0x10U] == (0x80000000U >> 4U));
	assert(fdo_kg_hw_port_bind_scheme(&hal, 0x10U, 11U, true) == FDO_OK);
	assert(kg.port_sp[0x10U] == ((0x80000000U >> 4U) | (0x80000000U >> 11U)));

	/* 3. F-259 50B dual-lane GEC scheme write + verified readback */
	fdo_kg_build_routed_50b_scheme(&r, 0x000100U, 0U, FDO_KG_MODE_NIA_AC_CC);
	assert(r.ekfc == 0U && r.dv0 == 0U && r.dv1 == 0U && r.ekdv == 0U);
	assert(r.bmcl == 0xFFFFFFFFU && r.hc == 0U);
	assert(r.gec[0] == 0x80F07B00U && r.gec[1] == 0x87FF0B0CU);
	assert(r.gec[6] == 0x81FF0500U && r.gec[7] == 0x81FF0802U);
	assert(fdo_kg_hw_write_scheme(&hal, 4U, &r, true, true) == FDO_OK);

	/* 4. SPC counter preservation on !update_spc + readback */
	kg.schemes[4][16] = 987654U;
	assert(fdo_kg_hw_read_spc(&hal, 4U, &spc) == FDO_OK);
	assert(spc == 987654U);
	r.mv = 0x00000001U;
	assert(fdo_kg_hw_write_scheme(&hal, 4U, &r, false, true) == FDO_OK);
	assert(fdo_kg_hw_read_spc(&hal, 4U, &spc) == FDO_OK);
	assert(spc == 987654U);

	/* 5. B7a L2 scheme: 16B MACDST|MACSRC|TCI1|ETYPE (0x74000000), ppc=0 */
	fdo_kg_build_l2_ekfc_scheme(&r, 0x000200U, 0U, FDO_KG_MODE_NIA_AC_CC);
	assert(r.ekfc == 0x74000000U && r.ppc == 0U);
	assert(fdo_kg_hw_write_scheme(&hal, 11U, &r, true, true) == FDO_OK);

	/* 5b. Policer NIA bit 30 preserved in KGSE_MODE */
	fdo_kg_build_routed_50b_scheme(&r, 0x000100U, 0U, FDO_KG_MODE_NIA_PLCR);
	assert(r.mode == (FDO_KG_MODE_EN | 0x404C0000U) && r.ppc == 0U);

	/* 6. F-323 cold-boot reset clear + verified readback */
	assert(fdo_kg_hw_clear_scheme(&hal, 4U) == FDO_OK);
	assert(fdo_kg_hw_read_scheme(&hal, 4U, &rb) == FDO_OK);
	assert(rb.mode == 0U && rb.bmcl == 0xFFFFFFFFU && rb.spc == 0U);
	for (i = 0; i < 8U; i++)
		assert(rb.gec[i] == 0x00FF0000U);

	assert(fdo_kg_hw_port_bind_scheme(&hal, 0x10U, 4U, false) == FDO_OK);
	assert(kg.port_sp[0x10U] == (0x80000000U >> 11U));
	assert(kg.lock_depth == 0 && kg.lock_ops > 0);

	printf("PASS: test_keygen_hw (FMKG_AR SEL=0/1/2, F-214 CP0, F-259 50B GEC, B7a L2, F-323 reset)\n");
	return 0;
}
