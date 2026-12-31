/* SPDX-License-Identifier: GPL-2.0-only */
#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "fdo_core/fdo_plcr_ceetm.h"
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

struct fdo_rx_assist_result {
	bool     csum_valid;
	bool     hash_valid;
	bool     is_l4_hash;
	uint32_t kg_hash32;
};
extern void fdo_106_rx_assist_eval(uint32_t fd_status, const uint8_t *hash_prefix,
				   struct fdo_rx_assist_result *out);

struct mock_hw {
	struct fdo_substrate_info sub;
	uint32_t regs[64];
	uint32_t fmpl_gcr;
	int write_count;
	int hc_sync_count;
	size_t muram_largest;
};

static int m_get_sub(void *ctx, struct fdo_substrate_info *out)
{
	*out = ((struct mock_hw *)ctx)->sub;
	return FDO_OK;
}

static uint32_t m_rd(void *ctx, uint32_t off)
{
	struct mock_hw *hw = ctx;
	if (off == FDO_FMPL_GCR_OFF)
		return hw->fmpl_gcr;
	return hw->regs[(off / 4U) & 63U];
}

static void m_wr(void *ctx, uint32_t off, uint32_t val)
{
	struct mock_hw *hw = ctx;
	if (off == FDO_FMPL_GCR_OFF) {
		hw->fmpl_gcr = val;
	} else {
		hw->regs[(off / 4U) & 63U] = val;
	}
	hw->write_count++;
}

static int m_port_info(void *ctx, uint8_t pid, struct fdo_port_hw_info *out)
{
	(void)ctx;
	memset(out, 0, sizeof(*out));
	out->hw_port_id = pid;
	out->port_ccsr_offset = 0x40U;
	return FDO_OK;
}

static int m_hc_sync(void *ctx)
{
	((struct mock_hw *)ctx)->hc_sync_count++;
	return FDO_OK;
}

static int32_t m_muram_alloc(void *ctx, size_t size, size_t align)
{
	(void)ctx; (void)size; (void)align;
	return 0x1000;
}

static void m_muram_free(void *ctx, int32_t off, size_t size)
{
	(void)ctx; (void)off; (void)size;
}

static size_t m_muram_largest(void *ctx)
{
	return ((struct mock_hw *)ctx)->muram_largest;
}

static void setup_hal(struct fdo_hal_ops *hal, struct mock_hw *hw, uint16_t fam)
{
	memset(hw, 0, sizeof(*hw));
	hw->sub.magic = FDO_DPAA1_SUBSTRATE_MAGIC;
	hw->sub.version = FDO_DPAA1_SUBSTRATE_VERSION;
	hw->sub.ucode_family = fam;
	hw->sub.ucode_major = (fam == 210U) ? 10U : 4U;
	hw->sub.ucode_minor = (fam == 210U) ? 1U : 18U;
	hw->sub.ucode_source = FDO_UCODE_SRC_OVERRIDE;
	hw->sub.muram_total_bytes = FDO_LS1046A_MURAM_TOTAL_BYTES;
	hw->sub.muram_pcd_reserved = FDO_PCD_MURAM_RESERVED_BYTES;
	hw->sub.flags = FDO_SUB_CAP_HC_INV0_SYNC | FDO_SUB_CAP_OFFLOAD_TX_WQ6_CGR;
	hw->muram_largest = 4096U;
	hw->fmpl_gcr = 0x00500002U; /* Mainline DEFNIA before policer enable */

	/* Seed S0 port registers at base 0x40:
	 *   0x40 + 0x00 = RCFG
	 *   0x40 + 0x20 = RFNE (0x60) = S0 Parser/KG NIA
	 *   0x40 + 0x2C = RPSO (0x6C) = sentinel MUST NOT BE CORRUPTED!
	 *   0x40 + 0x34 = RCCB (0x74) = S0 CC base (0)
	 */
	hw->regs[0x40U / 4U] = 0x11110001U;
	hw->regs[0x60U / 4U] = 0x80500002U;
	hw->regs[0x6CU / 4U] = 0xCAFEBABEU; /* RPSO sentinel */
	hw->regs[0x74U / 4U] = 0x00000000U; /* RCCB */

	memset(hal, 0, sizeof(*hal));
	hal->os_ctx = hw;
	hal->get_substrate_info = m_get_sub;
	hal->ccsr_read32 = m_rd;
	hal->ccsr_write32 = m_wr;
	hal->port_get_info = m_port_info;
	hal->hc_inv0_sync = m_hc_sync;
	hal->muram_alloc = m_muram_alloc;
	hal->muram_free = m_muram_free;
	hal->muram_largest_free = m_muram_largest;
}

int main(void)
{
	struct mock_hw hw;
	struct fdo_hal_ops hal;
	struct fdo_instance fdo;
	struct fdo_flow_spec spec;
	struct fdo_flow_handle *h = NULL;

	/* 1. FMPL_GCR enable produces exact silicon-proven 0xC0500002 */
	setup_hal(&hal, &hw, 210U);
	assert(fdo_plcr_enable_global(&hal) == FDO_OK);
	assert(hw.fmpl_gcr == 0xC0500002U);

	/* 2. QEF 210.10.1 engage writes RCCB (0x34), NEVER corrupts RPSO (0x2C) or RFNE (0x20) */
	setup_hal(&hal, &hw, 210U);
	assert(fdo_core_init(&fdo, &hal) == FDO_OK);
	assert(fdo.ops->tier == FDO_TIER_210_AUTONOMOUS);
	assert(fdo_core_port_engage(&fdo, 0x10U, 0x03U) == FDO_OK);
	assert(hw.regs[0x60U / 4U] == 0x80500002U); /* RFNE preserved */
	assert(hw.regs[0x6CU / 4U] == 0xCAFEBABEU); /* RPSO untouched! */
	assert(hw.regs[0x74U / 4U] != 0x00000000U); /* RCCB programmed */

	memset(&spec, 0, sizeof(spec));
	spec.flow_class = FDO_FLOW_IPV4_ROUTED;
	spec.os_cookie = 42ULL;
	spec.match.addr_family = 4U;
	spec.actions.action_mask = FDO_ACT_DEC_TTL_HLIM | FDO_ACT_REWRITE_L2_MAC;
	assert(fdo_core_flow_add(&fdo, &spec, &h) == FDO_OK && h != NULL);
	assert(fdo_core_flow_del(&fdo, h) == FDO_OK);
	assert(hw.hc_sync_count == 1);

	assert(fdo_core_port_disengage_s0(&fdo, 0x10U) == FDO_OK);
	assert(hw.regs[0x74U / 4U] == 0x00000000U); /* RCCB restored */
	assert(hw.regs[0x6CU / 4U] == 0xCAFEBABEU); /* RPSO still untouched */
	assert(hw.hc_sync_count == 2);
	fdo_core_teardown(&fdo);

	/* 3. QEF 106.4.18 assisted tier: zero RCCB/RFNE writes, RX-assist error gate exact */
	setup_hal(&hal, &hw, 106U);
	assert(fdo_core_init(&fdo, &hal) == FDO_OK);
	assert(fdo.ops->tier == FDO_TIER_106_ASSISTED);
	assert(fdo_core_port_engage(&fdo, 0x10U, 0x03U) == FDO_OK);
	assert(hw.write_count == 0);
	assert(fdo_core_flow_add(&fdo, &spec, &h) == FDO_EOPNOTSUPP);
	spec.actions.action_mask = FDO_ACT_DROP;
	assert(fdo_core_flow_add(&fdo, &spec, &h) == FDO_OK);
	assert(fdo_core_port_disengage_s0(&fdo, 0x10U) == FDO_OK);
	fdo_core_teardown(&fdo);

	/* 4. X7 RX-assist negative test: parser header error (0x20) MUST suppress csum_valid */
	{
		struct fdo_rx_assist_result res;
		uint8_t hbuf[4] = { 0x12, 0x34, 0x56, 0x78 };
		fdo_106_rx_assist_eval(0x00000004U, hbuf, &res); /* L4CV clean */
		assert(res.csum_valid && res.hash_valid && res.kg_hash32 == 0x12345678U);
		fdo_106_rx_assist_eval(0x00000024U, hbuf, &res); /* L4CV + PRS_HDR_ERR (0x20) */
		assert(!res.csum_valid && !res.hash_valid);
		fdo_106_rx_assist_eval(0x00008004U, hbuf, &res); /* L4CV + EXTRACTION (0x8000) */
		assert(!res.csum_valid);
	}

	/* 5. Risk #13 MURAM fragmentation guard + fail-closed */
	hw.muram_largest = 512U;
	assert(fdo_muram_alloc_checked(&fdo.muram, &hal, 1024U, 256U) == FDO_ENOMEM);
	setup_hal(&hal, &hw, 999U);
	assert(fdo_core_init(&fdo, &hal) == FDO_EOPNOTSUPP);

	printf("PASS: test_dual_ucode (FMPL 0xC0500002, RCCB 0x34 / RPSO intact, X7 0x010EC0E0, 106/210)\n");
	return 0;
}
