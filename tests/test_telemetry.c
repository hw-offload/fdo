/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Unit tests for freestanding OS-neutral telemetry & health evaluation
 * (core/include/fdo_core/fdo_telemetry.h, core/src/common/fdo_telemetry.c).
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "fdo_core/fdo_telemetry.h"
#include "fdo_core/fdo_ucode.h"

struct mock_ctx {
	size_t largest_free;
};

static int mock_get_sub(void *ctx, struct fdo_substrate_info *out)
{
	(void)ctx;
	memset(out, 0, sizeof(*out));
	out->magic = FDO_DPAA1_SUBSTRATE_MAGIC;
	out->version = FDO_DPAA1_SUBSTRATE_VERSION;
	out->muram_total_bytes = 393216U;
	out->muram_pcd_reserved = 65536U;
	out->muram_pcd_free_bytes = 65536U;
	out->ucode_family = 210U;
	out->ucode_major = 10U;
	out->ucode_minor = 1U;
	out->ucode_source = FDO_UCODE_SRC_OVERRIDE;
	out->flags = FDO_SUB_CAP_BMAN_HW_RECYCLE_BARRIER | FDO_SUB_CAP_QMAN_CEETM;
	return FDO_OK;
}

static size_t mock_largest_free(void *ctx)
{
	return ((struct mock_ctx *)ctx)->largest_free;
}

static uint32_t mock_rd32(void *ctx, uint32_t off)
{
	(void)ctx;
	(void)off;
	return 0U;
}

static void mock_wr32(void *ctx, uint32_t off, uint32_t val)
{
	(void)ctx;
	(void)off;
	(void)val;
}

static void test_health_collect_and_verdicts(void)
{
	struct mock_ctx m = { .largest_free = 49152U };
	struct fdo_hal_ops hal;
	struct fdo_instance fdo;
	struct fdo_health_snapshot h;

	memset(&hal, 0, sizeof(hal));
	hal.os_ctx             = &m;
	hal.get_substrate_info = mock_get_sub;
	hal.muram_largest_free = mock_largest_free;
	hal.ccsr_read32        = mock_rd32;
	hal.ccsr_write32       = mock_wr32;

	assert(fdo_health_collect_core(NULL, &h) == FDO_EINVAL);
	assert(fdo_health_collect_core(&fdo, NULL) == FDO_EINVAL);

	assert(fdo_core_init(&fdo, &hal) == FDO_OK);
	assert(fdo_health_collect_core(&fdo, &h) == FDO_OK);
	assert(h.ucode_family == 210U && h.ucode_major == 10U && h.ucode_minor == 1U);
	assert(h.ucode_tier == FDO_TIER_210_AUTONOMOUS);
	assert(h.ucode_source == FDO_UCODE_SRC_OVERRIDE);
	assert(h.muram_total_bytes == 65536U);
	assert(h.muram_free_bytes == 65536U);
	assert(h.muram_largest_free_bytes == 49152U);
	assert(h.verdict == FDO_HEALTH_OK);
	assert(h.verdict_reason_mask == 0U);
	assert(strcmp(fdo_health_verdict_name(FDO_HEALTH_OK), "ok") == 0);
	assert(strcmp(fdo_health_verdict_name(FDO_HEALTH_DEGRADED), "degraded") == 0);
	assert(strcmp(fdo_health_verdict_name(FDO_HEALTH_FAULTED), "faulted") == 0);
	assert(strcmp(fdo_health_verdict_name((enum fdo_health_verdict)99), "unknown") == 0);

	/* NULL eval is safe no-op */
	fdo_health_eval(NULL);

	/* Degraded triggers (every single non-fatal condition) */
	h.muram_free_bytes = 2048U;
	fdo_health_eval(&h);
	assert(h.verdict == FDO_HEALTH_DEGRADED);
	assert((h.verdict_reason_mask & FDO_HLTH_F_MURAM_LOW) != 0U);

	h.muram_free_bytes = 32768U;
	h.bman_release_timeouts = 1ULL;
	h.bman_depleted_pools = 1U;
	h.qman_congested_cgrs = 2U;
	h.ipsec_steer_errors = 3ULL;
	h.quarantined_flows = 1U;
	h.hc_err_frames = 1ULL;
	fdo_health_eval(&h);
	assert(h.verdict == FDO_HEALTH_DEGRADED);
	assert((h.verdict_reason_mask & FDO_HLTH_F_BMAN_TIMEOUT) != 0U);
	assert((h.verdict_reason_mask & FDO_HLTH_F_BMAN_DEPLETED) != 0U);
	assert((h.verdict_reason_mask & FDO_HLTH_F_QMAN_CONGESTED) != 0U);
	assert((h.verdict_reason_mask & FDO_HLTH_F_IPSEC_ERRORS) != 0U);
	assert((h.verdict_reason_mask & FDO_HLTH_F_QUARANTINE_NONEMPTY) != 0U);
	assert((h.verdict_reason_mask & FDO_HLTH_F_HC_ERR_FRAMES) != 0U);

	/* Faulted triggers (any fatal silicon condition escalates to FAULTED) */
	memset(&h, 0, sizeof(h));
	h.hc_inv0_faulted = 1U;
	fdo_health_eval(&h);
	assert(h.verdict == FDO_HEALTH_FAULTED);
	assert((h.verdict_reason_mask & FDO_HLTH_F_HC_FAULTED) != 0U);

	memset(&h, 0, sizeof(h));
	h.ehash_sync_wedged = 1U;
	fdo_health_eval(&h);
	assert(h.verdict == FDO_HEALTH_FAULTED);
	assert((h.verdict_reason_mask & FDO_HLTH_F_SYNC_WEDGED) != 0U);

	memset(&h, 0, sizeof(h));
	h.ehash_insert_sync_timeouts = 1U;
	fdo_health_eval(&h);
	assert(h.verdict == FDO_HEALTH_FAULTED);
	assert((h.verdict_reason_mask & FDO_HLTH_F_INSERT_TIMEOUT) != 0U);

	memset(&h, 0, sizeof(h));
	h.fe_disengage_retained = 1U;
	fdo_health_eval(&h);
	assert(h.verdict == FDO_HEALTH_FAULTED);
	assert((h.verdict_reason_mask & FDO_HLTH_F_FE_RETAINED) != 0U);

	fdo_core_teardown(&fdo);
}

int main(void)
{
	test_health_collect_and_verdicts();
	printf("PASS: test_telemetry (OS-neutral health snapshot, OK/DEGRADED/FAULTED verdicts, 11 reason flags)\n");
	return 0;
}
