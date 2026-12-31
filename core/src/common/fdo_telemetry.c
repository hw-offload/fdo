/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * OS-neutral hardware health evaluation and core telemetry collection.
 */
#include "fdo_core/fdo_telemetry.h"
#include "fdo_core/fdo_ucode.h"

int fdo_health_collect_core(const struct fdo_instance *fdo,
			    struct fdo_health_snapshot *out)
{
	if (!fdo || !out)
		return FDO_EINVAL;

	fdo_memzero(out, sizeof(*out));

	out->ucode_family      = fdo->sub.ucode_family;
	out->ucode_major       = fdo->sub.ucode_major;
	out->ucode_minor       = fdo->sub.ucode_minor;
	out->ucode_tier        = fdo->ops ? (uint8_t)fdo->ops->tier
					  : (uint8_t)FDO_TIER_UNKNOWN;
	out->ucode_source      = fdo->sub.ucode_source;
	out->substrate_version = fdo->sub.version;
	out->substrate_flags   = fdo->sub.flags;

	out->muram_total_bytes = fdo->muram.reserved_bytes;
	out->muram_free_bytes  = fdo->muram.reserved_bytes > fdo->muram.allocated_bytes
				 ? (fdo->muram.reserved_bytes - fdo->muram.allocated_bytes)
				 : 0U;
	if (fdo->hal.muram_largest_free)
		out->muram_largest_free_bytes =
			(uint32_t)fdo->hal.muram_largest_free(fdo->hal.os_ctx);

	out->hc_inv0_faulted = fdo->hc.inv0_faulted ? 1U : 0U;
	out->hc_confirmed    = fdo->hc.sync_ok;
	out->hc_timeouts     = fdo->hc.sync_timeouts;

	fdo_health_eval(out);
	return FDO_OK;
}

void fdo_health_eval(struct fdo_health_snapshot *h)
{
	uint32_t mask = 0U;

	if (!h)
		return;

	if (h->hc_inv0_faulted)
		mask |= FDO_HLTH_F_HC_FAULTED;
	if (h->ehash_sync_wedged > 0U)
		mask |= FDO_HLTH_F_SYNC_WEDGED;
	if (h->ehash_insert_sync_timeouts > 0U)
		mask |= FDO_HLTH_F_INSERT_TIMEOUT;
	if (h->fe_disengage_retained > 0U)
		mask |= FDO_HLTH_F_FE_RETAINED;

	if (h->muram_total_bytes > 0U &&
	    h->muram_free_bytes < FDO_HLTH_MURAM_LOW_WATERMARK)
		mask |= FDO_HLTH_F_MURAM_LOW;
	if (h->bman_release_timeouts > 0ULL)
		mask |= FDO_HLTH_F_BMAN_TIMEOUT;
	if (h->bman_depleted_pools > 0U)
		mask |= FDO_HLTH_F_BMAN_DEPLETED;
	if (h->qman_congested_cgrs > 0U)
		mask |= FDO_HLTH_F_QMAN_CONGESTED;
	if (h->ipsec_steer_errors > 0ULL)
		mask |= FDO_HLTH_F_IPSEC_ERRORS;
	if ((h->quarantined_flows | h->quarantined_cu | h->quarantined_mc) != 0U)
		mask |= FDO_HLTH_F_QUARANTINE_NONEMPTY;
	if ((h->hc_err_frames | h->hc_timeouts | h->hc_bad_seq) != 0ULL)
		mask |= FDO_HLTH_F_HC_ERR_FRAMES;

	h->verdict_reason_mask = mask;
	if ((mask & FDO_HLTH_FAULTED_MASK) != 0U)
		h->verdict = (uint32_t)FDO_HEALTH_FAULTED;
	else if (mask != 0U)
		h->verdict = (uint32_t)FDO_HEALTH_DEGRADED;
	else
		h->verdict = (uint32_t)FDO_HEALTH_OK;
}

const char *fdo_health_verdict_name(enum fdo_health_verdict v)
{
	switch (v) {
	case FDO_HEALTH_OK:
		return "ok";
	case FDO_HEALTH_DEGRADED:
		return "degraded";
	case FDO_HEALTH_FAULTED:
		return "faulted";
	default:
		return "unknown";
	}
}
