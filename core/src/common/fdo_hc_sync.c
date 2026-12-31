/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * F-284 / F-285 FMan Host-Command (HC) SYNC frame encoder/checker and
 * F-293 permanent inv0_faulted latch.
 */
#include "fdo_core/fdo_hc.h"
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

int fdo_hc_encode_sync_frame(uint8_t out_frame[FDO_HC_FRAME_LEN], uint32_t seq)
{
	if (!out_frame)
		return FDO_EINVAL;

	fdo_memzero(out_frame, FDO_HC_FRAME_LEN);
	/* Word 0: HCOR = GBL | OPCODE_SYNC (0x20000002), Word 3: seq */
	fdo_put_be32(out_frame + 0U, FDO_HC_HCOR_GBL | FDO_HC_HCOR_OPCODE_SYNC);
	fdo_put_be32(out_frame + 12U, seq);
	return FDO_OK;
}

int fdo_hc_check_conf_frame(const uint8_t in_frame[FDO_HC_FRAME_LEN],
			    uint32_t expected_seq, uint32_t *out_status)
{
	uint32_t hcor, status, seq;

	if (!in_frame)
		return FDO_EINVAL;

	hcor   = fdo_get_be32(in_frame + 0U);
	status = fdo_get_be32(in_frame + 4U);
	seq    = fdo_get_be32(in_frame + 12U);
	if (out_status)
		*out_status = status;

	if ((hcor & 0x000000FFU) != FDO_HC_HCOR_OPCODE_SYNC)
		return FDO_EIO;
	if (seq != expected_seq)
		return FDO_EIO;
	if (status != 0U)
		return FDO_EIO;
	return FDO_OK;
}

bool fdo_hc_is_faulted(const struct fdo_instance *fdo)
{
	if (!fdo)
		return true;
	return fdo->hc.inv0_faulted || fdo->hc.hc_faulted;
}

void fdo_hc_mark_inv0_faulted(struct fdo_instance *fdo)
{
	if (!fdo)
		return;
	fdo->hc.inv0_faulted = true;
}

int fdo_hc_sync_barrier(struct fdo_instance *fdo)
{
	int rc;

	if (!fdo)
		return FDO_EINVAL;
	/*
	 * F-293: once an INV0 or HC SYNC barrier times out, the microcode may
	 * still hold a pointer to an unlinked DDR node until cold reboot.
	 * Refuse all subsequent barriers/reclaims fail-closed.
	 */
	if (fdo->hc.inv0_faulted || fdo->hc.hc_faulted)
		return FDO_EIO;
	if ((fdo->sub.flags & FDO_SUB_CAP_HC_INV0_SYNC) == 0U || !fdo->hal.hc_inv0_sync)
		return FDO_EOPNOTSUPP;

	rc = fdo->hal.hc_inv0_sync(fdo->hal.os_ctx);
	if (rc == FDO_OK) {
		fdo->hc.sync_ok++;
		return FDO_OK;
	}
	if (rc == FDO_ETIMEDOUT) {
		fdo->hc.sync_timeouts++;
		fdo->hc.inv0_faulted = true;
	}
	return rc;
}
