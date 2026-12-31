/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

int fdo_hc_sync_barrier(const struct fdo_instance *fdo)
{
	if (!fdo)
		return FDO_EINVAL;
	if ((fdo->sub.flags & FDO_SUB_CAP_HC_INV0_SYNC) == 0U || !fdo->hal.hc_inv0_sync)
		return FDO_EOPNOTSUPP;
	return fdo->hal.hc_inv0_sync(fdo->hal.os_ctx);
}
