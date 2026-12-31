/* SPDX-License-Identifier: GPL-2.0-only */
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

const struct fdo_ucode_ops *fdo_ucode_select_ops(const struct fdo_substrate_info *sub)
{
	if (!sub)
		return NULL;
	if (sub->ucode_source == FDO_UCODE_SRC_NONE)
		return NULL;

	if (sub->ucode_family == 210U)
		return &fdo_ucode_210_ops;
	if (sub->ucode_family == 106U || sub->ucode_family == 108U)
		return &fdo_ucode_106_ops;

	return NULL;
}
