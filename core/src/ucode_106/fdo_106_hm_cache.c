/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * QEF 106.x / 108.x Tier 106-C experimental bounded MURAM CC+HM elephant cache.
 * Disabled by default (fdo->experimental_106_hm_cache == false) until cold-boot
 * DUT proof on 106.4.18 confirms CONT_LOOKUP + HMCT forwarding and Risk #13 bounds.
 */
#include "fdo_core/fdo_ucode.h"
#include "fdo_core/fdo_types.h"

int fdo_106_hm_cache_admit(struct fdo_instance *fdo,
			   const struct fdo_flow_spec *spec);

int fdo_106_hm_cache_admit(struct fdo_instance *fdo,
			   const struct fdo_flow_spec *spec)
{
	if (!fdo || !spec)
		return FDO_EINVAL;
	if (!fdo->experimental_106_hm_cache)
		return FDO_EOPNOTSUPP;
	if (!spec->match.is_elephant)
		return FDO_EOPNOTSUPP;
	/* Never attempt unverified NAT checksum rewrites on 106/108 */
	if ((spec->actions.action_mask & (FDO_ACT_SNAT | FDO_ACT_DNAT |
					  FDO_ACT_SPAT | FDO_ACT_DPAT)) != 0U)
		return FDO_EOPNOTSUPP;
	return FDO_EOPNOTSUPP; /* Gated until 106.4.18 cold-boot DUT proof */
}
